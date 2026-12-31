// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package outbox

// This file is the real Mongo combination slice of ADR 0032 §16.4. The
// fault-injection and cancelled-after-accepted slices run against in-memory
// implementations, and the Mongo driver test runs against a Mongo outbox with
// an in-memory ledger; the two combinations below were still uncovered:
//
//   - the outbox is real Mongo and the acceptance ledger is real Mongo, and the
//     acceptance write fails transiently after the task is durable;
//   - the outbox is real Mongo and the acceptance ledger is real Mongo, and the
//     task is cancelled after the ledger holds ACCEPTED.
//
// Every assertion pins down behaviour the driver already documents. No
// delivery rule is added, no reconciliation alarm is introduced, and every
// assertion matches the corresponding in-memory slice.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const outboxAcceptanceMongoURIVar = "ACCEPTANCE_MONGO_URI"

const outboxAcceptanceMongoDatabaseBase = "openim_outbox_acceptance_it"

// outboxAcceptanceMongoDatabaseSequence keeps two databases apart even when
// two calls land in the same nanosecond.
var outboxAcceptanceMongoDatabaseSequence int64

// requireMongoOutboxAndLedger skips unless both real Mongo endpoints are
// configured. A missing endpoint must be an explicit SKIP, never a PASS.
func requireMongoOutboxAndLedger(t *testing.T) {
	t.Helper()
	if os.Getenv(outboxMongoURIVar) == "" {
		t.Skipf("%s is not set; skipping the real Mongo outbox and real Mongo acceptance ledger run", outboxMongoURIVar)
	}
	if os.Getenv(outboxAcceptanceMongoURIVar) == "" {
		t.Skipf("%s is not set; skipping the real Mongo outbox and real Mongo acceptance ledger run", outboxAcceptanceMongoURIVar)
	}
}

// outboxAcceptanceMongoDatabase returns a database owned by exactly one test
// invocation, so a concurrent run cannot drop the database another run is
// asserting on.
func outboxAcceptanceMongoDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(outboxAcceptanceMongoURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo acceptance ledger run", outboxAcceptanceMongoURIVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect acceptance: %v", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping acceptance: %v", err)
	}
	name := outboxAcceptanceMongoDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&outboxAcceptanceMongoDatabaseSequence, 1), 10)
	db := client.Database(name)
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := db.Drop(dropCtx); err != nil {
			t.Logf("dropping the acceptance test database %q failed: %v", name, err)
		}
		_ = client.Disconnect(context.Background())
	})
	return db
}

// newRealMongoOutboxAndLedger opens the real Mongo outbox and the real Mongo
// acceptance ledger, each in its own uniquely named database.
func newRealMongoOutboxAndLedger(t *testing.T) (Outbox, acceptance.Ledger) {
	t.Helper()
	requireMongoOutboxAndLedger(t)
	box, err := NewMongo(outboxMongoDatabase(t))
	if err != nil {
		t.Fatalf("new mongo outbox: %v", err)
	}
	ledger, err := acceptance.NewMongo(outboxAcceptanceMongoDatabase(t), newMutableRing(1))
	if err != nil {
		t.Fatalf("new mongo ledger: %v", err)
	}
	return box, ledger
}

// TestAcceptTransientFailureWithMongoOutboxAndLedgerLeavesTheTaskPendingAndRecoverable
// injects one transient failure of Accept after the task became durable on the
// real Mongo outbox, with the real Mongo ledger underneath. Nothing is
// published, nothing is terminal, the ledger holds no record, and one recovery
// run records the first acceptance and finishes the same task once.
func TestAcceptTransientFailureWithMongoOutboxAndLedgerLeavesTheTaskPendingAndRecoverable(t *testing.T) {
	ctx := context.Background()
	box, inner := newRealMongoOutboxAndLedger(t)
	cause := fmt.Errorf("ledger write failed: %w", acceptance.ErrConcurrency)
	ledger := newFaultInjectingLedger(inner, 1, cause)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if !errors.Is(err, acceptance.ErrConcurrency) {
		t.Fatalf("a transient acceptance failure must be returned unchanged, got %v", err)
	}
	if res != nil {
		t.Fatalf("a submission that could not be accepted must not return a result, got %+v", res)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("a transient acceptance failure must publish nothing, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	task := mustGet(t, box, key)
	if task.State != StatePending {
		t.Fatalf("the durable task must stay PENDING after a transient acceptance failure, got %q", task.State)
	}
	if task.PublishedAt != 0 || task.CancelledAt != 0 || task.PublishStartedAt != 0 {
		t.Fatalf("the task must not be advanced to any terminal or publish state, got publishedAt=%d cancelledAt=%d publishStartedAt=%d", task.PublishedAt, task.CancelledAt, task.PublishStartedAt)
	}
	if !task.Envelope.Equal(envelope) || task.EnvelopeDigest != digestOf(envelope) {
		t.Fatalf("the pending task must keep its ciphertext and digest for the recovery run")
	}
	if task.Attempts != 0 || task.NextAttemptAt != 1000 || task.LastError != "" {
		t.Fatalf("an acceptance failure is not a failed publish attempt: the task must stay due with no retry recorded, got attempts=%d nextAttemptAt=%d lastError=%q", task.Attempts, task.NextAttemptAt, task.LastError)
	}
	if pending, err := box.CountPending(ctx); err != nil || pending != 1 {
		t.Fatalf("the task must be pending after the failure, got %d (%v)", pending, err)
	}
	if _, err := inner.Get(ctx, key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("the ledger must hold no acceptance after the failed write, got %v", err)
	}

	// The recovery run re-drives the same pending task: one acceptance, one
	// delivery, one terminal PUBLISHED state.
	report, err := driver.Recover(ctx, 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Published != 1 || report.Failed != 0 {
		t.Fatalf("recovery must finish the task that failed to accept, got %+v", report)
	}
	if publisher.count() != 1 || publisher.attemptCount() != 1 {
		t.Fatalf("recovery must publish exactly once, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if !publisher.last().Envelope.Equal(envelope) {
		t.Fatalf("recovery must publish the stored envelope")
	}
	task = mustGet(t, box, key)
	if task.State != StatePublished || task.PublishedAt != 1000 || !task.Envelope.IsZero() {
		t.Fatalf("the recovered task must end PUBLISHED without ciphertext, got %q/%d", task.State, task.PublishedAt)
	}
	record, err := inner.Get(ctx, key)
	if err != nil {
		t.Fatalf("recovery must record the first acceptance: %v", err)
	}
	if record.State != acceptance.StateAccepted || record.AcceptedTime != 1000 || record.EnvelopeDigest != digestOf(envelope) {
		t.Fatalf("the ledger must hold the first acceptance of the recovered message, got %q/%d", record.State, record.AcceptedTime)
	}
	if publisher.last().Record == nil || publisher.last().Record.ServerMsgID != record.ServerMsgID || publisher.last().Record.AcceptedTime != record.AcceptedTime {
		t.Fatalf("the delivery must carry the authoritative ledger record")
	}
	if report, err = driver.Recover(ctx, 2000, 10); err != nil || report.Scanned != 0 {
		t.Fatalf("a finished task must not be recovered again, got %+v (%v)", report, err)
	}
	if publisher.count() != 1 {
		t.Fatalf("the recovered message must never be published twice, got %d", publisher.count())
	}
	if calls := ledger.acceptCalls(); calls != 2 {
		t.Fatalf("one failed acceptance and one recovery acceptance are expected, got %d", calls)
	}
}

// TestSubmitRetryAfterAcceptTransientFailureWithMongoOutboxAndLedgerPublishesOnce
// retries the same submission on the real Mongo outbox and real Mongo ledger
// after one transient Accept failure. The retry records the first acceptance
// and publishes once, and a further retry publishes nothing.
func TestSubmitRetryAfterAcceptTransientFailureWithMongoOutboxAndLedgerPublishesOnce(t *testing.T) {
	ctx := context.Background()
	box, inner := newRealMongoOutboxAndLedger(t)
	ledger := newFaultInjectingLedger(inner, 1, fmt.Errorf("ledger write failed: %w", acceptance.ErrConcurrency))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	req := SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000}
	if _, err := driver.Submit(ctx, req); !errors.Is(err, acceptance.ErrConcurrency) {
		t.Fatalf("the first submission must report the transient failure, got %v", err)
	}
	if task := mustGet(t, box, key); task.State != StatePending || task.PublishedAt != 0 {
		t.Fatalf("the task must stay PENDING after the transient failure, got %q/%d", task.State, task.PublishedAt)
	}

	res, err := driver.Submit(ctx, req)
	if err != nil {
		t.Fatalf("the retry must complete the submission: %v", err)
	}
	if !res.Accepted || !res.Published {
		t.Fatalf("the retry must record the first acceptance and publish it, got %v/%v", res.Accepted, res.Published)
	}
	if publisher.count() != 1 {
		t.Fatalf("the retry must publish the envelope once, got %d", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the retried task must end PUBLISHED without ciphertext, got %q", task.State)
	}
	retry, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if err != nil {
		t.Fatalf("a further retry: %v", err)
	}
	if retry.Accepted || retry.Published {
		t.Fatalf("a further retry must neither accept nor publish again, got %v/%v", retry.Accepted, retry.Published)
	}
	if retry.Record == nil || retry.Record.ServerMsgID != res.Record.ServerMsgID || retry.Record.AcceptedTime != 1000 {
		t.Fatalf("every retry must see the first acceptance, got %+v", retry.Record)
	}
	record, err := inner.Get(ctx, key)
	if err != nil {
		t.Fatalf("the ledger must hold exactly the first acceptance: %v", err)
	}
	if record.AcceptedTime != 1000 || record.ServerMsgID != res.Record.ServerMsgID {
		t.Fatalf("the ledger record must be the first acceptance, got %d/%q", record.AcceptedTime, record.ServerMsgID)
	}
	if publisher.count() != 1 {
		t.Fatalf("a later retry must never publish again, got %d", publisher.count())
	}
}

// TestCancelAfterLedgerAcceptedWithMongoOutboxAndLedgerLeavesTheAcceptanceRecordUntouched
// cancels a task whose message is already accepted by the real Mongo ledger
// and asserts that the task ends CANCELLED without ciphertext, the acceptance
// record is not touched, and the combination is never reported or treated as a
// delivery.
func TestCancelAfterLedgerAcceptedWithMongoOutboxAndLedgerLeavesTheAcceptanceRecordUntouched(t *testing.T) {
	ctx := context.Background()
	box, ledger := newRealMongoOutboxAndLedger(t)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	seedAcceptedPendingTask(t, box, ledger, key, envelope, 1000)
	before := mustGetRecord(t, ledger, key)

	outcome, err := driver.Cancel(ctx, key, 1500, "the lifecycle removed the message")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if outcome != CancelOutcomeCancelled {
		t.Fatalf("a task that never began publishing must report CancelOutcomeCancelled, got %d", outcome)
	}
	if outcome == CancelOutcomeDeliveryPossible {
		t.Fatalf("a cancelled task whose publish never began must not report that a delivery may have happened")
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || task.CancelledAt != 1500 || task.CancelReason != "the lifecycle removed the message" {
		t.Fatalf("the task must end CANCELLED with its reason, got %q/%d/%q", task.State, task.CancelledAt, task.CancelReason)
	}
	if !task.Envelope.IsZero() || task.PublishedAt != 0 || task.PublishStartedAt != 0 || task.LeaseOwner != "" || task.LeaseUntil != 0 {
		t.Fatalf("the cancelled task must lose its ciphertext and keep no publish or lease state, got publishedAt=%d publishStartedAt=%d", task.PublishedAt, task.PublishStartedAt)
	}

	after := mustGetRecord(t, ledger, key)
	if !reflect.DeepEqual(after, before) {
		t.Fatalf("Cancel must not touch the acceptance ledger, before=%+v after=%+v", before, after)
	}
	if after.State != acceptance.StateAccepted || after.TerminalAt != 0 || after.CompactedAt != 0 {
		t.Fatalf("the record must stay ACCEPTED and non-terminal, got %q/%d/%d", after.State, after.TerminalAt, after.CompactedAt)
	}
	if after.AcceptedTime != 1000 || after.ServerMsgID != before.ServerMsgID || after.EnvelopeDigest != digestOf(envelope) || after.Marker != before.Marker {
		t.Fatalf("the acceptance must keep its first acceptance time, server message ID, digest and marker, got %+v", after)
	}

	// An accepted key whose task was cancelled is never delivered again, and
	// the caller is never told a delivery happened or will happen.
	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if !errors.Is(err, ErrNotDeliverable) || res != nil {
		t.Fatalf("submitting a cancelled key must be ErrNotDeliverable without a result, got %+v (%v)", res, err)
	}
	report, err := driver.Recover(ctx, 2000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 0 || report.Published != 0 || report.Cancelled != 0 || report.Failed != 0 {
		t.Fatalf("a cancelled task must not be scanned or delivered by recovery, got %+v", report)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("an ACCEPTED ledger record with a cancelled task must never be delivered, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("the refused submission and the recovery run must not touch the acceptance ledger")
	}

	// A second cancellation is an idempotent repeat that keeps the first
	// reason and time and still leaves the ledger alone.
	outcome, err = driver.Cancel(ctx, key, 2500, "again")
	if err != nil {
		t.Fatalf("a second cancel: %v", err)
	}
	if outcome != CancelOutcomeAlreadyCancelled {
		t.Fatalf("a second cancel must report CancelOutcomeAlreadyCancelled, got %d", outcome)
	}
	task = mustGet(t, box, key)
	if task.CancelReason != "the lifecycle removed the message" || task.CancelledAt != 1500 {
		t.Fatalf("a second cancel must keep the first reason and time, got %q/%d", task.CancelReason, task.CancelledAt)
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("a repeated cancellation must not touch the acceptance ledger")
	}
}

// TestAnAcceptanceWithoutATaskWithMongoOutboxAndLedgerIsNeverDelivered is the
// real Mongo boundary of ADR 0032 §16.3: an ACCEPTED ledger record with no
// delivery task is never delivered again, and nothing is written at all.
func TestAnAcceptanceWithoutATaskWithMongoOutboxAndLedgerIsNeverDelivered(t *testing.T) {
	ctx := context.Background()
	box, ledger := newRealMongoOutboxAndLedger(t)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	first, err := ledger.Accept(ctx, acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000})
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	if !first.Created || first.Record.State != acceptance.StateAccepted {
		t.Fatalf("the first acceptance must create an ACCEPTED record, got created=%v state=%q", first.Created, first.Record.State)
	}
	before := mustGetRecord(t, ledger, key)

	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if res.Accepted || res.Published {
		t.Fatalf("an acceptance without a task must not be delivered, got %v/%v", res.Accepted, res.Published)
	}
	if res.Record == nil || res.Record.AcceptedTime != first.Record.AcceptedTime || res.Record.ServerMsgID != first.Record.ServerMsgID {
		t.Fatalf("the first acceptance must be returned unchanged, got %+v", res.Record)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("nothing may be published for an acceptance without a task, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if _, err := box.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the driver must write no task at all, got %v", err)
	}
	report, err := driver.Recover(ctx, 2000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 0 || report.Published != 0 || report.Failed != 0 {
		t.Fatalf("an acceptance without a task must not be recovered, got %+v", report)
	}
	if publisher.count() != 0 {
		t.Fatalf("recovery must not deliver an acceptance without a task, got %d", publisher.count())
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("the refused submission and the recovery run must not touch the acceptance ledger")
	}
}
