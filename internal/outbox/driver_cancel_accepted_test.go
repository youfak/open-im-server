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

// This file is the combination-path slice of ADR 0032 §16.4: the acceptance
// ledger holds ACCEPTED and the delivery task is then cancelled. It asserts
// only what the current design already does:
//
//   - Cancel moves the task to its terminal CANCELLED state and clears the
//     ciphertext; it never touches the acceptance ledger, because the terminal
//     state of a message belongs to the lifecycle rules, not to the delivery
//     (see the Cancel doc comment in driver.go);
//   - the outcome of Cancel reports what happened to the delivery task and is
//     not a promise of a future delivery: a wiring layer must not report it as
//     one (ADR 0032 §16.1, §14.4);
//   - an ACCEPTED record with a cancelled (or finished) task is never delivered
//     by this driver, and no reconciliation alarm is added here.

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// seedAcceptedPendingTask writes the durable state a crash between the
// acceptance and the publish leaves behind: a PENDING task and the ACCEPTED
// ledger record that describes the same envelope.
func seedAcceptedPendingTask(t *testing.T, box Outbox, ledger acceptance.Ledger, key Key, envelope Envelope, nowMs int64) *acceptance.Record {
	t.Helper()
	mustEnqueue(t, box, key, envelope, nowMs)
	task := mustGet(t, box, key)
	res, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{
		Key:            key,
		EnvelopeDigest: task.EnvelopeDigest,
		NowMs:          nowMs,
	})
	if err != nil {
		t.Fatalf("seed the acceptance: %v", err)
	}
	if !res.Created || res.Record.State != acceptance.StateAccepted {
		t.Fatalf("the seed must create the first acceptance, got created=%v state=%q", res.Created, res.Record.State)
	}
	return res.Record
}

func mustGetRecord(t *testing.T, ledger acceptance.Ledger, key Key) *acceptance.Record {
	t.Helper()
	record, err := ledger.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("the ledger must hold the acceptance: %v", err)
	}
	return record
}

// TestCancelAfterLedgerAcceptedLeavesTheAcceptanceRecordUntouched cancels a
// task whose message is already accepted by the ledger and asserts that the
// task ends CANCELLED, the acceptance record is not touched, and the
// combination is never reported as a delivery.
func TestCancelAfterLedgerAcceptedLeavesTheAcceptanceRecordUntouched(t *testing.T) {
	ctx := context.Background()
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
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

// TestCancelAfterLedgerAcceptedAndPublishStartedReportsDeliveryPossible drives
// an accepted message into a failed publish attempt and then cancels it. The
// outcome must say that a delivery is possible, never that nothing can be
// delivered, and the acceptance record must stay untouched.
func TestCancelAfterLedgerAcceptedAndPublishStartedReportsDeliveryPossible(t *testing.T) {
	ctx := context.Background()
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	publisher.failNext(1)
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	seedAcceptedPendingTask(t, box, ledger, key, envelope, 1000)
	before := mustGetRecord(t, ledger, key)

	// The publish attempt fails, so the task stays pending with its publish
	// start recorded and the ledger stays ACCEPTED.
	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err == nil || res == nil || res.Published {
		t.Fatalf("the failed publish must be reported without a delivery, got %+v (%v)", res, err)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || task.PublishStartedAt != 1000 || task.Attempts != 1 {
		t.Fatalf("the failed publish must leave a pending task with its publish start, got %q/%d/%d", task.State, task.PublishStartedAt, task.Attempts)
	}
	if publisher.count() != 0 {
		t.Fatalf("the failed publish must deliver nothing, got %d", publisher.count())
	}

	outcome, err := driver.Cancel(ctx, key, 1500, "cancelled after the acceptance")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if outcome != CancelOutcomeDeliveryPossible {
		t.Fatalf("a task whose publish attempt began must report CancelOutcomeDeliveryPossible, got %d", outcome)
	}
	if outcome == CancelOutcomeCancelled {
		t.Fatalf("a cancellation after a publish attempt began must not claim that nothing can be delivered")
	}
	task = mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() || task.PublishStartedAt != 1000 {
		t.Fatalf("the cancelled task must end CANCELLED without ciphertext and keep the publish start, got %q/%d", task.State, task.PublishStartedAt)
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("Cancel must not touch the acceptance ledger even when a publish attempt began")
	}
	if report, err := driver.Recover(ctx, 3000, 10); err != nil || report.Scanned != 0 || report.Published != 0 {
		t.Fatalf("a cancelled task must not be recovered, got %+v (%v)", report, err)
	}
	if publisher.count() != 0 {
		t.Fatalf("no delivery may happen through the outbox after the cancellation, got %d", publisher.count())
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("the recovery run must not touch the acceptance ledger")
	}
}

// TestConcurrentCancelAndRecoverOnAnAcceptedTaskKeepOneTerminalState races a
// cancellation against a recovery run on an ACCEPTED ledger record with a
// pending task. Whichever wins, the task ends in exactly one terminal state,
// the envelope is never delivered by both, and Cancel never touches the
// ledger.
func TestConcurrentCancelAndRecoverOnAnAcceptedTaskKeepOneTerminalState(t *testing.T) {
	const iterations = 40
	for i := 0; i < iterations; i++ {
		ctx := context.Background()
		box := newTestOutbox(t)
		ledger := newTestLedger(t, newMutableRing(1))
		publisher := &recordingPublisher{}
		recoverCfg := testConfig()
		recoverCfg.Owner = "worker-recover"
		cancelCfg := testConfig()
		cancelCfg.Owner = "worker-cancel"
		recoverDriver := newTestDriver(t, box, ledger, publisher, recoverCfg)
		cancelDriver := newTestDriver(t, box, ledger, publisher, cancelCfg)

		key := testKey("m1")
		envelope := testEnvelopeFor(key, "ciphertext-1")
		seedAcceptedPendingTask(t, box, ledger, key, envelope, 1000)
		before := mustGetRecord(t, ledger, key)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var report RecoverReport
		var recoverErr error
		var outcome CancelOutcome
		var cancelErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			report, recoverErr = recoverDriver.Recover(ctx, 1000, 10)
		}()
		go func() {
			defer wg.Done()
			<-start
			outcome, cancelErr = cancelDriver.Cancel(ctx, key, 1500, "cancelled while recovery is due")
		}()
		close(start)
		wg.Wait()

		if recoverErr != nil {
			t.Fatalf("iteration %d: recover: %v", i, recoverErr)
		}
		assertRecoverInvariant(t, report)

		task := mustGet(t, box, key)
		if task.State != StatePublished && task.State != StateCancelled {
			t.Fatalf("iteration %d: the task must end in one terminal state, got %q", i, task.State)
		}
		if !task.Envelope.IsZero() {
			t.Fatalf("iteration %d: a terminal task must keep no ciphertext", i)
		}
		if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
			t.Fatalf("iteration %d: neither the cancellation nor the recovery may change the acceptance record", i)
		}
		if report.Published == 1 {
			// The recovery run delivered the envelope before the cancellation
			// could take its lease: the cancellation is refused, never reported
			// as a successful cancellation of a delivered message.
			if task.State != StatePublished || publisher.count() != 1 {
				t.Fatalf("iteration %d: a published recovery must leave one published task and one delivery, got %q/%d", i, task.State, publisher.count())
			}
			if !errors.Is(cancelErr, ErrLeaseHeld) && !errors.Is(cancelErr, ErrNotPending) {
				t.Fatalf("iteration %d: cancelling a delivered task must be refused, got %d (%v)", i, outcome, cancelErr)
			}
			if outcome != 0 {
				t.Fatalf("iteration %d: a refused cancellation must not report an outcome, got %d", i, outcome)
			}
			continue
		}
		// The cancellation won the lease first: the task is cancelled, nothing
		// was delivered, and the recovery run scanned nothing to decide about.
		if report.Scanned != 0 || report.Published != 0 {
			t.Fatalf("iteration %d: a task cancelled under its lease must not be recovered, got %+v", i, report)
		}
		if outcome != CancelOutcomeCancelled || cancelErr != nil {
			t.Fatalf("iteration %d: the cancellation must report CancelOutcomeCancelled, got %d (%v)", i, outcome, cancelErr)
		}
		if task.State != StateCancelled || publisher.count() != 0 {
			t.Fatalf("iteration %d: a cancelled task must never be delivered, got %q/%d", i, task.State, publisher.count())
		}
	}
}
