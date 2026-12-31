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

// This file is the real Mongo concurrency and state-boundary slice of
// ADR 0032 §16.4. The same rules are already asserted against the in-memory
// outbox and the in-memory ledger; what was still uncovered is the same set of
// boundaries on the real Mongo outbox with the real Mongo acceptance ledger:
//
//   - a cancellation racing a recovery run on one task terminates the task
//     exactly once and never delivers the envelope twice;
//   - a submission made while another Accept call is blocked records exactly
//     one acceptance and publishes once;
//   - a ledger record in TERMINAL or COMPACTED state with no delivery task is
//     never delivered;
//   - a cancellation of a task whose publish attempt already began reports
//     CancelOutcomeDeliveryPossible, records the attempt that happened, does
//     not deliver a second time and leaves the acceptance record untouched;
//   - two concurrent submissions of one key with different envelopes are
//     resolved by the unique index of the storage layer: one task document,
//     one ledger record, one acceptance, one delivery, and never a silent
//     success for the envelope that lost.
//
// Every assertion pins down behaviour the driver already documents. No
// delivery rule is added and no production code is touched.

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// acceptanceMongoLedgerCollection is the collection the real Mongo acceptance
// ledger stores its records in (acceptance/mongo.go ledgerCollectionName). The
// constant is unexported on the other package, so the storage assertion below
// names it here on purpose: counting the raw documents is what proves the
// storage layer, not the driver, resolved the duplicate key.
const acceptanceMongoLedgerCollection = "e2ee_acceptance_ledger"

// newRealMongoOutboxAndLedgerWithHandles opens the real Mongo outbox and the
// real Mongo acceptance ledger, each in its own uniquely named database, and
// also returns the two database handles so a test can assert on the raw
// documents. Both endpoints are required: a missing one is an explicit SKIP.
func newRealMongoOutboxAndLedgerWithHandles(t *testing.T) (box Outbox, ledger acceptance.Ledger, outboxDB, ledgerDB *mongo.Database) {
	t.Helper()
	requireMongoOutboxAndLedger(t)
	outboxDB = outboxMongoDatabase(t)
	ledgerDB = outboxAcceptanceMongoDatabase(t)
	box, err := NewMongo(outboxDB)
	if err != nil {
		t.Fatalf("new mongo outbox: %v", err)
	}
	ledger, err = acceptance.NewMongo(ledgerDB, newMutableRing(1))
	if err != nil {
		t.Fatalf("new mongo ledger: %v", err)
	}
	return box, ledger, outboxDB, ledgerDB
}

// countRawDocuments counts the documents of one collection. Every test owns a
// uniquely named database, so the count can only see the documents of this
// invocation; filter narrows it further when a test writes several keys.
func countRawDocuments(t *testing.T, ctx context.Context, db *mongo.Database, collection string, filter bson.M) int64 {
	t.Helper()
	count, err := db.Collection(collection).CountDocuments(ctx, filter)
	if err != nil {
		t.Fatalf("count the documents of %s: %v", collection, err)
	}
	return count
}

// TestConcurrentCancelAndRecoverWithMongoOutboxAndLedgerKeepOneTerminalState
// races a cancellation against a recovery run on the real Mongo outbox and the
// real Mongo acceptance ledger. Whichever attempt wins, the task ends in
// exactly one terminal state without ciphertext, the envelope is never
// delivered twice, a delivery is never reported as a cancellation, and neither
// attempt touches the acceptance record.
func TestConcurrentCancelAndRecoverWithMongoOutboxAndLedgerKeepOneTerminalState(t *testing.T) {
	ctx := context.Background()
	const iterations = 12
	box, ledger, _, _ := newRealMongoOutboxAndLedgerWithHandles(t)
	for i := 0; i < iterations; i++ {
		publisher := &recordingPublisher{}
		recoverCfg := testConfig()
		recoverCfg.Owner = "worker-recover"
		cancelCfg := testConfig()
		cancelCfg.Owner = "worker-cancel"
		recoverDriver := newTestDriver(t, box, ledger, publisher, recoverCfg)
		cancelDriver := newTestDriver(t, box, ledger, publisher, cancelCfg)

		key := testKey("m" + strconv.Itoa(i))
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
		if publisher.count() > 1 {
			t.Fatalf("iteration %d: the envelope must never be delivered twice, got %d", i, publisher.count())
		}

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

// TestConcurrentSubmitWhileAcceptIsBlockedWithMongoOutboxAndLedgerRecordsOneAcceptance
// holds one attempt inside a failing Accept while a second attempt of the same
// message completes, on the real Mongo outbox and the real Mongo ledger. The
// blocked attempt must report the transient failure without undoing or
// repeating the delivery of the second one, the blocked window must leave one
// durable task, and the storage layer must hold exactly one ledger record and
// exactly one acceptance.
func TestConcurrentSubmitWhileAcceptIsBlockedWithMongoOutboxAndLedgerRecordsOneAcceptance(t *testing.T) {
	ctx := context.Background()
	box, inner, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	cause := fmt.Errorf("ledger write failed: %w", acceptance.ErrConcurrency)
	ledger := &gatedFaultLedger{
		Ledger:  inner,
		armed:   true,
		entered: make(chan struct{}),
		release: make(chan struct{}),
		cause:   cause,
	}
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	req := SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000}

	type outcome struct {
		res *SubmitResult
		err error
	}
	first := make(chan outcome, 1)
	go func() {
		res, err := driver.Submit(ctx, req)
		first <- outcome{res: res, err: err}
	}()
	<-ledger.entered

	// The blocked attempt is inside Accept with the task already durable.
	task := mustGet(t, box, key)
	if task.State != StatePending || task.PublishedAt != 0 || task.PublishStartedAt != 0 {
		t.Fatalf("the blocked attempt must not advance the task, got %q/%d/%d", task.State, task.PublishedAt, task.PublishStartedAt)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("the blocked attempt must not have published, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 1 {
		t.Fatalf("the blocked window must hold exactly one durable task, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 0 {
		t.Fatalf("the failed acceptance must write no ledger record, got %d", got)
	}

	// A second attempt of the same message completes while the first one is
	// still waiting: it records the first acceptance and publishes once.
	second, err := driver.Submit(ctx, req)
	if err != nil {
		t.Fatalf("the concurrent submission: %v", err)
	}
	if !second.Accepted || !second.Published || publisher.count() != 1 {
		t.Fatalf("the concurrent submission must accept and publish once, got %v/%v/%d", second.Accepted, second.Published, publisher.count())
	}

	// The transient failure of the first attempt must still be reported and
	// must not undo or repeat the delivery of the second one.
	close(ledger.release)
	got := <-first
	if !errors.Is(got.err, acceptance.ErrConcurrency) {
		t.Fatalf("the failed attempt must report the transient failure, got %v", got.err)
	}
	if got.res != nil && (got.res.Accepted || got.res.Published) {
		t.Fatalf("the failed attempt must neither accept nor report a delivery, got %+v", got.res)
	}
	if publisher.count() != 1 || publisher.attemptCount() != 1 {
		t.Fatalf("the message must be published exactly once, got %d/%d", publisher.count(), publisher.attemptCount())
	}

	task = mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() || task.PublishedAt != 1000 {
		t.Fatalf("the task must end PUBLISHED without ciphertext, got %q/%d/%d", task.State, len(task.Envelope.Ciphertext), task.PublishedAt)
	}
	record, err := inner.Get(ctx, key)
	if err != nil {
		t.Fatalf("the ledger must hold the first acceptance: %v", err)
	}
	if record.State != acceptance.StateAccepted || record.AcceptedTime != 1000 || record.ServerMsgID != second.Record.ServerMsgID {
		t.Fatalf("the acceptance must be the first acceptance, got %q/%d/%q", record.State, record.AcceptedTime, record.ServerMsgID)
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 1 {
		t.Fatalf("the storage must hold exactly one task document, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 1 {
		t.Fatalf("the storage must hold exactly one ledger record, got %d", got)
	}
}

// TestTasklessTerminalAndCompactedRecordsWithMongoOutboxAndLedgerAreNeverDelivered
// is the real Mongo boundary of ADR 0032 §16.3 for the two states that follow
// ACCEPTED: a TERMINAL record and a COMPACTED record with no delivery task
// must never be delivered, must leave no task behind, and must be refused with
// the error the driver documents for each state.
func TestTasklessTerminalAndCompactedRecordsWithMongoOutboxAndLedgerAreNeverDelivered(t *testing.T) {
	ctx := context.Background()
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	compacted := testKey("compacted")
	compactedEnvelope := testEnvelopeFor(compacted, "ciphertext-compacted")
	if _, err := ledger.Accept(ctx, acceptance.AcceptRequest{Key: compacted, EnvelopeDigest: digestOf(compactedEnvelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept the compacted record: %v", err)
	}
	if err := ledger.MarkTerminal(ctx, compacted, 2000); err != nil {
		t.Fatalf("mark the compacted record terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(ctx, 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction must compact the one terminal record, got %d (%v)", n, err)
	}

	terminal := testKey("terminal")
	terminalEnvelope := testEnvelopeFor(terminal, "ciphertext-terminal")
	if _, err := ledger.Accept(ctx, acceptance.AcceptRequest{Key: terminal, EnvelopeDigest: digestOf(terminalEnvelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept the terminal record: %v", err)
	}
	if err := ledger.MarkTerminal(ctx, terminal, 2000); err != nil {
		t.Fatalf("mark the terminal record terminal: %v", err)
	}

	beforeCompacted := mustGetRecord(t, ledger, compacted)
	beforeTerminal := mustGetRecord(t, ledger, terminal)
	if beforeCompacted.State != acceptance.StateCompacted || beforeCompacted.CompactedAt == 0 {
		t.Fatalf("the ledger record must be compacted, got %q/%d", beforeCompacted.State, beforeCompacted.CompactedAt)
	}
	if beforeTerminal.State != acceptance.StateTerminal || beforeTerminal.TerminalAt != 2000 {
		t.Fatalf("the ledger record must be terminal, got %q/%d", beforeTerminal.State, beforeTerminal.TerminalAt)
	}

	res, err := driver.Submit(ctx, SubmitRequest{Key: terminal, Envelope: terminalEnvelope, NowMs: 3000})
	if !errors.Is(err, ErrNotDeliverable) || res != nil {
		t.Fatalf("a taskless terminal record must be ErrNotDeliverable without a result, got %+v (%v)", res, err)
	}
	res, err = driver.Submit(ctx, SubmitRequest{Key: compacted, Envelope: compactedEnvelope, NowMs: 3000})
	if !errors.Is(err, acceptance.ErrNotReacceptable) || res != nil {
		t.Fatalf("a taskless compacted record must be ErrNotReacceptable without a result, got %+v (%v)", res, err)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("neither record may ever be delivered, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	for _, key := range []Key{terminal, compacted} {
		if _, err := box.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the driver must write no task for %q, got %v", key.ClientMsgID, err)
		}
	}

	report, err := driver.Recover(ctx, 6000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 0 || report.Published != 0 || report.Cancelled != 0 || report.Failed != 0 {
		t.Fatalf("a taskless record must not be scanned or recovered, got %+v", report)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("recovery must deliver nothing for a taskless record, got %d/%d", publisher.count(), publisher.attemptCount())
	}

	for _, key := range []Key{terminal, compacted} {
		if _, err := driver.Cancel(ctx, key, 7000, "cancelled without a task"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cancelling %q must be ErrNotFound, got %v", key.ClientMsgID, err)
		}
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, compacted), beforeCompacted) {
		t.Fatalf("neither the refused submissions nor the recovery run may change the compacted record")
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, terminal), beforeTerminal) {
		t.Fatalf("neither the refused submissions nor the recovery run may change the terminal record")
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 0 {
		t.Fatalf("the outbox must hold no task at all, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 2 {
		t.Fatalf("the ledger must keep exactly the two records, got %d", got)
	}
}

// TestCancelAfterPublishStartedWithMongoOutboxAndLedgerReportsDeliveryPossible
// drives an accepted message into a failed publish attempt on the real Mongo
// outbox and the real Mongo ledger and then cancels it. The outcome must say
// that a delivery is possible instead of claiming that nothing can be
// delivered, the attempt that began must stay recorded without a second
// attempt, and the acceptance record must stay untouched.
func TestCancelAfterPublishStartedWithMongoOutboxAndLedgerReportsDeliveryPossible(t *testing.T) {
	ctx := context.Background()
	box, ledger, _, _ := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	publisher.failNext(1)
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	seedAcceptedPendingTask(t, box, ledger, key, envelope, 1000)
	before := mustGetRecord(t, ledger, key)

	// The publish attempt begins and fails: the task stays pending with its
	// publish start recorded and the ledger stays ACCEPTED.
	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err == nil || res == nil || res.Published {
		t.Fatalf("the failed publish must be reported without a delivery, got %+v (%v)", res, err)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || task.PublishStartedAt != 1000 || task.Attempts != 1 || task.NextAttemptAt != 2000 {
		t.Fatalf("the failed publish must leave a pending task with its publish start and schedule, got %q/%d/%d/%d", task.State, task.PublishStartedAt, task.Attempts, task.NextAttemptAt)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 1 {
		t.Fatalf("the failed publish must deliver nothing and attempt once, got %d/%d", publisher.count(), publisher.attemptCount())
	}

	outcome, err := driver.Cancel(ctx, key, 1500, "cancelled after the acceptance")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if outcome != CancelOutcomeDeliveryPossible {
		t.Fatalf("a task whose publish attempt began must report CancelOutcomeDeliveryPossible, got %d", outcome)
	}
	task = mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() || task.PublishStartedAt != 1000 || task.CancelledAt != 1500 {
		t.Fatalf("the cancelled task must end CANCELLED without ciphertext and keep the publish start, got %q/%d/%d", task.State, task.PublishStartedAt, task.CancelledAt)
	}
	if task.CancelReason != "cancelled after the acceptance" {
		t.Fatalf("the cancelled task must keep its reason, got %q", task.CancelReason)
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("Cancel must not touch the acceptance ledger even when a publish attempt began")
	}

	// The attempt that happened is neither lost nor repeated: the recovery run
	// finds nothing to deliver, and the refused submission publishes nothing.
	report, err := driver.Recover(ctx, 3000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 0 || report.Published != 0 || report.Cancelled != 0 {
		t.Fatalf("a cancelled task must not be recovered, got %+v", report)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 1 {
		t.Fatalf("no further publish attempt may happen after the cancellation, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	res, err = driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 4000})
	if !errors.Is(err, ErrNotDeliverable) || res != nil {
		t.Fatalf("submitting a cancelled key must be ErrNotDeliverable without a result, got %+v (%v)", res, err)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 1 {
		t.Fatalf("a refused submission must publish nothing, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before) {
		t.Fatalf("the recovery run and the refused submission must not touch the acceptance ledger")
	}
}

// TestConcurrentSubmitsWithDifferentEnvelopesOnMongoOutboxKeepOneTaskAndOneAcceptance
// submits one business key with two different envelopes at the same moment on
// the real Mongo outbox and the real Mongo ledger. The unique index of the
// storage layer decides which envelope is durable: exactly one task document
// and one ledger record exist, exactly one submission records the acceptance,
// exactly one delivers it, the envelope that lost is refused with a conflict
// instead of a silent success, and nothing is published twice.
func TestConcurrentSubmitsWithDifferentEnvelopesOnMongoOutboxKeepOneTaskAndOneAcceptance(t *testing.T) {
	ctx := context.Background()
	const rounds = 3
	const workers = 8
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	for round := 0; round < rounds; round++ {
		publisher := &recordingPublisher{}
		driver := newTestDriver(t, box, ledger, publisher, testConfig())

		key := testKey("m" + strconv.Itoa(round))
		envelopes := []Envelope{
			testEnvelopeFor(key, "ciphertext-a"),
			testEnvelopeFor(key, "ciphertext-b"),
		}
		digests := []string{digestOf(envelopes[0]), digestOf(envelopes[1])}

		type outcome struct {
			index int
			res   *SubmitResult
			err   error
		}
		results := make(chan outcome, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelopes[i%2], NowMs: 1000})
				results <- outcome{index: i % 2, res: res, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)

		accepted := 0
		published := 0
		for got := range results {
			switch {
			case got.err == nil:
				// A plain success is only allowed for the envelope that is
				// actually stored: never a silent success for the other one.
				if got.res == nil || got.res.Record == nil {
					t.Fatalf("round %d: a successful submission must return the authoritative record, got %+v", round, got.res)
				}
				if got.res.Record.EnvelopeDigest != digests[got.index] {
					t.Fatalf("round %d: a successful submission must carry the acceptance of its own envelope, got %q", round, got.res.Record.EnvelopeDigest)
				}
				if got.res.Accepted {
					accepted++
				}
				if got.res.Published {
					published++
				}
			case errors.Is(got.err, ErrConflict) || errors.Is(got.err, acceptance.ErrConflict):
				if got.res != nil && (got.res.Accepted || got.res.Published) {
					t.Fatalf("round %d: a refused submission must neither accept nor publish, got %+v", round, got.res)
				}
			default:
				t.Fatalf("round %d: an unexpected error: %v", round, got.err)
			}
		}
		if accepted != 1 {
			t.Fatalf("round %d: exactly one submission must record the acceptance, got %d", round, accepted)
		}
		if published != 1 {
			t.Fatalf("round %d: exactly one submission must publish the envelope, got %d", round, published)
		}
		if publisher.count() != 1 || publisher.attemptCount() != 1 {
			t.Fatalf("round %d: the envelope must be handed to the publisher once, got %d/%d", round, publisher.count(), publisher.attemptCount())
		}

		task := mustGet(t, box, key)
		if task.State != StatePublished || !task.Envelope.IsZero() {
			t.Fatalf("round %d: the task must end PUBLISHED without ciphertext, got %q/%d", round, task.State, len(task.Envelope.Ciphertext))
		}
		if task.EnvelopeDigest != digests[0] && task.EnvelopeDigest != digests[1] {
			t.Fatalf("round %d: the stored task must carry one of the submitted digests, got %q", round, task.EnvelopeDigest)
		}
		record := mustGetRecord(t, ledger, key)
		if record.State != acceptance.StateAccepted || record.EnvelopeDigest != task.EnvelopeDigest || record.AcceptedTime != 1000 {
			t.Fatalf("round %d: the ledger must hold the one acceptance of the stored envelope, got %q/%q/%d", round, record.State, record.EnvelopeDigest, record.AcceptedTime)
		}

		filter := bson.M{"client_msg_id": key.ClientMsgID}
		if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, filter); got != 1 {
			t.Fatalf("round %d: the duplicate key must resolve to exactly one stored task, got %d", round, got)
		}
		if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, filter); got != 1 {
			t.Fatalf("round %d: the duplicate key must resolve to exactly one ledger record, got %d", round, got)
		}
	}
}
