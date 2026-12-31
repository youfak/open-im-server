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

// This file closes the real Mongo coverage gaps the red-green pass found in
// ADR 0032 §16.4:
//
//   - the business-key conflict of the driver (driver.go Submit) is reached
//     sequentially when a task already exists with a different envelope; the
//     concurrent slice only reached the duplicate key conflict of the storage
//     layer (mongo.go Enqueue);
//   - a transient ledger failure must leave the task PENDING, never cancelled
//     and never delivered, and one recovery run must finish it;
//   - a PUBLISHED task whose ledger record is TERMINAL or COMPACTED must never
//     be delivered again, revived, or answered as a success;
//   - several workers recovering at the same moment must deliver each task
//     once and each report only what it actually did;
//   - the MaxPending capacity check refuses a submission without writing
//     anything, and a concurrent race against the soft limit stays consistent.
//
// Every assertion pins down behaviour the driver already documents. No
// production code is touched and no missing endpoint is reported as a PASS.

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
)

// deliveryCountsByKey returns how many times each business key was handed to
// the publisher, so a test can assert a delivery count per key instead of only
// the total.
func deliveryCountsByKey(p *recordingPublisher) map[Key]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	counts := make(map[Key]int, len(p.deliveries))
	for _, delivery := range p.deliveries {
		counts[delivery.Key]++
	}
	return counts
}

// TestSubmitWithADifferentEnvelopeForAnExistingMongoTaskIsRefused drives the
// business-key conflict branch of the driver on the real Mongo outbox and the
// real Mongo acceptance ledger. The task exists already and the submission
// carries another envelope, so the driver refuses the submission itself; the
// stored task is not overwritten, no acceptance is recorded, nothing is
// published, and neither collection gains or loses a document.
func TestSubmitWithADifferentEnvelopeForAnExistingMongoTaskIsRefused(t *testing.T) {
	ctx := context.Background()
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	// A PENDING task whose envelope differs from the submission is a conflict.
	pendingKey := testKey("pending-conflict")
	pendingFirst := testEnvelopeFor(pendingKey, "ciphertext-pending-first")
	pendingSecond := testEnvelopeFor(pendingKey, "ciphertext-pending-second")
	mustEnqueue(t, box, pendingKey, pendingFirst, 1000)
	beforePending := mustGet(t, box, pendingKey)

	res, err := driver.Submit(ctx, SubmitRequest{Key: pendingKey, Envelope: pendingSecond, NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a different envelope for an existing pending task must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a conflicting submission must not report any success field, got %+v", res)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("a conflicting submission must publish nothing, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	afterPending := mustGet(t, box, pendingKey)
	if afterPending.State != StatePending || !afterPending.Envelope.Equal(pendingFirst) || afterPending.EnvelopeDigest != beforePending.EnvelopeDigest {
		t.Fatalf("a conflicting submission must leave the stored pending task untouched, got %q/%q/%q", afterPending.State, afterPending.Envelope.Ciphertext, afterPending.EnvelopeDigest)
	}
	var rawPending bson.M
	if err := outboxDB.Collection(taskCollectionName).FindOne(ctx, bson.M{"client_msg_id": pendingKey.ClientMsgID}).Decode(&rawPending); err != nil {
		t.Fatalf("read the stored pending task document: %v", err)
	}
	if rawPending["envelope_digest"] != digestOf(pendingFirst) || rawPending["state"] != string(StatePending) {
		t.Fatalf("the stored pending task must not be overwritten, got digest=%v state=%v", rawPending["envelope_digest"], rawPending["state"])
	}
	if _, err := ledger.Get(ctx, pendingKey); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("a conflicting submission must not accept anything, got %v", err)
	}

	// A PUBLISHED task whose envelope differs is the same conflict, and the
	// delivered message must not be accepted or delivered again.
	publishedKey := testKey("published-conflict")
	publishedFirst := testEnvelopeFor(publishedKey, "ciphertext-published-first")
	publishedSecond := testEnvelopeFor(publishedKey, "ciphertext-published-second")
	if _, err := driver.Submit(ctx, SubmitRequest{Key: publishedKey, Envelope: publishedFirst, NowMs: 1000}); err != nil {
		t.Fatalf("submit the published message: %v", err)
	}
	beforeRecord := mustGetRecord(t, ledger, publishedKey)
	publisherBefore := publisher.count()
	if publisherBefore != 1 {
		t.Fatalf("the published message must be delivered once, got %d", publisherBefore)
	}

	res, err = driver.Submit(ctx, SubmitRequest{Key: publishedKey, Envelope: publishedSecond, NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a different envelope for an existing published task must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a conflicting submission must not report any success field, got %+v", res)
	}
	if publisher.count() != publisherBefore {
		t.Fatalf("a conflicting submission must not publish again, got %d deliveries", publisher.count())
	}
	afterPublished := mustGet(t, box, publishedKey)
	if afterPublished.State != StatePublished || !afterPublished.Envelope.IsZero() {
		t.Fatalf("the stored published task must stay published without ciphertext, got %q/%d", afterPublished.State, len(afterPublished.Envelope.Ciphertext))
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, publishedKey), beforeRecord) {
		t.Fatalf("a conflicting submission must not change the acceptance record")
	}

	// Neither collection gains or loses a document: one task per key, one
	// ledger record only for the published key.
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{"client_msg_id": pendingKey.ClientMsgID}); got != 1 {
		t.Fatalf("the conflicting submission must keep exactly one task for the pending key, got %d", got)
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{"client_msg_id": publishedKey.ClientMsgID}); got != 1 {
		t.Fatalf("the conflicting submission must keep exactly one task for the published key, got %d", got)
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 2 {
		t.Fatalf("the outbox must hold exactly the two tasks, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{"client_msg_id": pendingKey.ClientMsgID}); got != 0 {
		t.Fatalf("the conflicting pending submission must write no ledger record, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{"client_msg_id": publishedKey.ClientMsgID}); got != 1 {
		t.Fatalf("the published key must keep exactly one ledger record, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 1 {
		t.Fatalf("the ledger must hold exactly one record, got %d", got)
	}
}

// TestAcceptTransientFailureWithMongoOutboxAndLedgerKeepsTaskPendingAndRecoverable
// injects one transient ledger failure after the task became durable on the
// real Mongo outbox and asserts that the task stays PENDING with its envelope,
// is neither cancelled nor delivered, gains no retry attempt, and is finished
// once by a later recovery run.
func TestAcceptTransientFailureWithMongoOutboxAndLedgerKeepsTaskPendingAndRecoverable(t *testing.T) {
	ctx := context.Background()
	box, inner, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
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
		t.Fatalf("a transient acceptance failure must not cancel or finish the task, got %q", task.State)
	}
	if task.PublishedAt != 0 || task.CancelledAt != 0 || task.CancelReason != "" || task.PublishStartedAt != 0 || task.LeaseOwner != "" || task.LeaseUntil != 0 {
		t.Fatalf("a transient acceptance failure must not advance the task, got publishedAt=%d cancelledAt=%d cancelReason=%q publishStartedAt=%d lease=%q/%d", task.PublishedAt, task.CancelledAt, task.CancelReason, task.PublishStartedAt, task.LeaseOwner, task.LeaseUntil)
	}
	if !task.Envelope.Equal(envelope) || task.EnvelopeDigest != digestOf(envelope) {
		t.Fatalf("the pending task must keep its envelope and digest for the recovery run")
	}
	if task.Attempts != 0 || task.NextAttemptAt != 1000 || task.LastError != "" {
		t.Fatalf("an acceptance failure is not a failed publish attempt, got attempts=%d nextAttemptAt=%d lastError=%q", task.Attempts, task.NextAttemptAt, task.LastError)
	}
	if pending, err := box.CountPending(ctx); err != nil || pending != 1 {
		t.Fatalf("the task must stay pending after the transient failure, got %d (%v)", pending, err)
	}
	if _, err := inner.Get(ctx, key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("the ledger must hold no acceptance after the failed write, got %v", err)
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 1 {
		t.Fatalf("the outbox must hold exactly one pending task document, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 0 {
		t.Fatalf("the failed acceptance must write no ledger record, got %d", got)
	}

	report, err := driver.Recover(ctx, 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Published != 1 || report.Cancelled != 0 || report.Failed != 0 {
		t.Fatalf("recovery must finish the task that failed to accept, got %+v", report)
	}
	if publisher.count() != 1 || publisher.attemptCount() != 1 {
		t.Fatalf("recovery must publish exactly once, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if !publisher.last().Envelope.Equal(envelope) {
		t.Fatalf("recovery must publish the stored envelope")
	}
	task = mustGet(t, box, key)
	if task.State != StatePublished || task.PublishedAt != 1000 || task.CancelledAt != 0 || !task.Envelope.IsZero() {
		t.Fatalf("the recovered task must end PUBLISHED without ciphertext, got %q/%d/%d", task.State, task.PublishedAt, task.CancelledAt)
	}
	record, err := inner.Get(ctx, key)
	if err != nil {
		t.Fatalf("recovery must record the first acceptance: %v", err)
	}
	if record.State != acceptance.StateAccepted || record.AcceptedTime != 1000 || record.EnvelopeDigest != digestOf(envelope) {
		t.Fatalf("the ledger must hold the first acceptance of the recovered message, got %q/%d/%q", record.State, record.AcceptedTime, record.EnvelopeDigest)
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
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 1 {
		t.Fatalf("the outbox must still hold exactly one task document, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 1 {
		t.Fatalf("the ledger must hold exactly one record after recovery, got %d", got)
	}
}

// TestPublishedTaskWithTerminalOrCompactedRecordWithMongoOutboxAndLedger is
// the real Mongo combination of a PUBLISHED delivery task and a ledger record
// that left ACCEPTED: TERMINAL and COMPACTED. Neither may ever be delivered
// again, neither task may be revived, and a resubmission follows the existing
// checkRecord rules: ErrNotDeliverable for a terminal record and
// acceptance.ErrNotReacceptable for a compacted one.
func TestPublishedTaskWithTerminalOrCompactedRecordWithMongoOutboxAndLedger(t *testing.T) {
	ctx := context.Background()
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	// A published task whose ledger record was compacted.
	compactedKey := testKey("compacted")
	compactedEnvelope := testEnvelopeFor(compactedKey, "ciphertext-compacted")
	if _, err := ledger.Accept(ctx, acceptance.AcceptRequest{Key: compactedKey, EnvelopeDigest: digestOf(compactedEnvelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept the compacted record: %v", err)
	}
	mustEnqueue(t, box, compactedKey, compactedEnvelope, 1000)
	mustAcquire(t, box, compactedKey, "w1", 1000, 5000)
	if applied, err := box.MarkPublished(ctx, compactedKey, "w1", 1500); err != nil || !applied {
		t.Fatalf("mark the compacted task published: %v (%v)", applied, err)
	}
	if err := ledger.MarkTerminal(ctx, compactedKey, 2000); err != nil {
		t.Fatalf("mark the compacted record terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(ctx, 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction must compact the one terminal record, got %d (%v)", n, err)
	}

	// A published task whose ledger record is terminal.
	terminalKey := testKey("terminal")
	terminalEnvelope := testEnvelopeFor(terminalKey, "ciphertext-terminal")
	if _, err := ledger.Accept(ctx, acceptance.AcceptRequest{Key: terminalKey, EnvelopeDigest: digestOf(terminalEnvelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept the terminal record: %v", err)
	}
	mustEnqueue(t, box, terminalKey, terminalEnvelope, 1000)
	mustAcquire(t, box, terminalKey, "w1", 1000, 5000)
	if applied, err := box.MarkPublished(ctx, terminalKey, "w1", 1500); err != nil || !applied {
		t.Fatalf("mark the terminal task published: %v (%v)", applied, err)
	}
	if err := ledger.MarkTerminal(ctx, terminalKey, 2000); err != nil {
		t.Fatalf("mark the terminal record terminal: %v", err)
	}

	beforeCompacted := mustGetRecord(t, ledger, compactedKey)
	beforeTerminal := mustGetRecord(t, ledger, terminalKey)
	if beforeCompacted.State != acceptance.StateCompacted || beforeCompacted.CompactedAt == 0 {
		t.Fatalf("the ledger record must be compacted, got %q/%d", beforeCompacted.State, beforeCompacted.CompactedAt)
	}
	if beforeTerminal.State != acceptance.StateTerminal || beforeTerminal.TerminalAt != 2000 {
		t.Fatalf("the ledger record must be terminal, got %q/%d", beforeTerminal.State, beforeTerminal.TerminalAt)
	}
	for _, key := range []Key{compactedKey, terminalKey} {
		task := mustGet(t, box, key)
		if task.State != StatePublished || !task.Envelope.IsZero() || task.PublishedAt != 1500 {
			t.Fatalf("task %q must be published without ciphertext, got %q/%d/%d", key.ClientMsgID, task.State, len(task.Envelope.Ciphertext), task.PublishedAt)
		}
	}

	res, err := driver.Submit(ctx, SubmitRequest{Key: compactedKey, Envelope: compactedEnvelope, NowMs: 6000})
	if !errors.Is(err, acceptance.ErrNotReacceptable) {
		t.Fatalf("a compacted record behind a published task must refuse the submission with ErrNotReacceptable, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report any success field, got %+v", res)
	}
	res, err = driver.Submit(ctx, SubmitRequest{Key: terminalKey, Envelope: terminalEnvelope, NowMs: 6000})
	if !errors.Is(err, ErrNotDeliverable) {
		t.Fatalf("a terminal record behind a published task must refuse the submission with ErrNotDeliverable, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report any success field, got %+v", res)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("neither record may ever be delivered, got %d/%d", publisher.count(), publisher.attemptCount())
	}

	report, err := driver.Recover(ctx, 6000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 0 || report.Published != 0 || report.Cancelled != 0 || report.Failed != 0 {
		t.Fatalf("a finished task must not be recovered, got %+v", report)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("recovery must deliver nothing for a finished task, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	for _, key := range []Key{compactedKey, terminalKey} {
		task := mustGet(t, box, key)
		if task.State != StatePublished || task.PublishedAt != 1500 || task.CancelledAt != 0 || !task.Envelope.IsZero() {
			t.Fatalf("task %q must stay published and unrevived, got %q/%d/%d/%d", key.ClientMsgID, task.State, task.PublishedAt, task.CancelledAt, len(task.Envelope.Ciphertext))
		}
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, compactedKey), beforeCompacted) {
		t.Fatalf("the refused submission and the recovery run must not change the compacted record")
	}
	if !reflect.DeepEqual(mustGetRecord(t, ledger, terminalKey), beforeTerminal) {
		t.Fatalf("the refused submission and the recovery run must not change the terminal record")
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 2 {
		t.Fatalf("the outbox must keep exactly the two tasks, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 2 {
		t.Fatalf("the ledger must keep exactly the two records, got %d", got)
	}
}

// TestConcurrentRecoverWorkersWithMongoOutboxAndLedgerDeliverEachTaskOnce runs
// several recovery workers at the same moment on the real Mongo outbox and the
// real Mongo acceptance ledger. Each due task must be claimed, delivered and
// counted exactly once across all workers, no task may be delivered twice, and
// no worker may count the work of another one.
func TestConcurrentRecoverWorkersWithMongoOutboxAndLedgerDeliverEachTaskOnce(t *testing.T) {
	ctx := context.Background()
	const rounds = 3
	const tasksPerRound = 12
	const workers = 6
	box, ledger, outboxDB, _ := newRealMongoOutboxAndLedgerWithHandles(t)

	for round := 0; round < rounds; round++ {
		publisher := &recordingPublisher{}
		keys := make([]Key, 0, tasksPerRound)
		before := make(map[Key]*acceptance.Record, tasksPerRound)
		for i := 0; i < tasksPerRound; i++ {
			key := testKey("recover-" + strconv.Itoa(round) + "-" + strconv.Itoa(i))
			envelope := testEnvelopeFor(key, "ciphertext-"+strconv.Itoa(round)+"-"+strconv.Itoa(i))
			seedAcceptedPendingTask(t, box, ledger, key, envelope, 1000)
			before[key] = mustGetRecord(t, ledger, key)
			keys = append(keys, key)
		}

		reports := make([]RecoverReport, workers)
		errs := make([]error, workers)
		drivers := make([]*Driver, workers)
		for w := 0; w < workers; w++ {
			cfg := testConfig()
			cfg.Owner = "worker-" + strconv.Itoa(w)
			drivers[w] = newTestDriver(t, box, ledger, publisher, cfg)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				<-start
				reports[w], errs[w] = drivers[w].Recover(ctx, 1000, tasksPerRound)
			}(w)
		}
		close(start)
		wg.Wait()

		scanned, published, other := 0, 0, 0
		for w := 0; w < workers; w++ {
			if errs[w] != nil {
				t.Fatalf("round %d: worker %d recover: %v", round, w, errs[w])
			}
			assertRecoverInvariant(t, reports[w])
			if reports[w].Published > reports[w].Scanned {
				t.Fatalf("round %d: worker %d must not report more published than scanned, got %+v", round, w, reports[w])
			}
			scanned += reports[w].Scanned
			published += reports[w].Published
			other += reports[w].Cancelled + reports[w].Retried + reports[w].Skipped + reports[w].Duplicated + reports[w].Failed
		}
		if scanned != tasksPerRound || published != tasksPerRound || other != 0 {
			t.Fatalf("round %d: every task must be scanned and published once across the workers, got scanned=%d published=%d other=%d reports=%+v", round, scanned, published, other, reports)
		}
		if publisher.count() != tasksPerRound || publisher.attemptCount() != tasksPerRound {
			t.Fatalf("round %d: every task must be handed to the publisher once, got %d deliveries in %d attempts", round, publisher.count(), publisher.attemptCount())
		}
		counts := deliveryCountsByKey(publisher)
		for _, key := range keys {
			if counts[key] != 1 {
				t.Fatalf("round %d: task %q must be delivered exactly once, got %d", round, key.ClientMsgID, counts[key])
			}
			task := mustGet(t, box, key)
			if task.State != StatePublished || task.PublishedAt != 1000 || !task.Envelope.IsZero() {
				t.Fatalf("round %d: task %q must end PUBLISHED without ciphertext, got %q/%d/%d", round, key.ClientMsgID, task.State, task.PublishedAt, len(task.Envelope.Ciphertext))
			}
			if !reflect.DeepEqual(mustGetRecord(t, ledger, key), before[key]) {
				t.Fatalf("round %d: recovery must not change the acceptance record of %q", round, key.ClientMsgID)
			}
		}
		if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{"state": string(StatePending)}); got != 0 {
			t.Fatalf("round %d: no task may stay pending, got %d", round, got)
		}
	}
}

// TestFullOutboxRefusesSubmissionWithMongoOutboxAndLedger asserts on the real
// Mongo outbox and ledger that a submission refused by MaxPending writes
// nothing, accepts nothing and publishes nothing, and that the same submission
// succeeds once the pending task is delivered.
func TestFullOutboxRefusesSubmissionWithMongoOutboxAndLedger(t *testing.T) {
	ctx := context.Background()
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	cfg := testConfig()
	cfg.MaxPending = 1
	driver := newTestDriver(t, box, ledger, publisher, cfg)

	other := testKey("other")
	otherEnvelope := testEnvelopeFor(other, "ciphertext-other")
	mustEnqueue(t, box, other, otherEnvelope, 1000)

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("a full outbox must refuse the submission with ErrCapacity, got %v", err)
	}
	if res != nil {
		t.Fatalf("a capacity refusal must not report any success field, got %+v", res)
	}
	if _, err := box.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a capacity refusal must write no task, got %v", err)
	}
	if _, err := ledger.Get(ctx, key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("a capacity refusal must not accept anything, got %v", err)
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("a capacity refusal must publish nothing, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{"client_msg_id": key.ClientMsgID}); got != 0 {
		t.Fatalf("a capacity refusal must write no task document, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 0 {
		t.Fatalf("a capacity refusal must write no ledger record, got %d", got)
	}

	// Once the pending task is delivered, the capacity is free again and the
	// same submission succeeds.
	if _, err := driver.Submit(ctx, SubmitRequest{Key: other, Envelope: otherEnvelope, NowMs: 2000}); err != nil {
		t.Fatalf("deliver the pending task: %v", err)
	}
	if pending, err := box.CountPending(ctx); err != nil || pending != 0 {
		t.Fatalf("the delivered task must leave no pending task, got %d (%v)", pending, err)
	}
	res, err = driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 3000})
	if err != nil {
		t.Fatalf("the submission must succeed once the capacity is free: %v", err)
	}
	if !res.Accepted || !res.Published {
		t.Fatalf("the submission must accept and publish once, got %v/%v", res.Accepted, res.Published)
	}
	if publisher.count() != 2 || publisher.attemptCount() != 2 {
		t.Fatalf("both messages must be published once, got %d/%d", publisher.count(), publisher.attemptCount())
	}
}

// TestConcurrentSubmitsAgainstMongoPendingCapacity asserts two capacity
// boundaries on the real Mongo outbox and ledger: concurrent submissions made
// while an unrelated pending task fills the capacity are all refused without
// writing anything, and concurrent submissions made once the capacity is free
// stay consistent under the documented soft limit — every outcome is either a
// full success or a clean refusal, and both collections agree with the number
// of accepted messages.
func TestConcurrentSubmitsAgainstMongoPendingCapacity(t *testing.T) {
	ctx := context.Background()
	const submitters = 8
	box, ledger, outboxDB, ledgerDB := newRealMongoOutboxAndLedgerWithHandles(t)
	publisher := &recordingPublisher{}
	cfg := testConfig()
	cfg.MaxPending = 1
	driver := newTestDriver(t, box, ledger, publisher, cfg)

	type outcome struct {
		key Key
		res *SubmitResult
		err error
	}

	blocker := testKey("blocker")
	blockerEnvelope := testEnvelopeFor(blocker, "ciphertext-blocker")
	mustEnqueue(t, box, blocker, blockerEnvelope, 1000)

	// While one pending task fills the capacity, every concurrent submission
	// must be refused cleanly and must write nothing.
	fullResults := make(chan outcome, submitters)
	startFull := make(chan struct{})
	var fullWG sync.WaitGroup
	for i := 0; i < submitters; i++ {
		key := testKey("full-" + strconv.Itoa(i))
		envelope := testEnvelopeFor(key, "ciphertext-"+strconv.Itoa(i))
		fullWG.Add(1)
		go func(key Key, envelope Envelope) {
			defer fullWG.Done()
			<-startFull
			res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
			fullResults <- outcome{key: key, res: res, err: err}
		}(key, envelope)
	}
	close(startFull)
	fullWG.Wait()
	close(fullResults)

	for got := range fullResults {
		if !errors.Is(got.err, ErrCapacity) {
			t.Fatalf("a submission against a full outbox must be refused with ErrCapacity, got %v", got.err)
		}
		if got.res != nil {
			t.Fatalf("a capacity refusal must not report any success field, got %+v", got.res)
		}
		if _, err := box.Get(ctx, got.key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a capacity refusal must write no task for %q, got %v", got.key.ClientMsgID, err)
		}
		if _, err := ledger.Get(ctx, got.key); !errors.Is(err, acceptance.ErrNotFound) {
			t.Fatalf("a capacity refusal must accept nothing for %q, got %v", got.key.ClientMsgID, err)
		}
	}
	if publisher.count() != 0 || publisher.attemptCount() != 0 {
		t.Fatalf("the refused submissions must publish nothing, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != 1 {
		t.Fatalf("the outbox must hold only the blocking task, got %d", got)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != 0 {
		t.Fatalf("a capacity refusal must write no ledger record, got %d", got)
	}

	// Free the capacity, then race the soft limit again. The count and the
	// enqueue are two operations, so more than one submission may pass the
	// check; every submission must still end in either a full success or a
	// clean refusal, and both collections must agree with the successes.
	if _, err := driver.Submit(ctx, SubmitRequest{Key: blocker, Envelope: blockerEnvelope, NowMs: 2000}); err != nil {
		t.Fatalf("deliver the blocking task: %v", err)
	}
	if pending, err := box.CountPending(ctx); err != nil || pending != 0 {
		t.Fatalf("the delivered blocking task must leave no pending task, got %d (%v)", pending, err)
	}

	raceResults := make(chan outcome, submitters)
	startRace := make(chan struct{})
	var raceWG sync.WaitGroup
	for i := 0; i < submitters; i++ {
		key := testKey("race-" + strconv.Itoa(i))
		envelope := testEnvelopeFor(key, "ciphertext-"+strconv.Itoa(i))
		raceWG.Add(1)
		go func(key Key, envelope Envelope) {
			defer raceWG.Done()
			<-startRace
			res, err := driver.Submit(ctx, SubmitRequest{Key: key, Envelope: envelope, NowMs: 3000})
			raceResults <- outcome{key: key, res: res, err: err}
		}(key, envelope)
	}
	close(startRace)
	raceWG.Wait()
	close(raceResults)

	accepted := 0
	for got := range raceResults {
		switch {
		case got.err == nil:
			if got.res == nil || !got.res.Accepted || !got.res.Published || got.res.Task == nil {
				t.Fatalf("a submission that passed the capacity check must accept and publish its message, got %+v", got.res)
			}
			accepted++
		case errors.Is(got.err, ErrCapacity):
			if got.res != nil {
				t.Fatalf("a capacity refusal must not report any success field, got %+v", got.res)
			}
			if _, err := box.Get(ctx, got.key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a capacity refusal must write no task for %q, got %v", got.key.ClientMsgID, err)
			}
			if _, err := ledger.Get(ctx, got.key); !errors.Is(err, acceptance.ErrNotFound) {
				t.Fatalf("a capacity refusal must accept nothing for %q, got %v", got.key.ClientMsgID, err)
			}
		default:
			t.Fatalf("an unexpected submission error for %q: %v", got.key.ClientMsgID, got.err)
		}
	}
	if accepted == 0 {
		t.Fatalf("the capacity check must let at least one submission through, got none")
	}
	if publisher.count() != 1+accepted || publisher.attemptCount() != 1+accepted {
		t.Fatalf("every accepted submission must publish once together with the blocking task, got %d deliveries in %d attempts for %d race successes", publisher.count(), publisher.attemptCount(), accepted)
	}
	counts := deliveryCountsByKey(publisher)
	if len(counts) != 1+accepted {
		t.Fatalf("every accepted submission must deliver its own key once, got %d distinct keys for %d accepted messages", len(counts), 1+accepted)
	}
	for key, n := range counts {
		if n != 1 {
			t.Fatalf("key %q must be delivered once, got %d", key.ClientMsgID, n)
		}
	}
	if got := countRawDocuments(t, ctx, outboxDB, taskCollectionName, bson.M{}); got != int64(1+accepted) {
		t.Fatalf("the outbox must hold one task per accepted message, got %d for %d accepted", got, 1+accepted)
	}
	if got := countRawDocuments(t, ctx, ledgerDB, acceptanceMongoLedgerCollection, bson.M{}); got != int64(1+accepted) {
		t.Fatalf("the ledger must hold one record per accepted message, got %d for %d accepted", got, 1+accepted)
	}
}
