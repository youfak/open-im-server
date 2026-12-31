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

// This file asserts the rules the second independent review found missing:
// what a submission may do to a task that already exists, what a cancellation
// may do while another attempt is delivering, and what an acceptance without a
// task may still be answered with.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// blockingPublisher stays inside Publish until the test releases it, so a
// delivery can be observed while it is in flight.
type blockingPublisher struct {
	entered    chan struct{}
	release    chan struct{}
	enterOnce  sync.Once
	mu         sync.Mutex
	deliveries []Delivery
}

func newBlockingPublisher() *blockingPublisher {
	return &blockingPublisher{entered: make(chan struct{}), release: make(chan struct{})}
}

func (p *blockingPublisher) Publish(ctx context.Context, delivery Delivery) error {
	p.enterOnce.Do(func() { close(p.entered) })
	<-p.release
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deliveries = append(p.deliveries, delivery)
	return nil
}

func (p *blockingPublisher) waitUntilPublishing(t *testing.T) {
	t.Helper()
	select {
	case <-p.entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the publisher was never reached")
	}
}

func (p *blockingPublisher) unblock() { close(p.release) }

func (p *blockingPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.deliveries)
}

// A task that already exists must be compared with the envelope of the
// submission. A different envelope is a different message: it must be refused
// as a conflict, and the stored task must be left exactly as it was, because
// the delivery of that task belongs to the submission that created it.
func TestSubmitWithADifferentEnvelopeForAPendingTaskIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	first := testEnvelopeFor(key, "ciphertext-1")
	second := testEnvelopeFor(key, "ciphertext-2")
	mustEnqueue(t, box, key, first, 1000)

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: second, NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a different envelope for an existing task must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a conflicting submission must publish nothing, got %d", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(first) {
		t.Fatalf("the stored task must be left untouched, got %q/%q", task.State, task.Envelope.Ciphertext)
	}
	if _, err := ledger.Get(context.Background(), key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("a refused submission must not accept anything, got %v", err)
	}
}

// The same rule holds once the task is finished: a different envelope is still
// a conflict and must never look like the retry of the delivered message.
func TestSubmitWithADifferentEnvelopeForAPublishedTaskIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	first := testEnvelopeFor(key, "ciphertext-1")
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: first, NowMs: 1000}); err != nil {
		t.Fatalf("submit: %v", err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-2"), NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a different envelope for a published task must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 1 {
		t.Fatalf("the conflicting submission must publish nothing, got %d deliveries", publisher.count())
	}
}

// A cancellation must not decide the fate of a delivery that is already under
// way: while another attempt holds the lease, the cancellation is refused and
// the task keeps its ciphertext, so nothing is delivered after a cancellation
// that reported success.
func TestCancelRefusesWhileAnotherAttemptHoldsTheLease(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := newBlockingPublisher()
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")

	done := make(chan struct{})
	var submitErr error
	go func() {
		defer close(done)
		_, submitErr = driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	}()
	publisher.waitUntilPublishing(t)

	cancelOutcome, cancelErr := driver.Cancel(context.Background(), key, 1500, "deleted")
	if !errors.Is(cancelErr, ErrLeaseHeld) || cancelOutcome != 0 {
		t.Fatalf("a cancellation must be refused with ErrLeaseHeld while another attempt holds the lease, got outcome %d (%v)", cancelOutcome, cancelErr)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("a refused cancellation must leave the task and its ciphertext alone, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}

	publisher.unblock()
	<-done
	if submitErr != nil {
		t.Fatalf("the delivery must complete, got %v", submitErr)
	}
	if publisher.count() != 1 {
		t.Fatalf("the delivery must happen exactly once, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the task must end published, got %q", task.State)
	}
}

// A cancellation of a task nobody is delivering must still work, and it must
// still remove the ciphertext.
func TestCancelTakesTheLeaseOfATaskNobodyDelivers(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	if outcome, err := driver.Cancel(context.Background(), key, 1500, "deleted"); err != nil || outcome != CancelOutcomeCancelled {
		t.Fatalf("cancel: outcome %d (%v)", outcome, err)
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() {
		t.Fatalf("the cancelled task must keep no ciphertext, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if publisher.count() != 0 {
		t.Fatalf("a cancelled task must never be delivered, got %d", publisher.count())
	}
}

// An acceptance whose record was compacted can never be accepted again, and it
// no longer carries an acceptance time: answering a submission with it would
// report a success the ledger refuses.
func TestATasklessCompactedRecordIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(context.Background(), 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction: %d (%v)", n, err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 6000})
	if !errors.Is(err, acceptance.ErrNotReacceptable) {
		t.Fatalf("a compacted record must refuse the submission, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a compacted record must never be delivered, got %d", publisher.count())
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the driver must write no task at all, got %v", err)
	}
}

// A record that left the accepted state must not be answered as a success
// either: the message reached its terminal state and must never be delivered
// again.
func TestATasklessTerminalRecordIsNotDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 3000})
	if !errors.Is(err, ErrNotDeliverable) {
		t.Fatalf("a terminal record must not be delivered, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a terminal record must never be delivered, got %d", publisher.count())
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the driver must write no task at all, got %v", err)
	}
}

// An acceptance without a task must still be compared with the envelope of the
// submission: a different envelope is a conflict, not the retry of the
// accepted message.
func TestATasklessAcceptanceWithADifferentEnvelopeIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(testEnvelopeFor(key, "ciphertext-1")), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-2"), NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a different envelope for an accepted key must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a conflicting submission must publish nothing, got %d", publisher.count())
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the driver must write no task at all, got %v", err)
	}
}

// A published task whose ledger record was compacted must not be answered as a
// success: the compacted record no longer carries an acceptance time and the
// ledger itself refuses to accept the message again, so the published task
// branch must apply the same rule as a submission without a task.
func TestSubmitOfPublishedTaskWithCompactedRecordIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	mustEnqueue(t, box, key, envelope, 1200)
	mustAcquire(t, box, key, "w1", 1200, 5000)
	if applied, err := box.MarkPublished(context.Background(), key, "w1", 1500); err != nil || !applied {
		t.Fatalf("mark published: %v (%v)", applied, err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(context.Background(), 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction: %d (%v)", n, err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 6000})
	if !errors.Is(err, acceptance.ErrNotReacceptable) {
		t.Fatalf("a compacted record behind a published task must refuse the submission, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a compacted record must never be delivered, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the published task must stay published, got %q", task.State)
	}
}

// A published task whose ledger record was accepted with another envelope is a
// conflict, exactly like a taskless acceptance with a different envelope.
func TestSubmitOfPublishedTaskWithADifferentAcceptedEnvelopeIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	first := testEnvelopeFor(key, "ciphertext-1")
	second := testEnvelopeFor(key, "ciphertext-2")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(second), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	mustEnqueue(t, box, key, first, 1200)
	mustAcquire(t, box, key, "w1", 1200, 5000)
	if applied, err := box.MarkPublished(context.Background(), key, "w1", 1500); err != nil || !applied {
		t.Fatalf("mark published: %v (%v)", applied, err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: first, NowMs: 2000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a published task whose acceptance carries another envelope must be refused with ErrConflict, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a conflicting submission must publish nothing, got %d", publisher.count())
	}
}

// A published task whose ledger record left the accepted state must not be
// answered as a success: the message reached its terminal state.
func TestSubmitOfPublishedTaskWithATerminalRecordIsRefused(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 1500); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}
	mustEnqueue(t, box, key, envelope, 1200)
	mustAcquire(t, box, key, "w1", 1200, 5000)
	if applied, err := box.MarkPublished(context.Background(), key, "w1", 1500); err != nil || !applied {
		t.Fatalf("mark published: %v (%v)", applied, err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if !errors.Is(err, ErrNotDeliverable) {
		t.Fatalf("a terminal record behind a published task must not be answered as a success, got %v", err)
	}
	if res != nil {
		t.Fatalf("a refused submission must not report a result, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a terminal record must never be delivered, got %d", publisher.count())
	}
}

// leaseStealingOutbox hands the delivery lease of the first Acquire call to
// another attempt before the driver's own Acquire runs, so the driver loses
// the race after it read the task but before it took the lease.
type leaseStealingOutbox struct {
	Outbox
	stealMu sync.Mutex
	stolen  bool
}

func (b *leaseStealingOutbox) Acquire(ctx context.Context, key Key, owner string, nowMs, leaseMs int64) (bool, error) {
	b.stealMu.Lock()
	defer b.stealMu.Unlock()
	if !b.stolen {
		b.stolen = true
		if ok, err := b.Outbox.Acquire(ctx, key, "other-worker/token", nowMs, leaseMs); err != nil || !ok {
			return false, err
		}
	}
	return b.Outbox.Acquire(ctx, key, owner, nowMs, leaseMs)
}

// SubmitResult.Task is documented as the task as it is after the call. A
// submission that loses the lease race must return the task as it is now, not
// the snapshot taken before its Acquire attempt.
func TestSubmissionResultCarriesTheReloadedTaskWhenTheLeaseIsHeldElsewhere(t *testing.T) {
	box := &leaseStealingOutbox{Outbox: newTestOutbox(t)}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if res == nil || res.Task == nil {
		t.Fatalf("the submission must return the task, got %+v", res)
	}
	if res.Published || publisher.count() != 0 {
		t.Fatalf("this call did not take the lease and must not publish, got %v/%d", res.Published, publisher.count())
	}
	if res.Task.LeaseOwner != "other-worker/token" || res.Task.LeaseUntil != 6000 {
		t.Fatalf("the result must carry the task as it is after the call, got lease %q/%d", res.Task.LeaseOwner, res.Task.LeaseUntil)
	}
}
