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

// This file asserts the publish-start fence and the explicit cancellation
// outcome: once an attempt began handing the envelope to the publisher, a
// cancellation can no longer promise that nothing will be delivered, and an
// attempt whose lease was taken over before it started publishing must not
// publish at all. It also asserts that a recovery run counts only what it
// actually did.

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// assertRecoverInvariant checks that every scanned task of a recovery run is
// counted in exactly one outcome bucket.
func assertRecoverInvariant(t *testing.T, report RecoverReport) {
	t.Helper()
	sum := report.Published + report.Cancelled + report.Retried +
		report.Skipped + report.Duplicated + report.Failed
	if report.Scanned != sum {
		t.Fatalf("every scanned task must be counted exactly once: scanned %d, outcomes %d (%+v)", report.Scanned, sum, report)
	}
}

// takeoverBeforePublishOutbox lets an old attempt take its lease and then
// loses it to another attempt right before the publish start is recorded.
type takeoverBeforePublishOutbox struct {
	Outbox
	key     Key
	token   string
	stealAt int64
	mu      sync.Mutex
	done    bool
}

func (b *takeoverBeforePublishOutbox) MarkPublishStarted(ctx context.Context, key Key, owner string, nowMs int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.done && key == b.key {
		b.done = true
		ok, err := b.Outbox.Acquire(ctx, key, b.token, b.stealAt, 5000)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("test: the takeover could not take the lease")
		}
	}
	return b.Outbox.MarkPublishStarted(ctx, key, owner, nowMs)
}

// Once the lease was taken over before the attempt recorded its publish start,
// the old holder must be refused with ErrLeaseLost and the publisher must
// receive nothing: the attempt that holds the lease now is the only one that
// may publish.
func TestPublishStartFenceRefusesAnOldHolderAndLetsTheNewHolderPublish(t *testing.T) {
	box := &takeoverBeforePublishOutbox{Outbox: newTestOutbox(t), token: takeoverToken, stealAt: 6000}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	box.key = key

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("an attempt whose lease was taken over before publishing must be refused with ErrLeaseLost, got %v", err)
	}
	if res != nil && res.Published {
		t.Fatalf("the refused attempt must not claim the task was published, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("a fenced out attempt must not publish, got %d deliveries", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.PublishStartedAt != 0 {
		t.Fatalf("the refused attempt must not record a publish start, got %d", task.PublishStartedAt)
	}
	if task.LeaseOwner != takeoverToken || task.LeaseUntil != 11000 {
		t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
	}

	// The attempt that holds the lease now starts and publishes the task.
	report, err := driver.Recover(context.Background(), 11000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Published != 1 {
		t.Fatalf("the new holder must publish the task once, got %+v", report)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope must be published once by the new holder, got %d", publisher.count())
	}
	task = mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the published task must lose its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.PublishStartedAt != 11000 {
		t.Fatalf("the new holder must record its publish start, got %d", task.PublishStartedAt)
	}
}

// failingMarkStartedOutbox refuses to record the publish start, so the
// attempt must return the error and publish nothing.
type failingMarkStartedOutbox struct {
	Outbox
	err error
}

func (b *failingMarkStartedOutbox) MarkPublishStarted(ctx context.Context, key Key, owner string, nowMs int64) error {
	return b.err
}

func TestMarkPublishStartedFailurePublishesNothing(t *testing.T) {
	base := newTestOutbox(t)
	box := &failingMarkStartedOutbox{Outbox: base, err: errors.New("outbox: storage unavailable")}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err == nil {
		t.Fatalf("a publish start that cannot be recorded must be reported")
	}
	if res != nil && res.Published {
		t.Fatalf("nothing may be reported as published, got %+v", res)
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published after a failed publish start, got %d", publisher.count())
	}
	task := mustGet(t, base, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) || task.PublishStartedAt != 0 {
		t.Fatalf("the task must stay pending with its envelope and no publish start, got %q/%d/%d", task.State, len(task.Envelope.Ciphertext), task.PublishStartedAt)
	}
}

// A cancellation of a task that never began publishing reports that nothing
// can be delivered, and a second cancellation is reported as already done.
func TestCancelReportsCancelledAndAlreadyCancelled(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	outcome, err := driver.Cancel(context.Background(), key, 1500, "deleted")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if outcome != CancelOutcomeCancelled {
		t.Fatalf("a task that never began publishing must report CancelOutcomeCancelled, got %d", outcome)
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() || task.CancelReason != "deleted" || task.CancelledAt != 1500 {
		t.Fatalf("the cancelled task must lose its envelope and keep its reason, got %q/%d/%q/%d", task.State, len(task.Envelope.Ciphertext), task.CancelReason, task.CancelledAt)
	}

	outcome, err = driver.Cancel(context.Background(), key, 2500, "again")
	if err != nil {
		t.Fatalf("a second cancel: %v", err)
	}
	if outcome != CancelOutcomeAlreadyCancelled {
		t.Fatalf("a second cancel must report CancelOutcomeAlreadyCancelled, got %d", outcome)
	}
	task = mustGet(t, box, key)
	if task.CancelReason != "deleted" || task.CancelledAt != 1500 {
		t.Fatalf("a second cancel must keep the first reason and time, got %q/%d", task.CancelReason, task.CancelledAt)
	}
	if publisher.count() != 0 {
		t.Fatalf("a cancelled task must never be delivered, got %d", publisher.count())
	}
}

// Cancelling a published task is refused: what happens to the message
// afterwards is the consumer side, not the outbox.
func TestCancelReportsNotPendingForAPublishedTask(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000}); err != nil {
		t.Fatalf("submit: %v", err)
	}
	outcome, err := driver.Cancel(context.Background(), key, 2000, "deleted")
	if !errors.Is(err, ErrNotPending) {
		t.Fatalf("cancelling a published task must be ErrNotPending, got %v", err)
	}
	if outcome == CancelOutcomeCancelled || outcome == CancelOutcomeDeliveryPossible {
		t.Fatalf("a refused cancellation must not report a success outcome, got %d", outcome)
	}
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the published task must stay published, got %q", task.State)
	}
}

// A cancellation while another attempt holds an unexpired lease is refused
// with ErrLeaseHeld and leaves the task and its ciphertext untouched.
func TestCancelReportsLeaseHeldWhileAnotherAttemptHoldsTheLease(t *testing.T) {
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

	outcome, err := driver.Cancel(context.Background(), key, 1500, "deleted")
	if !errors.Is(err, ErrLeaseHeld) {
		t.Fatalf("cancelling while another attempt holds the lease must be ErrLeaseHeld, got %v", err)
	}
	if outcome == CancelOutcomeCancelled || outcome == CancelOutcomeDeliveryPossible || outcome == CancelOutcomeAlreadyCancelled {
		t.Fatalf("a refused cancellation must not report an outcome, got %d", outcome)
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
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the task must end published, got %q", task.State)
	}
}

// The reproduction of the review finding: a cancellation takes the expired
// lease of an attempt that is still inside Publish. The task is cancelled and
// its ciphertext removed, but the outcome must report that a delivery is
// possible instead of claiming nothing was delivered.
func TestCancelReportsDeliveryPossibleForAnInFlightPublish(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := newBlockingPublisher()
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")

	type outcome struct {
		res *SubmitResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
		done <- outcome{res: res, err: err}
	}()
	publisher.waitUntilPublishing(t)

	// The lease taken at 1000 expires at 6000; the cancellation at 7000 takes
	// it over while the publish is still in flight.
	cancelOutcome, err := driver.Cancel(context.Background(), key, 7000, "deleted")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if cancelOutcome != CancelOutcomeDeliveryPossible {
		t.Fatalf("a cancellation after a publish attempt began must report CancelOutcomeDeliveryPossible, got %d", cancelOutcome)
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() {
		t.Fatalf("the cancelled task must lose its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.PublishStartedAt != 1000 {
		t.Fatalf("the publish start of the attempt must be kept, got %d", task.PublishStartedAt)
	}

	publisher.unblock()
	got := <-done
	if !errors.Is(got.err, ErrNotPending) {
		t.Fatalf("the in-flight attempt must be refused when it tries to finish a cancelled task, got %v", got.err)
	}
	if got.res != nil && got.res.Published {
		t.Fatalf("the in-flight attempt must not report the task as published, got %+v", got.res)
	}
	if publisher.count() != 1 {
		t.Fatalf("the in-flight publish is the delivery that may have happened, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StateCancelled || !task.Envelope.IsZero() {
		t.Fatalf("the cancelled task must stay cancelled without ciphertext, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
}

// delayedPublishStartOutbox records the publish start of a pre-existing lease
// inside the Acquire of the cancellation, so the snapshot the cancellation read
// before taking the lease is stale by the time it decides.
type delayedPublishStartOutbox struct {
	Outbox
	key     Key
	prior   string
	startAt int64
	mu      sync.Mutex
	done    bool
}

func (b *delayedPublishStartOutbox) Acquire(ctx context.Context, key Key, owner string, nowMs, leaseMs int64) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.done && key == b.key {
		b.done = true
		if err := b.Outbox.MarkPublishStarted(ctx, key, b.prior, b.startAt); err != nil {
			return false, err
		}
	}
	return b.Outbox.Acquire(ctx, key, owner, nowMs, leaseMs)
}

// A cancellation must re-read the task after taking the lease: the snapshot
// from before Acquire may predate the publish start of another attempt.
func TestCancelRereadsTheTaskAfterTakingTheLease(t *testing.T) {
	base := newTestOutbox(t)
	key := testKey("m1")
	box := &delayedPublishStartOutbox{Outbox: base, key: key, prior: "prior/token", startAt: 1500}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
	mustAcquire(t, base, key, "prior/token", 1000, 500) // expires at 1500

	outcome, err := driver.Cancel(context.Background(), key, 2000, "deleted")
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if outcome != CancelOutcomeDeliveryPossible {
		t.Fatalf("a publish start recorded between the snapshot and the lease must be seen, got %d", outcome)
	}
	task := mustGet(t, base, key)
	if task.State != StateCancelled || task.PublishStartedAt != 1500 || !task.Envelope.IsZero() {
		t.Fatalf("the cancelled task must keep the publish start and lose its envelope, got %q/%d/%d", task.State, task.PublishStartedAt, len(task.Envelope.Ciphertext))
	}
}

// failingMarkPublishedOutbox always refuses the terminal write with a storage
// error, to exercise the Failed bucket of a recovery run.
type failingMarkPublishedOutbox struct {
	Outbox
	err error
}

func (b *failingMarkPublishedOutbox) MarkPublished(ctx context.Context, key Key, owner string, nowMs int64) (bool, error) {
	return false, b.err
}

// A recovery run whose publish succeeded but whose terminal write failed with
// a storage error must count the task as failed, not as retried: nothing was
// rescheduled and nothing recorded the delivery.
func TestRecoverCountsAFailedTerminalWriteAsFailed(t *testing.T) {
	base := newTestOutbox(t)
	box := &failingMarkPublishedOutbox{Outbox: base, err: errors.New("outbox: storage unavailable")}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	report, err := driver.Recover(context.Background(), 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Failed != 1 || report.Retried != 0 || report.Published != 0 ||
		report.Skipped != 0 || report.Cancelled != 0 || report.Duplicated != 0 {
		t.Fatalf("a failed terminal write must be counted as failed, got %+v", report)
	}
	if publisher.count() != 1 {
		t.Fatalf("the publish did happen once, got %d", publisher.count())
	}
	task := mustGet(t, base, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
}

// A recovery run whose publish start cannot be recorded must count the task as
// failed and publish nothing.
func TestRecoverCountsAFailedPublishStartAsFailed(t *testing.T) {
	base := newTestOutbox(t)
	box := &failingMarkStartedOutbox{Outbox: base, err: errors.New("outbox: storage unavailable")}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)

	report, err := driver.Recover(context.Background(), 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Failed != 1 || report.Published != 0 || report.Retried != 0 {
		t.Fatalf("a failed publish start must be counted as failed, got %+v", report)
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published when the publish start failed, got %d", publisher.count())
	}
}

// takeoverBeforeMarkPublishedOutbox lets another attempt publish the task
// right before the recovery run records its own terminal write.
type takeoverBeforeMarkPublishedOutbox struct {
	Outbox
	key   Key
	token string
	mu    sync.Mutex
	done  bool
}

func (b *takeoverBeforeMarkPublishedOutbox) MarkPublished(ctx context.Context, key Key, owner string, nowMs int64) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.done && key == b.key {
		b.done = true
		claimed, err := b.Outbox.ClaimDue(ctx, 6000, 5000, b.token, 10)
		if err != nil {
			return false, err
		}
		if len(claimed) != 1 {
			return false, errors.New("test: the takeover did not claim the task")
		}
		applied, err := b.Outbox.MarkPublished(ctx, key, b.token, 6500)
		if err != nil {
			return false, err
		}
		if !applied {
			return false, errors.New("test: the takeover did not publish the task")
		}
	}
	return b.Outbox.MarkPublished(ctx, key, owner, nowMs)
}

// A recovery run that delivered the envelope but found the terminal state
// already written by another attempt must count the task as duplicated: this
// run did not record the terminal state itself.
func TestRecoverCountsADuplicatedDelivery(t *testing.T) {
	key := testKey("m1")
	box := &takeoverBeforeMarkPublishedOutbox{Outbox: newTestOutbox(t), key: key, token: takeoverToken}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)

	report, err := driver.Recover(context.Background(), 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Duplicated != 1 || report.Published != 0 ||
		report.Cancelled != 0 || report.Retried != 0 || report.Skipped != 0 || report.Failed != 0 {
		t.Fatalf("a delivery whose terminal state was already written must be counted as duplicated, got %+v", report)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope was delivered once by this run, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the task must stay published, got %q", task.State)
	}
}

// A recovery run counts every scanned task in exactly one outcome bucket.
func TestRecoverReportSatisfiesTheInvariant(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	// A task the ledger refuses because another envelope was already accepted
	// for its key.
	refused := testKey("refused")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{
		Key:            refused,
		EnvelopeDigest: digestOf(testEnvelopeFor(refused, "ciphertext-other")),
		NowMs:          500,
	}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	mustEnqueue(t, box, refused, testEnvelopeFor(refused, "ciphertext-refused"), 1000)
	mustEnqueue(t, box, testKey("published-a"), testEnvelopeFor(testKey("published-a"), "ciphertext-a"), 1000)
	mustEnqueue(t, box, testKey("published-b"), testEnvelopeFor(testKey("published-b"), "ciphertext-b"), 1000)

	report, err := driver.Recover(context.Background(), 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 3 || report.Published != 2 || report.Cancelled != 1 {
		t.Fatalf("the run must publish two tasks and cancel the refused one, got %+v", report)
	}
}
