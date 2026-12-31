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

// This file is the fault-injection slice of ADR 0032 §16.4: a delivery task is
// already durable (PENDING) when the acceptance write fails transiently. Every
// assertion below pins down behaviour the driver already documents; no delivery
// rule is changed and no reconciliation alarm is introduced:
//
//   - a transient Accept failure is returned to the caller and leaves the task
//     PENDING with its ciphertext, never PUBLISHED and never CANCELLED;
//   - nothing is handed to the publisher;
//   - the ledger holds no record for the key, so a retry or a recovery run can
//     still record the first acceptance;
//   - Recover (and a retry of Submit) finish the same task exactly once.
//
// The "ledger ACCEPTED without a task is never delivered" boundary (ADR 0032
// §16.3) is a rule this file does not touch: every scenario here keeps the
// task durable.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// faultInjectingLedger wraps the real in-memory ledger and fails the next
// failures Accept calls with one transient cause. Every other call is
// delegated untouched. The injected cause must never be a refusal: isRefusal
// only matches ErrNotReacceptable and ErrConflict.
type faultInjectingLedger struct {
	acceptance.Ledger

	mu       sync.Mutex
	failures int
	cause    error
	accepts  int
}

func newFaultInjectingLedger(inner acceptance.Ledger, failures int, cause error) *faultInjectingLedger {
	return &faultInjectingLedger{Ledger: inner, failures: failures, cause: cause}
}

func (l *faultInjectingLedger) Accept(ctx context.Context, req acceptance.AcceptRequest) (*acceptance.AcceptResult, error) {
	l.mu.Lock()
	l.accepts++
	if l.failures > 0 {
		l.failures--
		cause := l.cause
		l.mu.Unlock()
		return nil, cause
	}
	l.mu.Unlock()
	return l.Ledger.Accept(ctx, req)
}

func (l *faultInjectingLedger) acceptCalls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.accepts
}

// TestAcceptTransientFailureAfterEnqueueLeavesTheTaskPendingAndRecoverable
// injects one transient failure of Accept after the task became durable and
// asserts that nothing was published, nothing is terminal, and one recovery
// run finishes the same submission.
func TestAcceptTransientFailureAfterEnqueueLeavesTheTaskPendingAndRecoverable(t *testing.T) {
	ctx := context.Background()
	box := newTestOutbox(t)
	inner := newTestLedger(t, newMutableRing(1))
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

// TestSubmitRetryAfterAcceptTransientFailurePublishesOnce asserts that a retry
// of the same submission after the transient failure records the first
// acceptance and publishes once, and that a further retry publishes nothing.
func TestSubmitRetryAfterAcceptTransientFailurePublishesOnce(t *testing.T) {
	ctx := context.Background()
	box := newTestOutbox(t)
	inner := newTestLedger(t, newMutableRing(1))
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

// gatedFaultLedger blocks the first Accept call until the test releases it and
// then fails it transiently. Later Accept calls are delegated untouched; the
// gate is claimed under a mutex, so a second caller never waits for the first.
type gatedFaultLedger struct {
	acceptance.Ledger

	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	release chan struct{}
	cause   error
}

func (l *gatedFaultLedger) Accept(ctx context.Context, req acceptance.AcceptRequest) (*acceptance.AcceptResult, error) {
	l.mu.Lock()
	armed := l.armed
	l.armed = false
	l.mu.Unlock()
	if armed {
		close(l.entered)
		<-l.release
		return nil, l.cause
	}
	return l.Ledger.Accept(ctx, req)
}

// TestConcurrentSubmitWhileAcceptIsBlockedNeverDoublePublishes holds one
// attempt inside a failing Accept while a second attempt of the same message
// completes. The blocked attempt must report the transient failure without
// undoing or repeating the delivery of the second one.
func TestConcurrentSubmitWhileAcceptIsBlockedNeverDoublePublishes(t *testing.T) {
	ctx := context.Background()
	box := newTestOutbox(t)
	inner := newTestLedger(t, newMutableRing(1))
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

	// The first attempt is inside Accept with the task already durable.
	task := mustGet(t, box, key)
	if task.State != StatePending || task.PublishedAt != 0 {
		t.Fatalf("the blocked attempt must not advance the task, got %q/%d", task.State, task.PublishedAt)
	}
	if publisher.count() != 0 {
		t.Fatalf("the blocked attempt must not have published, got %d", publisher.count())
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
	if got.res != nil && got.res.Published {
		t.Fatalf("the failed attempt must not report a delivery, got %+v", got.res)
	}
	if publisher.count() != 1 || publisher.attemptCount() != 1 {
		t.Fatalf("the message must be published exactly once, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	task = mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the task must end PUBLISHED without ciphertext, got %q", task.State)
	}
	if task.PublishedAt != 1000 {
		t.Fatalf("the first successful delivery must fix PublishedAt, got %d", task.PublishedAt)
	}
	record, err := inner.Get(ctx, key)
	if err != nil {
		t.Fatalf("the ledger must hold the first acceptance: %v", err)
	}
	if record.State != acceptance.StateAccepted || record.AcceptedTime != 1000 {
		t.Fatalf("the acceptance must be the first acceptance, got %q/%d", record.State, record.AcceptedTime)
	}
}
