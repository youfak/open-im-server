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

// This file asserts the lease fencing of the driver: once a lease expired and
// another attempt took it over, the old attempt is refused when it tries to
// write a terminal state. It may neither claim the task was published nor
// cancel it, and a recovery run must not count a task it lost as published or
// cancelled.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

const takeoverToken = "other-worker/token"

// blockingAcceptLedger holds the acceptance of a request until the test
// releases it, so a lease can expire and be taken over while a recovery run is
// still deciding the fate of the task.
type blockingAcceptLedger struct {
	acceptance.Ledger
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
}

func newBlockingAcceptLedger(inner acceptance.Ledger) *blockingAcceptLedger {
	return &blockingAcceptLedger{
		Ledger:  inner,
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (l *blockingAcceptLedger) Accept(ctx context.Context, req acceptance.AcceptRequest) (*acceptance.AcceptResult, error) {
	l.enterOnce.Do(func() { close(l.entered) })
	<-l.release
	return l.Ledger.Accept(ctx, req)
}

// A submission whose lease expired and was taken over while it was publishing
// must not mark the task published: the terminal write is refused with
// ErrLeaseLost, nothing is reported as published, and the task stays pending
// with its ciphertext for the attempt that holds the lease now.
func TestASubmissionWhoseLeaseWasTakenOverCannotMarkPublished(t *testing.T) {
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

	// The lease of the attempt taken at 1000 expires at 6000, and another
	// worker takes the task over at that time.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}

	publisher.unblock()
	got := <-done
	if !errors.Is(got.err, ErrLeaseLost) {
		t.Fatalf("the old attempt must be refused with ErrLeaseLost, got %v", got.err)
	}
	if got.res == nil || got.res.Published {
		t.Fatalf("the old attempt must not claim the task was published, got %+v", got.res)
	}
	if got.res.Record == nil || got.res.Record.AcceptedTime != 1000 {
		t.Fatalf("the authoritative record must still come back, got %+v", got.res.Record)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope was published once, got %d", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.LeaseOwner != takeoverToken || task.LeaseUntil != 11000 {
		t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
	}
	if task.Attempts != 0 || task.PublishedAt != 0 || task.UpdatedAt != 1000 {
		t.Fatalf("a fenced out terminal write must change nothing, got %d/%d/%d", task.Attempts, task.PublishedAt, task.UpdatedAt)
	}
}

// A recovery run whose lease expired and was taken over while it was judging a
// task must not cancel it: the cancellation is refused with ErrLeaseLost and
// the report counts the task as skipped, never as cancelled.
func TestARecoveryRunWhoseLeaseWasTakenOverCannotCancel(t *testing.T) {
	box := newTestOutbox(t)
	inner := newTestLedger(t, newMutableRing(1))
	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	// Accepting the task of this key is refused by the ledger: the key is
	// already accepted with another envelope.
	if _, err := inner.Accept(context.Background(), acceptance.AcceptRequest{
		Key:            key,
		EnvelopeDigest: digestOf(testEnvelopeFor(key, "ciphertext-other")),
		NowMs:          500,
	}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	ledger := newBlockingAcceptLedger(inner)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())
	mustEnqueue(t, box, key, envelope, 1000)

	type outcome struct {
		report RecoverReport
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		report, err := driver.Recover(context.Background(), 1000, 10)
		done <- outcome{report: report, err: err}
	}()
	<-ledger.entered

	// The lease of the recovery run expires at 6000 and is taken over.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}

	close(ledger.release)
	got := <-done
	if got.err != nil {
		t.Fatalf("recover: %v", got.err)
	}
	if got.report.Scanned != 1 || got.report.Cancelled != 0 || got.report.Published != 0 || got.report.Skipped != 1 {
		t.Fatalf("a task whose lease was taken over must be skipped, not cancelled, got %+v", got.report)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.LeaseOwner != takeoverToken || task.LeaseUntil != 11000 {
		t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
	}
	if task.CancelReason != "" || task.CancelledAt != 0 {
		t.Fatalf("a refused cancellation must leave no reason behind, got %q/%d", task.CancelReason, task.CancelledAt)
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published, got %d", publisher.count())
	}
}

// A recovery run whose lease expired and was taken over while it was
// publishing must not mark the task published: the report counts it as
// skipped, never as published.
func TestARecoveryRunWhoseLeaseWasTakenOverCannotMarkPublished(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := newBlockingPublisher()
	driver := newTestDriver(t, box, ledger, publisher, testConfig())
	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	type outcome struct {
		report RecoverReport
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		report, err := driver.Recover(context.Background(), 1000, 10)
		done <- outcome{report: report, err: err}
	}()
	publisher.waitUntilPublishing(t)

	// The lease of the recovery run expires at 6000 and is taken over.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}

	publisher.unblock()
	got := <-done
	if got.err != nil {
		t.Fatalf("recover: %v", got.err)
	}
	if got.report.Scanned != 1 || got.report.Published != 0 || got.report.Cancelled != 0 || got.report.Skipped != 1 {
		t.Fatalf("a task whose lease was taken over must be skipped, not published, got %+v", got.report)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope was published once, got %d", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.LeaseOwner != takeoverToken || task.LeaseUntil != 11000 {
		t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
	}
	if task.PublishedAt != 0 || task.UpdatedAt != 1000 {
		t.Fatalf("a fenced out terminal write must change nothing, got %d/%d", task.PublishedAt, task.UpdatedAt)
	}
}

// blockingFailingPublisher stays inside Publish until the test releases it and
// then fails, so a reschedule can be fenced out while it is being written.
type blockingFailingPublisher struct {
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
}

func newBlockingFailingPublisher() *blockingFailingPublisher {
	return &blockingFailingPublisher{entered: make(chan struct{}), release: make(chan struct{})}
}

func (p *blockingFailingPublisher) Publish(ctx context.Context, delivery Delivery) error {
	p.enterOnce.Do(func() { close(p.entered) })
	<-p.release
	return errors.New("publisher: the message queue is unavailable")
}

func (p *blockingFailingPublisher) waitUntilPublishing(t *testing.T) {
	t.Helper()
	select {
	case <-p.entered:
	case <-time.After(5 * time.Second):
		t.Fatalf("the publisher was never reached")
	}
}

func (p *blockingFailingPublisher) unblock() { close(p.release) }

// A recovery run whose lease was taken over while its publish failed must not
// report the task as retried: the reschedule is fenced out, so this run did not
// decide the fate of the task and the new holder keeps it exactly as it was.
func TestARecoveryRunWhoseLeaseWasTakenOverCannotReschedule(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := newBlockingFailingPublisher()
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	type outcome struct {
		report RecoverReport
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		report, err := driver.Recover(context.Background(), 1000, 10)
		done <- outcome{report: report, err: err}
	}()
	publisher.waitUntilPublishing(t)

	// The lease of the recovery run expires at 6000 and is taken over.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}

	publisher.unblock()
	got := <-done
	if got.err != nil {
		t.Fatalf("recover: %v", got.err)
	}
	if got.report.Scanned != 1 || got.report.Retried != 0 || got.report.Skipped != 1 ||
		got.report.Published != 0 || got.report.Cancelled != 0 {
		t.Fatalf("a fenced out reschedule must be skipped, not retried, got %+v", got.report)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.Attempts != 0 || task.NextAttemptAt != 1000 || task.LastError != "" {
		t.Fatalf("a fenced out reschedule must change nothing, got %d/%d/%q", task.Attempts, task.NextAttemptAt, task.LastError)
	}
	if task.LeaseOwner != takeoverToken || task.LeaseUntil != 11000 {
		t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
	}
}

// A recovery run whose publish failed after another attempt had already marked
// the task published must not be reported as retried: the reschedule is
// refused with ErrNotPending and this run made no decision for the task.
func TestARecoveryRunDoesNotCountARetryAfterATakeoverPublished(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := newBlockingFailingPublisher()
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)

	type outcome struct {
		report RecoverReport
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		report, err := driver.Recover(context.Background(), 1000, 10)
		done <- outcome{report: report, err: err}
	}()
	publisher.waitUntilPublishing(t)

	// The lease of the recovery run expired at 6000 and another attempt took
	// the task over and published it.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}
	if applied, err := box.MarkPublished(context.Background(), key, takeoverToken, 6500); err != nil || !applied {
		t.Fatalf("the takeover must mark the task published: %v (%v)", applied, err)
	}

	publisher.unblock()
	got := <-done
	if got.err != nil {
		t.Fatalf("recover: %v", got.err)
	}
	if got.report.Scanned != 1 || got.report.Retried != 0 || got.report.Skipped != 1 ||
		got.report.Published != 0 || got.report.Cancelled != 0 {
		t.Fatalf("a reschedule refused after a takeover published must be skipped, not retried, got %+v", got.report)
	}
	if task := mustGet(t, box, key); task.State != StatePublished {
		t.Fatalf("the task must stay published, got %q", task.State)
	}
}

// A recovery run whose cancellation is an idempotent repeat because another
// attempt already cancelled the task must not be reported as cancelled: this
// run did not perform the state transition.
func TestARecoveryRunDoesNotCountACancelAfterATakeoverCancelled(t *testing.T) {
	box := newTestOutbox(t)
	inner := newTestLedger(t, newMutableRing(1))
	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := inner.Accept(context.Background(), acceptance.AcceptRequest{
		Key:            key,
		EnvelopeDigest: digestOf(testEnvelopeFor(key, "ciphertext-other")),
		NowMs:          500,
	}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	ledger := newBlockingAcceptLedger(inner)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())
	mustEnqueue(t, box, key, envelope, 1000)

	type outcome struct {
		report RecoverReport
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		report, err := driver.Recover(context.Background(), 1000, 10)
		done <- outcome{report: report, err: err}
	}()
	<-ledger.entered

	// The lease of the recovery run expired at 6000 and another attempt took
	// the task over and cancelled it.
	claimed, err := box.ClaimDue(context.Background(), 6000, 5000, takeoverToken, 10)
	if err != nil {
		t.Fatalf("claim due: %v", err)
	}
	if len(claimed) != 1 || claimed[0].LeaseOwner != takeoverToken {
		t.Fatalf("the expired lease must be taken over, got %d tasks", len(claimed))
	}
	if applied, err := box.MarkCancelled(context.Background(), key, takeoverToken, 6500, "takeover"); err != nil || !applied {
		t.Fatalf("the takeover must cancel the task: %v (%v)", applied, err)
	}

	close(ledger.release)
	got := <-done
	if got.err != nil {
		t.Fatalf("recover: %v", got.err)
	}
	if got.report.Scanned != 1 || got.report.Cancelled != 0 || got.report.Skipped != 1 ||
		got.report.Published != 0 || got.report.Retried != 0 {
		t.Fatalf("an idempotent repeat of another attempt's cancellation must be skipped, not cancelled, got %+v", got.report)
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || task.CancelReason != "takeover" {
		t.Fatalf("the cancellation of the takeover must be untouched, got %q/%q", task.State, task.CancelReason)
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published, got %d", publisher.count())
	}
}
