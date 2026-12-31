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

// The driver is what makes the acceptance and the delivery one recoverable
// unit. The outbox stores the pending delivery, the ledger decides whether the
// message is accepted, and the driver runs the two in an order no crash can
// split:
//
//	1. the task becomes durable,
//	2. the acceptance is recorded (idempotent),
//	3. the envelope is published under a lease,
//	4. the task is finished and its ciphertext removed.
//
// A crash between any two steps leaves a pending task a recovery run can
// re-drive. The acceptance time and the server message ID are never taken from
// the task: they come from the ledger every time (DEC-35).
//
// Two rules keep concurrent attempts of one message from delivering it twice
// or from cancelling each other:
//
//   - Every attempt takes its lease with a token that is unique to that
//     attempt, so two attempts of the same process exclude each other exactly
//     like two processes would.
//   - Only the holder of the lease may finish or cancel a pending task. Every
//     terminal write carries the lease token of the attempt that wrote it, so
//     an attempt whose lease expired and was taken over is refused with
//     ErrLeaseLost instead of overwriting the state of the attempt that holds
//     the lease now. An attempt that cannot take the lease leaves the task
//     alone: the delivery belongs to whoever holds it.
//
// A task is only created when the ledger holds no acceptance for the key. An
// acceptance without a task is never delivered again, because nothing here can
// tell whether its delivery already happened.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// ErrNotDeliverable means the message must not be delivered: the acceptance
// ledger refuses it, it already left the accepted state, or its delivery task
// was cancelled. Nothing is published and no acceptance is created.
var ErrNotDeliverable = errors.New("outbox: the message must not be delivered")

// ErrLeaseHeld means another attempt holds the delivery lease of the task, so
// this call must not decide its fate. A cancellation that reports success
// while the envelope is already on its way would make a delivered message look
// cancelled.
var ErrLeaseHeld = errors.New("outbox: another attempt holds the delivery lease")

// CancelOutcome tells what a cancellation did.
type CancelOutcome int

const (
	// CancelOutcomeCancelled means this call cancelled a task that never began
	// publishing, so the envelope cannot be delivered.
	CancelOutcomeCancelled CancelOutcome = iota + 1
	// CancelOutcomeAlreadyCancelled means the task was already cancelled before
	// this call, which is an idempotent repeat.
	CancelOutcomeAlreadyCancelled
	// CancelOutcomeDeliveryPossible means this call cancelled the task, but a
	// publish attempt had already begun before the cancellation took effect, so
	// the ciphertext may already have been delivered.
	CancelOutcomeDeliveryPossible
)

// Delivery is what a publisher receives.
//
// Record is the authoritative acceptance from the ledger. It carries the
// acceptance time and the server message ID, so a publisher never has to
// invent either, and a consumer can deduplicate on them.
type Delivery struct {
	Key Key
	// Envelope is the validated, whitelist-only delivery payload. It is a copy
	// the publisher may keep; it carries no plaintext and no key material.
	Envelope Envelope
	// Record is the authoritative acceptance from the ledger. The acceptance
	// time and the server message ID are read from here, never from the
	// envelope (DEC-35).
	Record *acceptance.Record
}

// Publisher hands an envelope to the message queue.
type Publisher interface {
	Publish(ctx context.Context, delivery Delivery) error
}

// Config is the configuration of a Driver.
type Config struct {
	// Owner identifies this worker. It is the prefix of every lease token and
	// must not be empty.
	Owner string
	// MaxPending is the number of pending tasks this driver accepts before it
	// refuses new submissions with ErrCapacity. Zero means no limit. It is a
	// soft limit: the count and the enqueue are two operations.
	MaxPending int64
	// LeaseMs is how long a claimed task stays leased. It must be positive: a
	// zero lease would exclude nobody.
	LeaseMs int64
	// RetryBaseMs and RetryMaxMs bound the exponential backoff of a failed
	// publish.
	RetryBaseMs int64
	RetryMaxMs  int64
}

// SubmitRequest is one attempt to accept and deliver a message.
type SubmitRequest struct {
	Key Key
	// Envelope is the whitelist-only delivery payload. It is validated fail
	// closed before anything is written; its SendID and ClientMsgID must equal
	// Key.
	Envelope Envelope
	NowMs    int64
}

// SubmitResult is the outcome of a submission.
type SubmitResult struct {
	// Record is the authoritative acceptance of the message.
	Record *acceptance.Record
	// Accepted is true only when this call performed the first acceptance.
	Accepted bool
	// Published is true only when this call handed the envelope to the
	// publisher. A false value means the caller must not report a delivery: the
	// message is either already published, being published by another worker,
	// or not deliverable at all.
	Published bool
	// Task is the delivery task as it is after this call. It is nil when the
	// call wrote no task.
	Task *Task
}

// RecoverReport counts what a recovery run did. Every scanned task is counted
// in exactly one bucket:
//
//	Scanned == Published + Cancelled + Retried + Skipped + Duplicated + Failed
type RecoverReport struct {
	Scanned   int
	Published int
	Cancelled int
	Retried   int
	// Skipped counts the tasks this run made no decision for: another attempt
	// held the lease, the task was already finished, or a write of this run was
	// fenced out.
	Skipped int
	// Duplicated counts the tasks this run delivered but whose terminal state
	// was already recorded by another attempt, so this run did not record the
	// terminal state itself. The delivery still happened at least once and is
	// absorbed by the idempotency of the consumer side.
	Duplicated int
	// Failed counts the tasks whose decision this run could not record because
	// of a storage error, and tasks whose stored envelope failed the whitelist
	// validation and was therefore never published. The task is still pending.
	Failed int
}

// Driver makes the acceptance and the delivery one recoverable unit.
type Driver struct {
	box       Outbox
	ledger    acceptance.Ledger
	publisher Publisher
	cfg       Config
}

// NewDriver returns a driver. It refuses an unusable configuration instead of
// running with a default that would weaken the guarantees.
func NewDriver(box Outbox, ledger acceptance.Ledger, publisher Publisher, cfg Config) (*Driver, error) {
	if box == nil || ledger == nil || publisher == nil {
		return nil, ErrInvalidRequest
	}
	if cfg.Owner == "" || cfg.LeaseMs <= 0 || cfg.RetryBaseMs <= 0 ||
		cfg.RetryMaxMs < cfg.RetryBaseMs || cfg.MaxPending < 0 {
		return nil, ErrInvalidRequest
	}
	return &Driver{box: box, ledger: ledger, publisher: publisher, cfg: cfg}, nil
}

// Submit accepts a message and delivers it, or leaves a pending task a
// recovery run can finish.
//
//   - A first submission is accepted and published, and returns Accepted and
//     Published true.
//   - A retry of the same message returns the first acceptance and publishes
//     nothing.
//   - A submission whose acceptance the ledger refuses, or whose message
//     already left the accepted state, publishes nothing and cancels the
//     task.
//   - A submission for a key that is already accepted and has no delivery
//     task publishes nothing and writes nothing: the delivery of that
//     acceptance is not this call's to make. A record that left the accepted
//     state is refused instead of being reported as a success.
//   - A submission whose envelope differs from the envelope already recorded
//     for the key is refused with ErrConflict and changes nothing.
//   - A failed publish returns the error and leaves a recoverable task. The
//     caller must not report a delivery.
//   - A malformed submission writes nothing.
func (d *Driver) Submit(ctx context.Context, req SubmitRequest) (*SubmitResult, error) {
	if err := validateSubmit(req); err != nil {
		return nil, err
	}

	digest := envelopeDigest(req.Envelope.Encode())

	task, err := d.box.Get(ctx, req.Key)
	switch {
	case err == nil:
		// A task that already exists describes the delivery of one envelope. A
		// submission that carries another envelope is a different message: it
		// is a conflict, and the stored task is left exactly as it is, because
		// its delivery belongs to the submission that created it.
		if task.EnvelopeDigest != digest {
			return nil, ErrConflict
		}
		return d.driveTask(ctx, task, req.NowMs)
	case errors.Is(err, ErrNotFound):
	default:
		return nil, err
	}

	// No delivery task exists for this key. An acceptance that already exists
	// must not be delivered again: nothing here can tell whether its delivery
	// already happened, so the driver writes nothing and publishes nothing.
	record, err := d.ledger.Get(ctx, req.Key)
	switch {
	case err == nil:
		return answerWithoutTask(record, digest)
	case errors.Is(err, acceptance.ErrNotFound):
	default:
		return nil, err
	}

	if d.cfg.MaxPending > 0 {
		pending, err := d.box.CountPending(ctx)
		if err != nil {
			return nil, err
		}
		if pending >= d.cfg.MaxPending {
			return nil, ErrCapacity
		}
	}
	enqueued, err := d.box.Enqueue(ctx, EnqueueRequest{Key: req.Key, Envelope: req.Envelope, NowMs: req.NowMs})
	if err != nil {
		return nil, err
	}
	return d.driveTask(ctx, enqueued.Task, req.NowMs)
}

// driveTask completes a pending task: it records the acceptance and publishes
// the envelope. A task another attempt left behind is driven exactly like a
// task this call created.
func (d *Driver) driveTask(ctx context.Context, task *Task, nowMs int64) (*SubmitResult, error) {
	switch task.State {
	case StateCancelled:
		// A cancelled key is never accepted again through this driver: the
		// delivery was refused on purpose.
		return nil, ErrNotDeliverable
	case StatePublished:
		record, err := d.ledger.Get(ctx, task.Key)
		if errors.Is(err, acceptance.ErrNotFound) {
			return nil, ErrNotDeliverable
		}
		if err != nil {
			return nil, err
		}
		if err := checkRecord(record, task.EnvelopeDigest); err != nil {
			return nil, err
		}
		return &SubmitResult{Record: record, Task: task}, nil
	}

	record, created, err := d.accept(ctx, task, nowMs)
	if err != nil {
		if isRefusal(err) {
			d.cancelTask(ctx, task.Key, nowMs, err.Error())
			return nil, err
		}
		// A transient failure leaves the task pending: nothing was published,
		// and a recovery run can finish the submission.
		return nil, err
	}
	if record.State != acceptance.StateAccepted {
		d.cancelTask(ctx, task.Key, nowMs, "the message left the accepted state")
		return nil, ErrNotDeliverable
	}
	res, err := d.deliver(ctx, task, record, nowMs)
	if res != nil {
		res.Accepted = created
	}
	return res, err
}

// deliver publishes the envelope of a pending task under a lease that belongs
// to this attempt alone.
func (d *Driver) deliver(ctx context.Context, task *Task, record *acceptance.Record, nowMs int64) (*SubmitResult, error) {
	token, err := d.newLeaseToken()
	if err != nil {
		return nil, err
	}
	taken, err := d.box.Acquire(ctx, task.Key, token, nowMs, d.cfg.LeaseMs)
	if errors.Is(err, ErrNotPending) {
		// Another worker finished the task while this one was looking at it.
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, nil
	}
	if err != nil {
		return nil, err
	}
	if !taken {
		// Another worker holds the lease and is delivering the task. The task
		// must be returned as it is now, not as it was before the failed
		// Acquire.
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, nil
	}

	// The stored envelope is re-validated against the whitelist and its digest
	// right before it would be handed to the publisher. A task whose envelope
	// fails the check must never be published: the failure is returned and
	// nothing is rescheduled, so the caller cannot report a delivery.
	if err := validateTaskEnvelope(task); err != nil {
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, err
	}
	// The publish start is recorded under the lease before the envelope is
	// handed to the publisher: a cancellation reads it to tell a task that can
	// no longer be delivered from one whose delivery may already have
	// happened, and an attempt whose lease was taken over before this point
	// must not publish at all.
	if err := d.box.MarkPublishStarted(ctx, task.Key, token, nowMs); err != nil {
		// Nothing is published and nothing is rescheduled: the attempt whose
		// token holds the lease now is the only one that may publish the task.
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, err
	}
	if err := d.publisher.Publish(ctx, Delivery{Key: task.Key, Envelope: task.Envelope.Clone(), Record: record}); err != nil {
		// A reschedule that is fenced out leaves the task to the attempt that
		// holds the lease now; the failed publish is still what this call
		// reports, and nothing is reported as published.
		_ = d.retryTask(ctx, task, token, nowMs, err)
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, err
	}
	// The terminal write is fenced by the token of this attempt: if the lease
	// was taken over while the envelope was being published, the error is
	// returned and nothing is reported as published. An idempotent repeat of a
	// terminal state another attempt already recorded is not an error: this
	// call did hand the envelope to the publisher.
	if _, err := d.box.MarkPublished(ctx, task.Key, token, nowMs); err != nil {
		return &SubmitResult{Record: record, Task: d.reload(ctx, task.Key)}, err
	}
	return &SubmitResult{Record: record, Published: true, Task: d.reload(ctx, task.Key)}, nil
}

// Recover re-drives the pending tasks that are due. It is the server side
// recovery the acceptance ledger cannot provide on its own: a message that was
// accepted and never published is published here.
//
// The report counts only what this run actually did: a task whose terminal
// state another attempt recorded first, or whose write is fenced out, is
// skipped; a task this run delivered while another attempt had already
// recorded the terminal state is duplicated.
func (d *Driver) Recover(ctx context.Context, nowMs int64, limit int) (RecoverReport, error) {
	var report RecoverReport
	if err := validateNow(nowMs); err != nil {
		return report, err
	}
	if limit <= 0 {
		return report, ErrInvalidRequest
	}
	token, err := d.newLeaseToken()
	if err != nil {
		return report, err
	}
	// This run holds the lease of every task it claimed, so it may cancel a
	// task it refuses to deliver.
	tasks, err := d.box.ClaimDue(ctx, nowMs, d.cfg.LeaseMs, token, limit)
	if err != nil {
		return report, err
	}
	for _, task := range tasks {
		report.Scanned++
		record, _, err := d.accept(ctx, task, nowMs)
		if err != nil {
			if isRefusal(err) {
				applied, cancelErr := d.cancelOwned(ctx, task.Key, token, nowMs, err.Error())
				countCancelOutcome(&report, applied, cancelErr)
				continue
			}
			countRetryOutcome(&report, d.retryTask(ctx, task, token, nowMs, err))
			continue
		}
		if record.State != acceptance.StateAccepted {
			applied, cancelErr := d.cancelOwned(ctx, task.Key, token, nowMs, "the message left the accepted state")
			countCancelOutcome(&report, applied, cancelErr)
			continue
		}
		// The stored envelope is re-validated against the whitelist and its
		// digest right before it would be published. A task whose envelope
		// fails the check is never published; this run records that it failed
		// to decide and leaves the task pending.
		if err := validateTaskEnvelope(task); err != nil {
			report.Failed++
			continue
		}
		// The publish start is recorded under the lease before the envelope is
		// handed to the publisher. A fence refusal leaves the task to the
		// attempt that holds the lease now; any other error leaves it pending
		// and this run records that it failed to decide.
		if err := d.box.MarkPublishStarted(ctx, task.Key, token, nowMs); err != nil {
			if errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrNotPending) {
				report.Skipped++
			} else {
				report.Failed++
			}
			continue
		}
		if err := d.publisher.Publish(ctx, Delivery{Key: task.Key, Envelope: task.Envelope.Clone(), Record: record}); err != nil {
			countRetryOutcome(&report, d.retryTask(ctx, task, token, nowMs, err))
			continue
		}
		applied, markErr := d.box.MarkPublished(ctx, task.Key, token, nowMs)
		switch {
		case markErr == nil && applied:
			report.Published++
		case markErr == nil:
			// This run delivered the envelope, but another attempt had
			// already recorded the terminal state.
			report.Duplicated++
		case errors.Is(markErr, ErrLeaseLost) || errors.Is(markErr, ErrNotPending):
			report.Skipped++
		default:
			report.Failed++
		}
	}
	return report, nil
}

// countCancelOutcome attributes a cancellation of a recovery run to the bucket
// of what this run actually did: only a transition of this call counts as
// cancelled.
func countCancelOutcome(report *RecoverReport, applied bool, err error) {
	switch {
	case err == nil && applied:
		report.Cancelled++
	case err == nil:
		// Another attempt already cancelled the task: a no-op for this run.
		report.Skipped++
	case errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrNotPending):
		report.Skipped++
	default:
		report.Failed++
	}
}

// countRetryOutcome attributes a reschedule of a recovery run to the bucket of
// what this run actually did: only a reschedule that succeeded is a retry.
func countRetryOutcome(report *RecoverReport, err error) {
	switch {
	case err == nil:
		report.Retried++
	case errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrNotPending):
		report.Skipped++
	default:
		report.Failed++
	}
}

// Cancel is the cancellation entry of the outbox: a pending task stops being
// deliverable and its ciphertext is removed.
//
// It takes the delivery lease first. A task another attempt is delivering under
// an unexpired lease is not this call's to cancel, so ErrLeaseHeld is returned
// and the task is left exactly as it is. Once the lease is taken the task is
// read again, because the snapshot from before Acquire may predate a publish
// start of another attempt. A task whose publish attempt had already begun is
// still cancelled and cleared, so it can never be retried, but the outcome then
// reports that a delivery may already have happened instead of claiming that
// nothing will be delivered. It never touches the acceptance ledger, because
// the terminal state of a message belongs to the lifecycle rules, not to the
// delivery.
func (d *Driver) Cancel(ctx context.Context, key Key, nowMs int64, reason string) (CancelOutcome, error) {
	if err := validateKey(key); err != nil {
		return 0, err
	}
	if err := validateNow(nowMs); err != nil {
		return 0, err
	}
	task, err := d.box.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	switch task.State {
	case StateCancelled:
		// A second cancellation is a no-op that keeps the first reason.
		return CancelOutcomeAlreadyCancelled, nil
	case StatePublished:
		// The envelope is already out; what happens to it afterwards is the
		// consumer side, not the outbox.
		return 0, ErrNotPending
	}
	token, err := d.newLeaseToken()
	if err != nil {
		return 0, err
	}
	taken, err := d.box.Acquire(ctx, key, token, nowMs, d.cfg.LeaseMs)
	if err != nil {
		return 0, err
	}
	if !taken {
		return 0, ErrLeaseHeld
	}
	// The snapshot from before Acquire may be stale: another attempt may have
	// started publishing or finished the task in between.
	current, err := d.box.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	switch current.State {
	case StateCancelled:
		return CancelOutcomeAlreadyCancelled, nil
	case StatePublished:
		return 0, ErrNotPending
	}
	applied, err := d.box.MarkCancelled(ctx, key, token, nowMs, truncate(reason, MaxCancelReasonBytes))
	if err != nil {
		return 0, err
	}
	if !applied {
		// Under the lease the transition should have happened; an idempotent
		// repeat means another attempt cancelled the task first.
		return CancelOutcomeAlreadyCancelled, nil
	}
	if current.PublishStartedAt != 0 {
		return CancelOutcomeDeliveryPossible, nil
	}
	return CancelOutcomeCancelled, nil
}

// checkRecord applies the rule every branch of the driver shares when it
// answers a submission from a ledger record: the record must still be accepted
// and must describe the same envelope.
func checkRecord(record *acceptance.Record, digest string) error {
	switch record.State {
	case acceptance.StateAccepted:
		if record.EnvelopeDigest != digest {
			return ErrConflict
		}
		return nil
	case acceptance.StateCompacted:
		// A compacted record can never be accepted again and no longer carries
		// an acceptance time: answering with it would report a success the
		// ledger itself refuses.
		return acceptance.ErrNotReacceptable
	default:
		// A record that left the accepted state, or a state this driver does
		// not understand: the message must never be delivered again.
		return ErrNotDeliverable
	}
}

// answerWithoutTask answers a submission for a key that is already accepted
// and has no delivery task. Nothing is delivered and nothing is written: the
// delivery of that acceptance is not this call's to make.
func answerWithoutTask(record *acceptance.Record, digest string) (*SubmitResult, error) {
	if err := checkRecord(record, digest); err != nil {
		return nil, err
	}
	return &SubmitResult{Record: record}, nil
}

// accept records the acceptance of a task. The digest comes from the task, so
// the ledger compares the envelope the task actually stores.
func (d *Driver) accept(ctx context.Context, task *Task, nowMs int64) (*acceptance.Record, bool, error) {
	res, err := d.ledger.Accept(ctx, acceptance.AcceptRequest{
		Key:            task.Key,
		EnvelopeDigest: task.EnvelopeDigest,
		NowMs:          nowMs,
	})
	if err != nil {
		return nil, false, err
	}
	return res.Record, res.Created, nil
}

// isRefusal reports whether the ledger refused the message for good. Every
// other failure is transient: the task stays pending and nothing is published.
func isRefusal(err error) bool {
	return errors.Is(err, acceptance.ErrNotReacceptable) || errors.Is(err, acceptance.ErrConflict)
}

// newLeaseToken returns a token that belongs to this attempt alone. Two
// attempts of the same process must not share one, or they would not exclude
// each other.
func (d *Driver) newLeaseToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", ErrRandomSource
	}
	return d.cfg.Owner + "/" + hex.EncodeToString(buf[:]), nil
}

// cancelTask cancels a pending task this call does not hold the lease of. It
// takes the lease first: a task another worker is delivering is not this
// call's to cancel, and cancelling it would drop a delivery that is already
// under way.
func (d *Driver) cancelTask(ctx context.Context, key Key, nowMs int64, reason string) bool {
	token, err := d.newLeaseToken()
	if err != nil {
		return false
	}
	taken, err := d.box.Acquire(ctx, key, token, nowMs, d.cfg.LeaseMs)
	if err != nil || !taken {
		return false
	}
	applied, err := d.cancelOwned(ctx, key, token, nowMs, reason)
	return err == nil && applied
}

// cancelOwned cancels a task whose lease this call already holds, with the
// token of the lease. A token that no longer holds the lease is refused with
// ErrLeaseLost, and the cancellation is reported as not applied. applied is
// true only when this call performed the transition.
func (d *Driver) cancelOwned(ctx context.Context, key Key, owner string, nowMs int64, reason string) (bool, error) {
	return d.box.MarkCancelled(ctx, key, owner, nowMs, truncate(reason, MaxCancelReasonBytes))
}

// retryTask schedules a failed attempt again with a bounded backoff, under the
// lease token of the attempt that failed, and returns what the store answered.
// A token that no longer holds the lease is refused with ErrLeaseLost and the
// task is left as it is, so the caller can tell a reschedule that happened
// from one that was fenced out.
func (d *Driver) retryTask(ctx context.Context, task *Task, owner string, nowMs int64, cause error) error {
	message := "publish failed"
	if cause != nil {
		message = cause.Error()
	}
	return d.box.RetryLater(ctx, task.Key, owner, nowMs, nowMs+d.backoff(task.Attempts), truncate(message, MaxLastErrorBytes))
}

// backoff is the delay before the next attempt of a task that already failed
// attempts times. It never overflows and never exceeds RetryMaxMs.
func (d *Driver) backoff(attempts int) int64 {
	delay := d.cfg.RetryBaseMs
	for i := 0; i < attempts; i++ {
		if delay >= d.cfg.RetryMaxMs {
			break
		}
		delay *= 2
	}
	if delay > d.cfg.RetryMaxMs {
		delay = d.cfg.RetryMaxMs
	}
	return delay
}

// reload returns the task as it is now, or nil when it cannot be read.
func (d *Driver) reload(ctx context.Context, key Key) *Task {
	task, err := d.box.Get(ctx, key)
	if err != nil {
		return nil
	}
	return task
}

func validateSubmit(req SubmitRequest) error {
	if err := validateKey(req.Key); err != nil {
		return err
	}
	if err := validateNow(req.NowMs); err != nil {
		return err
	}
	return validateEnvelopeForKey(req.Key, req.Envelope)
}
