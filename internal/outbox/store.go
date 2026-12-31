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

// Package outbox is the reliable delivery outbox of the native E2EE server
// module (ADR 0032, DEC-36, implementation step 4).
//
// The acceptance ledger answers whether a message was accepted. It cannot
// answer whether the message was handed to the message queue: a process that
// accepts a message and dies before publishing it leaves a ledger record that
// says "accepted" and a message that is never delivered, and the client retry
// that finds the record must not be told the message is on its way.
//
// This package closes that gap with a durable task that is written before the
// acceptance and is only finished after the envelope was published:
//
//	enqueue (durable) -> accept (idempotent) -> publish -> mark published
//
// Every state is durable, so a crash at any point leaves a task a recovery scan
// can re-drive. Publishing itself is not deduplicated: a crash between the
// publish and the mark can publish the same envelope twice, and what absorbs
// that is the consumer side, which must be idempotent on the record this
// package delivers (ADR 0032 section 5.1). The outbox stores a versioned,
// whitelist-only delivery envelope (the E2EE ciphertext field and the routing
// metadata of the task) and nothing else: no plaintext body, no ex or
// attachedInfo passthrough, no offline push text, no key material, no
// acceptance time and no server message ID (DEC-39). The acceptance time and
// the server message ID stay in the acceptance ledger, which is the only
// authority for them (DEC-35).
//
// The envelope is temporary: it is removed the moment a task leaves the pending
// state, so a finished task keeps no ciphertext (ADR 0032 section 10.1).
//
// The rules of the interface below are enforced by every implementation. The
// in-memory one exists so the rules can be exercised without a database; the
// Mongo one is what a deployment runs. They must behave identically.
package outbox

import (
	"context"
	"errors"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// Key is the business key of one message. It is the acceptance key itself, so
// the two packages can never drift apart.
type Key = acceptance.Key

// Errors returned by every implementation.
var (
	// ErrNotFound means no task exists for the business key.
	ErrNotFound = errors.New("outbox: task not found")
	// ErrInvalidRequest means the request itself is malformed. Nothing was
	// written.
	ErrInvalidRequest = errors.New("outbox: invalid request")
	// ErrConflict means a task with the same business key exists and carries a
	// different envelope. The stored task is never overwritten: a retry that
	// changed the ciphertext is not the retry of the same message.
	ErrConflict = errors.New("outbox: same business key with a different envelope")
	// ErrNotPending means the task already left the pending state. A finished
	// task never changes again, so a late publish or a late cancel must not be
	// reported as a success.
	ErrNotPending = errors.New("outbox: the task is not pending")
	// ErrCapacity means the pending capacity of the outbox is exhausted. Nothing
	// was written; the caller must back off and retry the same request.
	ErrCapacity = errors.New("outbox: the pending capacity is exhausted")
	// ErrRandomSource means the system random source failed, so a unique lease
	// token could not be generated. Nothing was published.
	ErrRandomSource = errors.New("outbox: the system random source is unavailable")
	// ErrLeaseLost means the delivery lease of the task no longer belongs to
	// the token of the attempt that wrote it: the lease expired and another
	// attempt took it over. The write changed nothing; the attempt whose token
	// holds the lease now is the only one that may finish the task.
	ErrLeaseLost = errors.New("outbox: the delivery lease was taken over by another attempt")
)

const (
	// MaxEnvelopeBytes is the largest encoded envelope one task may carry,
	// header and whitelist metadata included. A larger envelope is refused
	// instead of being truncated: a truncated envelope would be published as a
	// different message.
	//
	// The limit was kept at 4 MiB after checking the surrounding limits instead
	// of tightening it blindly: the gRPC default receive limit is 4 MiB, the
	// server configures requestMaxBodySize to 8 MiB (config/share.yml), and the
	// E2EE module's own configurable envelope limit defaults to 1 MiB
	// (config/openim-rpc-e2ee.yml maxEnvelopeBytes). A smaller constant could
	// reject a valid envelope of a deployment that raised its E2EE limit. The
	// metadata is bounded separately by the per-field limits of Envelope, so
	// the ciphertext payload gets nearly the whole budget.
	MaxEnvelopeBytes = 4 << 20
	// MaxLastErrorBytes bounds the diagnostic text a retry may record.
	MaxLastErrorBytes = 1024
	// MaxCancelReasonBytes bounds the reason a cancellation may record.
	MaxCancelReasonBytes = 1024
)

// State is the delivery state of a task.
type State string

const (
	// StatePending is a task whose envelope was stored and whose delivery is
	// not finished. It is the only state that still carries ciphertext.
	StatePending State = "PENDING"
	// StatePublished is a task whose envelope was published at least once. Its
	// envelope is gone.
	StatePublished State = "PUBLISHED"
	// StateCancelled is a task that must never be delivered. Its envelope is
	// gone.
	StateCancelled State = "CANCELLED"
)

// Task is one delivery task.
//
// It carries no acceptance time and no server message ID: both belong to the
// acceptance ledger, and a second copy here would be a second source of truth
// for the acceptance (DEC-35).
type Task struct {
	Key Key

	// Envelope is the versioned, whitelist-only delivery payload (envelope.go).
	// It is zero as soon as the task is published or cancelled.
	Envelope Envelope
	// EnvelopeDigest is the lower case hex SHA-256 digest of the canonical
	// encoding of Envelope (Envelope.Encode). It is computed by the outbox,
	// never supplied by the caller, and it is what the acceptance ledger
	// compares.
	EnvelopeDigest string

	State State

	// Attempts counts the failed publish attempts that were recorded.
	Attempts int
	// NextAttemptAt is the server time in milliseconds from which the task may
	// be claimed again. It is a retry schedule, never an acceptance time.
	NextAttemptAt int64

	// PublishStartedAt is the server time in milliseconds of the first attempt
	// that began handing the envelope to the publisher. Zero means no publish
	// attempt has ever started. Once written it is never overwritten: it is
	// what a cancellation reads to tell a task that can no longer be delivered
	// from one whose delivery may already have happened.
	PublishStartedAt int64

	// LeaseOwner and LeaseUntil keep two workers from publishing the same task
	// at the same time. An expired lease may be taken over: the worker that held
	// it may be dead.
	LeaseOwner string
	LeaseUntil int64

	LastError    string
	CancelReason string

	CreatedAt   int64
	UpdatedAt   int64
	PublishedAt int64
	CancelledAt int64
}

// EnqueueRequest is one attempt to make a delivery durable.
type EnqueueRequest struct {
	Key Key
	// Envelope is the whitelist-only delivery envelope that must be delivered.
	// It is validated fail closed before anything is written, and its SendID
	// and ClientMsgID must equal Key. The caller never supplies its digest.
	Envelope Envelope
	// NowMs is the server clock in milliseconds.
	NowMs int64
}

// EnqueueResult is the outcome of an enqueue attempt.
type EnqueueResult struct {
	Task *Task
	// Created is true only for the attempt that created the task.
	Created bool
}

// Outbox is the durable set of delivery tasks.
//
// The rules below are not advisory: both implementations must enforce them and
// the contract tests assert exactly them.
type Outbox interface {
	// Enqueue makes the delivery of an envelope durable.
	//
	//   - The first attempt creates a pending task, stores the envelope and
	//     returns Created true.
	//   - An attempt with the same key and the same envelope returns the
	//     existing task with Created false and changes nothing: no state, no
	//     timestamps, no attempts.
	//   - An attempt with the same key and a different envelope is refused with
	//     ErrConflict and never overwrites the stored envelope.
	//   - A finished task is never made pending again: an attempt for a key
	//     whose task was published or cancelled returns that task with Created
	//     false.
	//   - A malformed request and an invalid envelope are refused with
	//     ErrInvalidRequest and write nothing. An envelope is invalid when it
	//     declares an unknown version, carries an empty ciphertext, a forbidden
	//     field or option, a missing or mismatched identity, or an encoding
	//     larger than MaxEnvelopeBytes.
	//   - Two concurrent attempts of the same key produce exactly one task.
	Enqueue(ctx context.Context, req EnqueueRequest) (*EnqueueResult, error)

	// Get returns the task of a business key, or ErrNotFound. A finished task is
	// returned without its envelope. A malformed key is ErrInvalidRequest.
	Get(ctx context.Context, key Key) (*Task, error)

	// Acquire takes the delivery lease of a pending task for owner until
	// nowMs+leaseMs and reports whether it was taken.
	//
	// owner is a lease token, not a process identity: a caller whose own
	// attempts must exclude each other has to pass a different token for each
	// of them. Taking the lease of the same token again is allowed and only
	// refreshes it.
	//
	//   - It returns false when another token holds a lease that has not
	//     expired.
	//   - It returns ErrNotPending when the task already left the pending state.
	//   - It never changes the state, the attempts or the envelope.
	Acquire(ctx context.Context, key Key, owner string, nowMs, leaseMs int64) (bool, error)

	// MarkPublishStarted records that an attempt began handing the envelope to
	// the publisher, so a later cancellation can tell whether a delivery may
	// already have happened.
	//
	// owner is the lease token of the attempt that is publishing. The write
	// applies only to a pending task whose lease is held by owner.
	//
	//   - An empty owner is ErrInvalidRequest and writes nothing; validation
	//     precedes the task lookup.
	//   - A missing task is ErrNotFound.
	//   - A task that already left the pending state is ErrNotPending.
	//   - A task that is still pending but whose lease belongs to another token,
	//     or that carries no lease at all, is ErrLeaseLost and changes nothing.
	//   - The first attempt wins: the start time is written only when none was
	//     recorded yet. A task that already carries one returns nil and keeps
	//     the first value.
	//   - It never changes the state, the attempts, the envelope, the lease or
	//     any timestamp other than the start time.
	MarkPublishStarted(ctx context.Context, key Key, owner string, nowMs int64) error

	// ClaimDue takes the lease of up to limit pending tasks that are due, and
	// returns them with their envelopes.
	//
	//   - A task is due when NextAttemptAt is at or before nowMs and no other
	//     token holds an unexpired lease.
	//   - An expired lease may be taken over, because the worker that held it
	//     may have died.
	//   - Tasks are returned oldest first and ties are broken by the digest, so
	//     the result does not depend on storage order.
	//   - Claiming never changes the state, the attempts or the envelope.
	//   - limit must be positive, leaseMs must not be negative and owner must
	//     not be empty.
	ClaimDue(ctx context.Context, nowMs, leaseMs int64, owner string, limit int) ([]*Task, error)

	// MarkPublished moves a pending task to PUBLISHED, fixes PublishedAt and
	// removes the envelope.
	//
	// owner is the lease token of the attempt that finishes the task. The
	// write applies only to a pending task whose lease is held by owner, so an
	// attempt whose lease expired and was taken over cannot overwrite the
	// terminal state of the attempt that holds the lease now.
	//
	// applied is true only when this call performed the pending to published
	// transition. Every error returns false.
	//
	//   - An empty owner is ErrInvalidRequest and writes nothing.
	//   - It is idempotent: a task that is already PUBLISHED returns (false,
	//     nil) and keeps the first PublishedAt, whatever its lease is. A repeat
	//     is a no-op, not a write that needs a lease.
	//   - It never moves a task back and never changes a cancelled task: a
	//     cancelled task is ErrNotPending.
	//   - A missing task is ErrNotFound.
	//   - A task that is still pending but whose lease belongs to another token,
	//     or that carries no lease at all, is ErrLeaseLost and changes nothing.
	MarkPublished(ctx context.Context, key Key, owner string, nowMs int64) (bool, error)

	// MarkCancelled moves a pending task to CANCELLED, fixes CancelledAt and the
	// reason, and removes the envelope.
	//
	// owner is the lease token of the attempt that cancels the task. The write
	// applies only to a pending task whose lease is held by owner, so an
	// attempt whose lease expired and was taken over cannot cancel a delivery
	// that now belongs to another attempt.
	//
	// applied is true only when this call performed the pending to cancelled
	// transition. Every error returns false.
	//
	//   - An empty owner is ErrInvalidRequest and writes nothing.
	//   - It is idempotent: a task that is already CANCELLED returns (false,
	//     nil) and keeps the first reason and the first CancelledAt, whatever
	//     its lease is. A repeat is a no-op, not a write that needs a lease.
	//   - A published task is ErrNotPending: the envelope is already out, and
	//     what happens to it afterwards is the consumer side, not the outbox.
	//   - A missing task is ErrNotFound.
	//   - A task that is still pending but whose lease belongs to another token,
	//     or that carries no lease at all, is ErrLeaseLost and changes nothing.
	MarkCancelled(ctx context.Context, key Key, owner string, nowMs int64, reason string) (bool, error)

	// RetryLater records a failed publish attempt on the pending task whose
	// lease is held by owner: it increments Attempts, sets NextAttemptAt and
	// LastError, and releases the lease.
	//
	// owner is the lease token of the attempt that failed. The write applies
	// only to a pending task whose lease is held by owner, so an attempt whose
	// lease expired and was taken over cannot reschedule a delivery that now
	// belongs to another attempt.
	//
	//   - An empty owner is ErrInvalidRequest and writes nothing.
	//   - nextAttemptAt must not be before nowMs and lastError must fit in
	//     MaxLastErrorBytes.
	//   - A task that is not pending is ErrNotPending.
	//   - A missing task is ErrNotFound.
	//   - A task that is still pending but whose lease belongs to another token,
	//     or that carries no lease at all, is ErrLeaseLost and changes nothing.
	RetryLater(ctx context.Context, key Key, owner string, nowMs, nextAttemptAt int64, lastError string) error

	// CountPending returns how many tasks are pending.
	CountPending(ctx context.Context) (int64, error)

	// Close releases the resources of the outbox.
	Close(ctx context.Context) error
}
