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

package attachment

import (
	"context"
	"errors"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// defaultMaxAttempts bounds the optimistic retry loop. A transition that keeps
// losing the version race is reported instead of being retried forever.
const defaultMaxAttempts = 8

// Machine drives the twelve-state machine over a persistent store.
//
// It holds no state of its own: no timer, no queue, no cache. Everything it
// decides is written through the store before it returns, so a restart can
// continue from the persisted state and the persisted delete tasks. Recovery
// must never depend on an in-memory timer (ADR 0009 section 2.16).
type Machine struct {
	store e2eestore.AttachmentStore
	// now returns Unix milliseconds. It is injectable so a test can pin time.
	now         func() int64
	maxAttempts int
}

// NewMachine returns a machine over store. A nil now uses the wall clock.
func NewMachine(store e2eestore.AttachmentStore, now func() int64) *Machine {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Machine{store: store, now: now, maxAttempts: defaultMaxAttempts}
}

// Result is the outcome of one requested transition.
type Result struct {
	// Object is the authoritative record after the call.
	Object *e2eestore.AttachmentObject
	// Changed reports whether this call wrote a new state. It is false when the
	// object already was in the requested state, or already beyond it for a
	// deletion request.
	Changed bool
	// AlreadyRequested reports that a deletion request found access already
	// revoked. The request succeeded: it produced no second physical deletion
	// and it is not an error.
	AlreadyRequested bool
}

// Transition moves one object to the requested state.
//
// It is idempotent: asking for the state the object already is returns the
// object unchanged, without a write and without an error. An illegal
// transition is refused with ErrIllegalTransition and never silently
// downgraded to something else.
func (m *Machine) Transition(ctx context.Context, objectID string, to e2eestore.AttachmentState) (*Result, error) {
	return m.apply(ctx, objectID, to, e2eestore.AttachmentRetentionOriginUnspecified, false, nil)
}

// RequestDelete revokes access by moving the object to DELETE_PENDING.
//
// Access revocation must never wait for anything: it happens before the
// physical deletion, and it is not blocked by references, by a pending upload
// or by a running migration. Whether the object may actually be reclaimed is
// decided later, by the authoritative reference check of T10.4.
//
// A repeated request is not an error and produces no second physical deletion:
// when access is already revoked the call returns AlreadyRequested.
func (m *Machine) RequestDelete(ctx context.Context, objectID string) (*Result, error) {
	return m.apply(ctx, objectID, e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentRetentionOriginUnspecified, true, nil)
}

// BlockDeletion records that a deletion was stopped by a retention policy or by
// an object lock.
//
// The origin is mandatory and is persisted, because the client projection of
// RETENTION_BLOCKED depends on it and must still be correct after a restart. A
// blocked storage expiry projects to EXPIRED, a blocked destruction request
// projects to PENDING_DELETION.
func (m *Machine) BlockDeletion(ctx context.Context, objectID string, origin e2eestore.AttachmentRetentionOrigin) (*Result, error) {
	return m.apply(ctx, objectID, e2eestore.AttachmentStateRetentionBlocked, origin, false, nil)
}

// ExpireStorage marks the end of the SERVER STORAGE lifetime.
//
// It refuses to run before the recorded storage lifetime actually ended, so a
// collector can never turn a permanent or still valid object into EXPIRED.
// Server storage expiry only makes the remote copy unavailable: it keeps the
// chat message, it keeps an already downloaded local copy, and it must not
// trigger a local destruction (AGENTS.md section 16.1).
func (m *Machine) ExpireStorage(ctx context.Context, objectID string) (*Result, error) {
	guard := func(o *e2eestore.AttachmentObject) error {
		if o.StorageExpiresAt <= 0 || o.StorageExpiresAt > m.now() {
			return ErrStorageLifetimeNotEnded
		}
		return nil
	}
	return m.apply(ctx, objectID, e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentRetentionOriginUnspecified, false, guard)
}

// deletionAlreadyRequested reports whether a destruction request already
// revoked access. EXPIRED is deliberately not in this set: a destruction
// request on a storage-expired object still has to run.
func deletionAlreadyRequested(s e2eestore.AttachmentState) bool {
	switch s {
	case e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateDeleted,
		e2eestore.AttachmentStateDeleteFailed,
		e2eestore.AttachmentStateRetentionBlocked:
		return true
	default:
		return false
	}
}

// apply performs one transition with an optimistic version check.
//
// The store refuses a write whose lifecycle version is not strictly greater
// than the stored one, so a stale snapshot restored from a backup can never
// roll an object back into a downloadable state. When another writer wins,
// this loop re-reads and decides again from the fresh state, which is what
// makes a repeated request idempotent under concurrency.
func (m *Machine) apply(
	ctx context.Context,
	objectID string,
	to e2eestore.AttachmentState,
	origin e2eestore.AttachmentRetentionOrigin,
	deleteRequest bool,
	guard func(*e2eestore.AttachmentObject) error,
) (*Result, error) {
	// A blocked deletion without a recorded reason would project to the
	// weaker value, so no entry point may create one.
	if to == e2eestore.AttachmentStateRetentionBlocked &&
		origin != e2eestore.AttachmentRetentionOriginStorageExpiry &&
		origin != e2eestore.AttachmentRetentionOriginDestroyRequest {
		return nil, ErrOriginRequired
	}
	for attempt := 0; attempt < m.maxAttempts; attempt++ {
		current, err := m.store.GetObject(ctx, objectID)
		if err != nil {
			return nil, err
		}
		if !IsKnownState(current.State) {
			return nil, ErrUnknownState
		}

		// A blocked deletion must never be re-reported with a weaker origin: if
		// a destruction request is blocked after a storage expiry was blocked,
		// the projection has to become PENDING_DELETION, not stay EXPIRED.
		escalate := current.State == e2eestore.AttachmentStateRetentionBlocked &&
			to == e2eestore.AttachmentStateRetentionBlocked &&
			origin == e2eestore.AttachmentRetentionOriginDestroyRequest &&
			current.RetentionOrigin != e2eestore.AttachmentRetentionOriginDestroyRequest

		if current.State == to && !escalate {
			return &Result{Object: current, Changed: false, AlreadyRequested: deleteRequest}, nil
		}
		if deleteRequest && deletionAlreadyRequested(current.State) {
			return &Result{Object: current, Changed: false, AlreadyRequested: true}, nil
		}
		if guard != nil {
			if err := guard(current); err != nil {
				return nil, err
			}
		}
		if !escalate && !CanTransition(current.State, to) {
			return nil, transitionError(current.State, to)
		}

		next := *current
		next.State = to
		next.LifecycleVersion = current.LifecycleVersion + 1
		next.UpdatedAt = m.now()
		if to == e2eestore.AttachmentStateRetentionBlocked {
			next.RetentionOrigin = origin
		} else {
			// Leaving RETENTION_BLOCKED clears the reason, so a stale origin can
			// never be read as the reason of a later block.
			next.RetentionOrigin = e2eestore.AttachmentRetentionOriginUnspecified
		}

		if err := m.store.UpdateObjectState(ctx, &next); err != nil {
			if errors.Is(err, e2eestore.ErrConflict) {
				continue
			}
			return nil, err
		}
		return &Result{Object: &next, Changed: true}, nil
	}
	return nil, ErrExhausted
}
