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
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// newTestMachine returns a machine whose clock is pinned, so a test never
// depends on the wall clock.
func newTestMachine(store e2eestore.AttachmentStore) *Machine {
	return NewMachine(store, func() int64 { return 2_000 })
}

// newTestObjectWith stores a caller-built record.
func newTestObjectWith(t *testing.T, store e2eestore.AttachmentStore, o *e2eestore.AttachmentObject) {
	t.Helper()
	if err := store.CreateObject(context.Background(), o); err != nil {
		t.Fatalf("create object %s: %v", o.ObjectID, err)
	}
}

// applyTo runs the transition a test wants, using the entry point that carries
// an origin when the target is a reclamation state.
func applyTo(ctx context.Context, m *Machine, id string, to e2eestore.AttachmentState) (*Result, error) {
	switch to {
	case e2eestore.AttachmentStateRetentionBlocked:
		return m.BlockDeletion(ctx, id, e2eestore.AttachmentReclaimOriginStorageExpiry)
	case e2eestore.AttachmentStateDeletePending:
		return m.RequestDelete(ctx, id)
	default:
		return m.Transition(ctx, id, to)
	}
}

// TestEveryLegalTransitionIsAcceptedAndEveryOtherOneIsRefused walks the whole
// twelve-by-twelve matrix, so the table cannot drift from the implementation.
func TestEveryLegalTransitionIsAcceptedAndEveryOtherOneIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, from := range AllStates() {
		for _, to := range AllStates() {
			name := StateName(from) + " -> " + StateName(to)
			store := e2eestore.NewAttachmentMemory()
			id := "obj-" + StateName(from) + "-" + StateName(to)
			newTestObject(t, store, id, from)
			m := newTestMachine(store)

			if from == to {
				res, err := applyTo(ctx, m, id, to)
				if err != nil {
					t.Fatalf("%s: asking for the current state must succeed: %v", name, err)
				}
				if to == e2eestore.AttachmentStateRetentionBlocked || to == e2eestore.AttachmentStateDeletePending {
					// Recording a missing origin on an object whose access is
					// already revoked is a deliberate write, not a duplicate
					// transition.
					continue
				}
				if res.Changed {
					t.Errorf("%s: asking for the current state must not write", name)
				}
				continue
			}

			res, err := applyTo(ctx, m, id, to)
			if !CanTransition(from, to) && to == e2eestore.AttachmentStateDeletePending && deletionAlreadyRequested(from) {
				// A repeated deletion request on an object whose access is already
				// revoked is idempotent, not an error and not a transition.
				if err != nil {
					t.Errorf("%s: a repeated deletion request must not fail: %v", name, err)
					continue
				}
				if res.Object.State != from {
					t.Errorf("%s: a repeated deletion request must not change the state", name)
				}
				if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
					t.Errorf("%s: a destruction request must record the destruction origin", name)
				}
				continue
			}
			if CanTransition(from, to) {
				if err != nil {
					t.Errorf("%s: a legal transition was refused: %v", name, err)
					continue
				}
				if !res.Changed {
					t.Errorf("%s: a legal transition must write", name)
				}
				if res.Object.State != to {
					t.Errorf("%s: stored state is %s", name, StateName(res.Object.State))
				}
				if res.Object.LifecycleVersion != 2 {
					t.Errorf("%s: the version must advance exactly once, got %d", name, res.Object.LifecycleVersion)
				}

				again, errAgain := applyTo(ctx, m, id, to)
				if errAgain != nil {
					t.Errorf("%s: repeating a transition must not fail: %v", name, errAgain)
					continue
				}
				if again.Changed {
					t.Errorf("%s: repeating a transition must not write again", name)
				}
				if again.Object.LifecycleVersion != 2 {
					t.Errorf("%s: repeating a transition must not advance the version", name)
				}
				continue
			}

			if !errors.Is(err, ErrIllegalTransition) {
				t.Errorf("%s: got %v, want ErrIllegalTransition", name, err)
			}
			stored, getErr := store.GetObject(ctx, id)
			if getErr != nil {
				t.Fatalf("%s: %v", name, getErr)
			}
			if stored.State != from || stored.LifecycleVersion != 1 {
				t.Errorf("%s: a refused transition changed the record", name)
			}
		}
	}
}

// TestUnknownStateIsNeverTransitioned keeps an unreadable record inert.
func TestUnknownStateIsNeverTransitioned(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateUnspecified)
	m := newTestMachine(store)

	if _, err := m.Transition(ctx, "obj", e2eestore.AttachmentStateActive); !errors.Is(err, ErrUnknownState) {
		t.Errorf("Transition: got %v, want ErrUnknownState", err)
	}
	if _, err := m.RequestDelete(ctx, "obj"); !errors.Is(err, ErrUnknownState) {
		t.Errorf("RequestDelete: got %v, want ErrUnknownState", err)
	}
}

// TestRepeatedDeleteRequestProducesNoSecondSideEffect covers the rule that a
// repeated deletion neither fails nor deletes twice.
func TestRepeatedDeleteRequestProducesNoSecondSideEffect(t *testing.T) {
	ctx := context.Background()
	alreadyRevoked := []e2eestore.AttachmentState{
		e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateDeleted,
		e2eestore.AttachmentStateDeleteFailed,
		e2eestore.AttachmentStateRetentionBlocked,
	}
	for _, state := range alreadyRevoked {
		store := e2eestore.NewAttachmentMemory()
		id := "obj-" + StateName(state)
		newTestObject(t, store, id, state)
		m := newTestMachine(store)

		res, err := m.RequestDelete(ctx, id)
		if err != nil {
			t.Fatalf("%s: a repeated delete request must not fail: %v", StateName(state), err)
		}
		if res.Object.State != state {
			t.Errorf("%s: the state changed to %s", StateName(state), StateName(res.Object.State))
		}
		// The record of these objects carries no origin yet, so the first
		// destruction request strengthens it without changing the state.
		if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
			t.Errorf("%s: the destruction origin was not recorded", StateName(state))
		}

		again, err := m.RequestDelete(ctx, id)
		if err != nil {
			t.Fatalf("%s: a second delete request must not fail: %v", StateName(state), err)
		}
		if again.Changed {
			t.Errorf("%s: a second delete request must not write", StateName(state))
		}
		if !again.AlreadyRequested {
			t.Errorf("%s: a second delete request must report AlreadyRequested", StateName(state))
		}
	}

	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj-active", e2eestore.AttachmentStateActive)
	m := newTestMachine(store)
	first, err := m.RequestDelete(ctx, "obj-active")
	if err != nil {
		t.Fatalf("first delete request: %v", err)
	}
	if !first.Changed || first.Object.State != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("the first delete request must move the object to DELETE_PENDING")
	}
	second, err := m.RequestDelete(ctx, "obj-active")
	if err != nil {
		t.Fatalf("second delete request: %v", err)
	}
	if second.Changed || !second.AlreadyRequested {
		t.Errorf("the second delete request must be a no-op that reports AlreadyRequested")
	}
	if second.Object.LifecycleVersion != first.Object.LifecycleVersion {
		t.Errorf("the second delete request must not advance the version")
	}
}

// TestDeletePendingRefusesNewReferences pins the rule that a deletion cannot be
// undone by a racing forward.
func TestDeletePendingRefusesNewReferences(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateActive)
	m := newTestMachine(store)

	first := &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
	}
	if _, err := store.AddReference(ctx, first); err != nil {
		t.Fatalf("a reference on an ACTIVE object must be accepted: %v", err)
	}

	if _, err := m.RequestDelete(ctx, "obj"); err != nil {
		t.Fatalf("delete request: %v", err)
	}

	if _, err := store.AddReference(ctx, first); !errors.Is(err, e2eestore.ErrReferenceRejected) {
		t.Errorf("a repeated reference after revocation: got %v, want ErrReferenceRejected", err)
	}
	forward := &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "c2",
		Seq:            1,
		UserID:         "owner-1",
	}
	if _, err := store.AddReference(ctx, forward); !errors.Is(err, e2eestore.ErrReferenceRejected) {
		t.Errorf("a forward after revocation: got %v, want ErrReferenceRejected", err)
	}
}

// TestBlockedDeletionNeedsAnOrigin keeps the projection decidable.
func TestBlockedDeletionNeedsAnOrigin(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateDeletePending)
	m := newTestMachine(store)

	if _, err := m.BlockDeletion(ctx, "obj", e2eestore.AttachmentReclaimOriginUnspecified); !errors.Is(err, ErrOriginRequired) {
		t.Errorf("BlockDeletion without an origin: got %v, want ErrOriginRequired", err)
	}
	if _, err := m.Transition(ctx, "obj", e2eestore.AttachmentStateRetentionBlocked); !errors.Is(err, ErrOriginRequired) {
		t.Errorf("Transition into RETENTION_BLOCKED without an origin: got %v, want ErrOriginRequired", err)
	}

	stored, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if stored.State != e2eestore.AttachmentStateDeletePending || stored.LifecycleVersion != 1 {
		t.Error("a refused block must leave the record untouched")
	}
}

// TestConcurrentDeleteRequestsWriteExactlyOnce pins the concurrency rule: many
// callers may ask for the same deletion, only one of them writes, and none of
// them fails.
func TestConcurrentDeleteRequestsWriteExactlyOnce(t *testing.T) {
	const callers = 16
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateActive)
	m := newTestMachine(store)

	var wg sync.WaitGroup
	var mu sync.Mutex
	changed, already := 0, 0
	var failures []error
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := m.RequestDelete(ctx, "obj")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = append(failures, err)
				return
			}
			if res.Changed {
				changed++
			} else if res.AlreadyRequested {
				already++
			}
		}()
	}
	close(start)
	wg.Wait()

	if len(failures) > 0 {
		t.Fatalf("concurrent delete requests must not fail: %v", failures)
	}
	if changed != 1 {
		t.Errorf("exactly one caller may write, got %d", changed)
	}
	if already != callers-1 {
		t.Errorf("every other caller must see AlreadyRequested, got %d", already)
	}
	stored, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if stored.State != e2eestore.AttachmentStateDeletePending {
		t.Errorf("final state is %s, want DELETE_PENDING", StateName(stored.State))
	}
	if stored.LifecycleVersion != 2 {
		t.Errorf("the version must advance exactly once, got %d", stored.LifecycleVersion)
	}
}

// TestStateAndBlockedOriginSurviveANewMachine shows that recovery depends on
// persisted state only: a new machine over the same store continues from it.
func TestStateAndBlockedOriginSurviveANewMachine(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateDeletePending)

	first := newTestMachine(store)
	if _, err := first.BlockDeletion(ctx, "obj", e2eestore.AttachmentReclaimOriginStorageExpiry); err != nil {
		t.Fatalf("block deletion: %v", err)
	}

	// A restart is a new machine over the same store. The machine keeps nothing
	// in memory, so anything it still knows has to come from the store.
	second := newTestMachine(store)
	stored, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if stored.State != e2eestore.AttachmentStateRetentionBlocked {
		t.Fatalf("persisted state is %s, want RETENTION_BLOCKED", StateName(stored.State))
	}
	if stored.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		t.Fatalf("the blocked origin did not survive: %d", stored.ReclaimOrigin)
	}

	res, err := second.Transition(ctx, "obj", e2eestore.AttachmentStateDeleting)
	if err != nil {
		t.Fatalf("a restarted machine must continue from the persisted state: %v", err)
	}
	// The origin is carried through the whole reclamation, so the projection of
	// every later state stays decidable.
	if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		t.Error("the origin must be carried into DELETING")
	}
}

// TestBlockedOriginEscalates keeps a blocked destruction request from being
// projected as a mere storage expiry.
func TestBlockedOriginEscalates(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateDeletePending)
	m := newTestMachine(store)

	if _, err := m.BlockDeletion(ctx, "obj", e2eestore.AttachmentReclaimOriginStorageExpiry); err != nil {
		t.Fatalf("block a storage expiry: %v", err)
	}
	res, err := m.BlockDeletion(ctx, "obj", e2eestore.AttachmentReclaimOriginDestruction)
	if err != nil {
		t.Fatalf("block a destruction request: %v", err)
	}
	if !res.Changed {
		t.Fatal("a stronger origin must be written")
	}
	if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Fatalf("origin is %d, want Destruction", res.Object.ReclaimOrigin)
	}

	// A weaker origin must not overwrite the stronger one.
	again, err := m.BlockDeletion(ctx, "obj", e2eestore.AttachmentReclaimOriginStorageExpiry)
	if err != nil {
		t.Fatalf("repeat a weaker block: %v", err)
	}
	if again.Changed {
		t.Error("a weaker origin must not be written")
	}
	if again.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Error("a weaker origin overwrote the stronger one")
	}
}

// TestExpireStorageRefusesBeforeTheLifetimeEnds keeps a permanent or still
// valid object from being turned into EXPIRED.
func TestExpireStorageRefusesBeforeTheLifetimeEnds(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		expiresAt  int64
		wantRefuse bool
	}{
		{name: "permanent", expiresAt: 0, wantRefuse: true},
		{name: "still valid", expiresAt: 3_000, wantRefuse: true},
		{name: "ended", expiresAt: 1_500, wantRefuse: false},
		{name: "ends now", expiresAt: 2_000, wantRefuse: false},
	}
	for _, c := range cases {
		store := e2eestore.NewAttachmentMemory()
		newTestObjectWith(t, store, &e2eestore.AttachmentObject{
			ObjectID:         "obj",
			OwnerUserID:      "owner-1",
			State:            e2eestore.AttachmentStateActive,
			StorageExpiresAt: c.expiresAt,
			LifecycleVersion: 1,
		})
		m := newTestMachine(store)

		res, err := m.ExpireStorage(ctx, "obj")
		if c.wantRefuse {
			if !errors.Is(err, ErrStorageLifetimeNotEnded) {
				t.Errorf("%s: got %v, want ErrStorageLifetimeNotEnded", c.name, err)
			}
			stored, getErr := store.GetObject(ctx, "obj")
			if getErr != nil {
				t.Fatalf("%s: %v", c.name, getErr)
			}
			if stored.State != e2eestore.AttachmentStateActive {
				t.Errorf("%s: a refused expiry changed the state to %s", c.name, StateName(stored.State))
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if res.Object.State != e2eestore.AttachmentStateExpired {
			t.Errorf("%s: state is %s, want EXPIRED", c.name, StateName(res.Object.State))
		}
	}
}

// TestStaleWriteCannotResurrectADeletedObject covers the two ways an object
// could come back: a transition out of DELETED, and a snapshot restored from an
// old backup.
func TestStaleWriteCannotResurrectADeletedObject(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateDeleted)
	m := newTestMachine(store)

	for _, to := range AllStates() {
		if to == e2eestore.AttachmentStateDeleted {
			continue
		}
		if to == e2eestore.AttachmentStateDeletePending {
			// A repeated deletion request on a deleted object is not an error:
			// it finds access already revoked and does nothing.
			res, err := m.RequestDelete(ctx, "obj")
			if err != nil {
				t.Errorf("DELETED -> DELETE_PENDING: a repeated request must not fail: %v", err)
				continue
			}
			if res.Object.State != e2eestore.AttachmentStateDeleted {
				t.Errorf("DELETED -> DELETE_PENDING: a request must not move a deleted object")
			}
			if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
				t.Errorf("DELETED -> DELETE_PENDING: the destruction origin must be recorded")
			}
			continue
		}
		if _, err := applyTo(ctx, m, "obj", to); !errors.Is(err, ErrIllegalTransition) {
			t.Errorf("DELETED -> %s: got %v, want ErrIllegalTransition", StateName(to), err)
		}
	}

	stored, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	stale := *stored
	stale.State = e2eestore.AttachmentStateActive
	stale.LifecycleVersion = stored.LifecycleVersion - 1
	if err := store.UpdateObjectState(ctx, &stale); !errors.Is(err, e2eestore.ErrConflict) {
		t.Errorf("a snapshot restored from an old backup must be refused, got %v", err)
	}

	// A repeated deletion on a deleted object is still not an error.
	res, err := m.RequestDelete(ctx, "obj")
	if err != nil {
		t.Fatalf("a repeated delete request on a deleted object must not fail: %v", err)
	}
	if !res.AlreadyRequested || res.Changed {
		t.Error("a repeated delete request on a deleted object must be a no-op")
	}
}
