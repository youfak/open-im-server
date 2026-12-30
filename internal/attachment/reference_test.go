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
	"fmt"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// newTestReviewer returns a reviewer whose clock is pinned at 2000 ms.
func newTestReviewer(store e2eestore.AttachmentStore, policy RetentionPolicy) *Reviewer {
	return NewReviewer(store, policy, func() int64 { return 2_000 })
}

// newReclaimableObject stores an ACTIVE object whose storage and unreferenced
// deadlines have already ended, so only references and retention can block.
func newReclaimableObject(t *testing.T, store e2eestore.AttachmentStore, objectID string) {
	t.Helper()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:              objectID,
		OwnerUserID:           "owner-1",
		State:                 e2eestore.AttachmentStateActive,
		StorageExpiresAt:      1_500,
		UnreferencedExpiresAt: 1_500,
		LifecycleVersion:      1,
	})
}

func addTestReference(t *testing.T, store e2eestore.AttachmentStore, r *e2eestore.AttachmentReference) {
	t.Helper()
	if _, err := store.AddReference(context.Background(), r); err != nil {
		t.Fatalf("add reference %v on %s: %v", r.Kind, r.ObjectID, err)
	}
}

// revokeAccess moves objects to DELETE_PENDING.
//
// It is the state a review for a reference-blocking reason requires: the
// object must no longer be able to gain a reference, otherwise the review could
// be invalidated by a racing forward.
func revokeAccess(t *testing.T, store e2eestore.AttachmentStore, objectIDs ...string) {
	t.Helper()
	m := newTestMachine(store)
	for _, id := range objectIDs {
		if _, err := m.RequestDelete(context.Background(), id); err != nil {
			t.Fatalf("revoke access on %s: %v", id, err)
		}
	}
}

// blockingReasons are the reasons that require an empty authoritative
// reference set.
var blockingReasons = []ReclaimReason{
	ReclaimReasonUnreferenced,
	ReclaimReasonOrphan,
	ReclaimReasonDestruction,
	ReclaimReasonMigration,
	ReclaimReasonCompensation,
}

// independentKinds are the reference kinds that always block on their own. A
// derived link is not one of them: it is part of the group.
var independentKinds = []e2eestore.AttachmentReferenceKind{
	e2eestore.AttachmentReferenceMessage,
	e2eestore.AttachmentReferenceConversation,
	e2eestore.AttachmentReferenceUserVisibility,
	e2eestore.AttachmentReferenceForward,
	e2eestore.AttachmentReferenceFavorite,
	e2eestore.AttachmentReferenceArchive,
}

// TestReviewNeedsAReason keeps the blocking rules decidable.
func TestReviewNeedsAReason(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	r := newTestReviewer(store, nil)

	if _, err := r.Review(ctx, "obj", ReclaimReasonUnspecified); !errors.Is(err, ErrReclaimReasonRequired) {
		t.Errorf("Review: got %v, want ErrReclaimReasonRequired", err)
	}
	if _, err := r.ReviewGroup(ctx, "obj", ReclaimReasonUnspecified); !errors.Is(err, ErrReclaimReasonRequired) {
		t.Errorf("ReviewGroup: got %v, want ErrReclaimReasonRequired", err)
	}
}

// TestAnyAuthoritativeReferenceBlocksAReclamation walks every independent
// reference kind against every reason that needs an empty reference set.
func TestAnyAuthoritativeReferenceBlocksAReclamation(t *testing.T) {
	ctx := context.Background()
	for _, kind := range independentKinds {
		for _, reason := range blockingReasons {
			name := fmt.Sprintf("kind=%d reason=%s", kind, reason)
			store := e2eestore.NewAttachmentMemory()
			newReclaimableObject(t, store, "obj")
			addTestReference(t, store, &e2eestore.AttachmentReference{
				ObjectID:       "obj",
				Kind:           kind,
				ConversationID: "c1",
				Seq:            1,
				UserID:         "owner-1",
				HolderID:       "holder-1",
			})
			revokeAccess(t, store, "obj")
			r := newTestReviewer(store, nil)

			review, err := r.Review(ctx, "obj", reason)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if review.MayReclaim {
				t.Errorf("%s: a reference must block the reclamation", name)
			}
			if len(review.Objects) != 1 || len(review.Objects[0].Blocking) != 1 {
				t.Errorf("%s: the blocking set must contain the reference", name)
			}
			if review.Objects[0].AuthoritativeCount != 1 {
				t.Errorf("%s: authoritative count is %d", name, review.Objects[0].AuthoritativeCount)
			}
			if review.Objects[0].StillAcceptsReferences {
				t.Errorf("%s: access was revoked, so the review must be stable", name)
			}
		}
	}
}

// TestAnObjectWithoutReferencesMayBeReclaimed is the other half of the rule.
func TestAnObjectWithoutReferencesMayBeReclaimed(t *testing.T) {
	ctx := context.Background()
	reasons := append([]ReclaimReason{ReclaimReasonStorageExpiry}, blockingReasons...)
	for _, reason := range reasons {
		store := e2eestore.NewAttachmentMemory()
		newReclaimableObject(t, store, "obj")
		if reason != ReclaimReasonStorageExpiry {
			revokeAccess(t, store, "obj")
		}
		r := newTestReviewer(store, nil)

		review, err := r.Review(ctx, "obj", reason)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if !review.MayReclaim {
			t.Errorf("%s: an unreferenced object past its deadline must be reclaimable", reason)
		}
	}
}

// TestAReviewIsRefusedWhileTheObjectStillAcceptsReferences pins the stability
// rule: a review that a racing forward could invalidate is not a decision.
func TestAReviewIsRefusedWhileTheObjectStillAcceptsReferences(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	r := newTestReviewer(store, nil)

	unstable, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review before revocation: %v", err)
	}
	if unstable.MayReclaim {
		t.Error("a review must not allow a reclamation while the object can still gain a reference")
	}
	if !unstable.Objects[0].StillAcceptsReferences {
		t.Error("StillAcceptsReferences must be reported")
	}

	revokeAccess(t, store, "obj")
	stable, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review after revocation: %v", err)
	}
	if !stable.MayReclaim {
		t.Error("after access is revoked an unreferenced object must be reclaimable")
	}
	if stable.Objects[0].StillAcceptsReferences {
		t.Error("a revoked object no longer accepts references")
	}

	// Server storage expiry is the exception: it does not wait for references.
	other := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, other, "obj")
	expiry, err := newTestReviewer(other, nil).Review(ctx, "obj", ReclaimReasonStorageExpiry)
	if err != nil {
		t.Fatalf("storage expiry review: %v", err)
	}
	if !expiry.MayReclaim {
		t.Error("a storage expiry must not wait for access revocation")
	}
}

// TestStorageExpiryIsNotBlockedByAMessageReference pins the one exception: the
// remote copy may be reclaimed while the message still references it, because
// the message keeps a placeholder and a client keeps its local copy.
func TestStorageExpiryIsNotBlockedByAMessageReference(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
	})
	r := newTestReviewer(store, nil)

	expiry, err := r.Review(ctx, "obj", ReclaimReasonStorageExpiry)
	if err != nil {
		t.Fatalf("storage expiry review: %v", err)
	}
	if !expiry.MayReclaim {
		t.Error("a message reference must not keep the remote object past its storage lifetime")
	}

	revokeAccess(t, store, "obj")
	destruction, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("destruction review: %v", err)
	}
	if destruction.MayReclaim {
		t.Error("a message reference must block a destruction reclamation")
	}
}

// TestDeadlineNotReachedBlocks keeps a collector from reclaiming early.
func TestDeadlineNotReachedBlocks(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:              "obj",
		OwnerUserID:           "owner-1",
		State:                 e2eestore.AttachmentStateActive,
		StorageExpiresAt:      3_000,
		UnreferencedExpiresAt: 3_000,
		LifecycleVersion:      1,
	})
	revokeAccess(t, store, "obj")
	r := newTestReviewer(store, nil)

	for _, reason := range []ReclaimReason{ReclaimReasonStorageExpiry, ReclaimReasonUnreferenced} {
		review, err := r.Review(ctx, "obj", reason)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if review.MayReclaim {
			t.Errorf("%s: a deadline that has not ended must block", reason)
		}
		if !review.Objects[0].DeadlineNotReached {
			t.Errorf("%s: DeadlineNotReached must be reported", reason)
		}
	}

	// A permanent object has no storage deadline, so a storage expiry must
	// never reclaim it.
	permanent := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, permanent, &e2eestore.AttachmentObject{
		ObjectID:         "obj",
		OwnerUserID:      "owner-1",
		State:            e2eestore.AttachmentStateActive,
		LifecycleVersion: 1,
	})
	pr := newTestReviewer(permanent, nil)
	review, err := pr.Review(ctx, "obj", ReclaimReasonStorageExpiry)
	if err != nil {
		t.Fatalf("permanent object: %v", err)
	}
	if review.MayReclaim {
		t.Error("a permanent object must never be reclaimed by a storage expiry")
	}
}

// cachedCounterStore simulates a store that keeps its own advisory counter, so
// a drift can be produced and repaired in a test. The authoritative set stays
// whatever the embedded store holds.
type cachedCounterStore struct {
	e2eestore.AttachmentStore
	mu     sync.Mutex
	cached map[string]int64
}

func newCachedCounterStore(inner e2eestore.AttachmentStore) *cachedCounterStore {
	return &cachedCounterStore{AttachmentStore: inner, cached: make(map[string]int64)}
}

func (c *cachedCounterStore) CountReferences(ctx context.Context, objectID string) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cached[objectID], nil
}

func (c *cachedCounterStore) RecountReferences(ctx context.Context, objectID string) (int64, error) {
	refs, err := c.AttachmentStore.ListReferences(ctx, objectID)
	if err != nil {
		return 0, err
	}
	n := int64(len(refs))
	c.mu.Lock()
	c.cached[objectID] = n
	c.mu.Unlock()
	return n, nil
}

// TestADriftedCounterNeverDecides is the central rule: a counter that says
// "nothing references this" must not unblock a deletion, and a counter that
// says "five references" must not block one.
func TestADriftedCounterNeverDecides(t *testing.T) {
	ctx := context.Background()

	// The counter under-reports: it says zero while a reference exists.
	under := newCachedCounterStore(e2eestore.NewAttachmentMemory())
	newReclaimableObject(t, under, "obj")
	addTestReference(t, under, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
	})
	revokeAccess(t, under, "obj")
	review, err := newTestReviewer(under, nil).Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("under-reporting counter: %v", err)
	}
	if review.MayReclaim {
		t.Error("a counter that reports zero must not unblock a deletion")
	}
	if review.Objects[0].CounterDrift != -1 {
		t.Errorf("drift is %d, want -1", review.Objects[0].CounterDrift)
	}

	// The counter over-reports: it says five while nothing references the object.
	over := newCachedCounterStore(e2eestore.NewAttachmentMemory())
	newReclaimableObject(t, over, "obj")
	over.cached["obj"] = 5
	revokeAccess(t, over, "obj")
	review, err = newTestReviewer(over, nil).Review(ctx, "obj", ReclaimReasonOrphan)
	if err != nil {
		t.Fatalf("over-reporting counter: %v", err)
	}
	if !review.MayReclaim {
		t.Error("a counter that reports five must not block a deletion of an unreferenced object")
	}
	if review.Objects[0].CounterDrift != 5 {
		t.Errorf("drift is %d, want 5", review.Objects[0].CounterDrift)
	}
}

// TestCounterDriftIsDetectableAndRepairable covers the reconciliation loop: the
// drift is reported, and a recount repairs the counter from the authoritative
// set without a caller supplying a number.
func TestCounterDriftIsDetectableAndRepairable(t *testing.T) {
	ctx := context.Background()
	store := newCachedCounterStore(e2eestore.NewAttachmentMemory())
	newReclaimableObject(t, store, "obj")
	for seq := int64(1); seq <= 2; seq++ {
		addTestReference(t, store, &e2eestore.AttachmentReference{
			ObjectID:       "obj",
			Kind:           e2eestore.AttachmentReferenceMessage,
			ConversationID: "c1",
			Seq:            seq,
			UserID:         "owner-1",
		})
	}
	revokeAccess(t, store, "obj")
	r := newTestReviewer(store, nil)

	before, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review before recount: %v", err)
	}
	if before.Objects[0].CounterDrift != -2 {
		t.Fatalf("drift before recount is %d, want -2", before.Objects[0].CounterDrift)
	}

	count, err := r.Recount(ctx, "obj")
	if err != nil {
		t.Fatalf("recount: %v", err)
	}
	if count != 2 {
		t.Fatalf("recount returned %d, want the authoritative 2", count)
	}

	after, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review after recount: %v", err)
	}
	if after.Objects[0].CounterDrift != 0 {
		t.Errorf("drift after recount is %d, want 0", after.Objects[0].CounterDrift)
	}
	if after.MayReclaim != before.MayReclaim {
		t.Error("repairing a counter must not change the decision")
	}
}

// TestSelfDeleteDoesNotAffectAnotherUser is the "delete for me only" rule.
func TestSelfDeleteDoesNotAffectAnotherUser(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceUserVisibility,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "user-a",
		HolderID:       "user-a",
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceUserVisibility,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "user-b",
		HolderID:       "user-b",
	})
	r := newTestReviewer(store, nil)

	removed, err := r.RemoveUserReferences(ctx, "obj", "user-a")
	if err != nil {
		t.Fatalf("remove user-a references: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed %d references, want 1", removed)
	}

	refs, err := store.ListReferences(ctx, "obj")
	if err != nil {
		t.Fatalf("list references: %v", err)
	}
	if len(refs) != 1 || refs[0].UserID != "user-b" {
		t.Fatalf("the other user must keep its reference, got %d references", len(refs))
	}

	revokeAccess(t, store, "obj")
	review, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if review.MayReclaim {
		t.Error("a self delete must not make the object reclaimable for everybody")
	}

	if _, err := r.RemoveUserReferences(ctx, "obj", "user-b"); err != nil {
		t.Fatalf("remove user-b references: %v", err)
	}
	review, err = r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review after both: %v", err)
	}
	if !review.MayReclaim {
		t.Error("once no reference is left the object must be reclaimable")
	}
}

// TestRemoveUserReferencesNeverTouchesADerivedLink keeps the object graph
// intact: a derived link is structural, not a user reference.
func TestRemoveUserReferencesNeverTouchesADerivedLink(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "thumb",
		OwnerUserID:         "owner-1",
		State:               e2eestore.AttachmentStateActive,
		DerivedFromObjectID: "obj",
		LifecycleVersion:    1,
	})
	r := newTestReviewer(store, nil)
	if _, err := r.AddDerivedReference(ctx, "obj", "thumb"); err != nil {
		t.Fatalf("add derived reference: %v", err)
	}
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceUserVisibility,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
	})

	removed, err := r.RemoveUserReferences(ctx, "obj", "owner-1")
	if err != nil {
		t.Fatalf("remove user references: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed %d references, want only the user reference", removed)
	}
	refs, err := store.ListReferences(ctx, "obj")
	if err != nil {
		t.Fatalf("list references: %v", err)
	}
	if len(refs) != 1 || refs[0].Kind != e2eestore.AttachmentReferenceDerived {
		t.Error("the derived link must survive a self delete")
	}
}

// TestRemoveMessageReferencesOnlyClearsThatMessage pins the scope of a revoke
// and of a both-side deletion: only the references that message produced are
// cleared, and an independent forward keeps blocking.
func TestRemoveMessageReferencesOnlyClearsThatMessage(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "user-a",
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceUserVisibility,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "user-b",
		HolderID:       "user-b",
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "c2",
		Seq:            9,
		UserID:         "user-c",
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceFavorite,
		ConversationID: "c1",
		Seq:            2,
		UserID:         "user-a",
	})
	r := newTestReviewer(store, nil)

	removed, err := r.RemoveMessageReferences(ctx, "obj", "c1", 1)
	if err != nil {
		t.Fatalf("remove message references: %v", err)
	}
	if removed != 2 {
		t.Fatalf("removed %d references, want the 2 of that message", removed)
	}

	revokeAccess(t, store, "obj")
	review, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if review.MayReclaim {
		t.Error("an independent forward and a favourite of another message must keep blocking")
	}
	if review.Objects[0].AuthoritativeCount != 2 {
		t.Errorf("authoritative count is %d, want 2", review.Objects[0].AuthoritativeCount)
	}
}

// TestDerivedGroupIsReclaimedTogether covers group reclamation: a thumbnail is
// reclaimed with its original, and an independent reference on the thumbnail
// blocks the whole group.
func TestDerivedGroupIsReclaimedTogether(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:              "thumb",
		OwnerUserID:           "owner-1",
		State:                 e2eestore.AttachmentStateActive,
		DerivedFromObjectID:   "obj",
		StorageExpiresAt:      1_500,
		UnreferencedExpiresAt: 1_500,
		LifecycleVersion:      1,
	})
	r := newTestReviewer(store, nil)
	if _, err := r.AddDerivedReference(ctx, "obj", "thumb"); err != nil {
		t.Fatalf("add derived reference: %v", err)
	}
	revokeAccess(t, store, "obj", "thumb")

	// A single-object review must not reclaim an original whose derived object
	// would be left behind.
	single, err := r.Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("single review: %v", err)
	}
	if single.MayReclaim {
		t.Error("a single-object review must not reclaim an object that has derived objects")
	}

	group, err := r.ReviewGroup(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("group review: %v", err)
	}
	if !group.MayReclaim {
		t.Error("a group without independent references must be reclaimable")
	}
	if len(group.Objects) != 2 {
		t.Fatalf("the group has %d members, want 2", len(group.Objects))
	}

	// An independent reference on the derived object blocks the whole group. It
	// has to be written while the object still accepts references.
	other := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, other, "obj")
	newTestObjectWith(t, other, &e2eestore.AttachmentObject{
		ObjectID:              "thumb",
		OwnerUserID:           "owner-1",
		State:                 e2eestore.AttachmentStateActive,
		DerivedFromObjectID:   "obj",
		StorageExpiresAt:      1_500,
		UnreferencedExpiresAt: 1_500,
		LifecycleVersion:      1,
	})
	r2 := newTestReviewer(other, nil)
	if _, err := r2.AddDerivedReference(ctx, "obj", "thumb"); err != nil {
		t.Fatalf("add derived reference: %v", err)
	}
	addTestReference(t, other, &e2eestore.AttachmentReference{
		ObjectID:       "thumb",
		Kind:           e2eestore.AttachmentReferenceFavorite,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
	})
	revokeAccess(t, other, "obj", "thumb")

	group, err = r2.ReviewGroup(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("group review with a favourite: %v", err)
	}
	if group.MayReclaim {
		t.Error("an independent reference on a derived object must block the group")
	}
	var original, derived *ObjectReview
	for _, one := range group.Objects {
		switch one.ObjectID {
		case "obj":
			original = one
		case "thumb":
			derived = one
		}
	}
	if original == nil || derived == nil {
		t.Fatal("both members must be reviewed")
	}
	if !original.MayReclaim {
		t.Error("the derived link itself must not block the original inside its group")
	}
	if derived.MayReclaim {
		t.Error("the favourite must block the derived object")
	}
}

// TestDerivedLinkAcrossAccountOrAttachmentIsRefused keeps a group reclamation
// from reaching an object of another account or of another attachment.
func TestDerivedLinkAcrossAccountOrAttachmentIsRefused(t *testing.T) {
	ctx := context.Background()
	original := &e2eestore.AttachmentObject{ObjectID: "obj", OwnerUserID: "owner-1"}

	cases := []struct {
		name    string
		derived *e2eestore.AttachmentObject
		want    error
	}{
		{name: "self", derived: &e2eestore.AttachmentObject{ObjectID: "obj", OwnerUserID: "owner-1", DerivedFromObjectID: "obj"}, want: ErrDerivedSelfLink},
		{name: "another account", derived: &e2eestore.AttachmentObject{ObjectID: "thumb", OwnerUserID: "owner-2", DerivedFromObjectID: "obj"}, want: ErrDerivedCrossAccount},
		{name: "another attachment", derived: &e2eestore.AttachmentObject{ObjectID: "thumb", OwnerUserID: "owner-1", DerivedFromObjectID: "other"}, want: ErrDerivedCrossAttachment},
		{name: "not derived", derived: &e2eestore.AttachmentObject{ObjectID: "thumb", OwnerUserID: "owner-1"}, want: ErrDerivedCrossAttachment},
	}
	for _, c := range cases {
		if err := ValidateDerivedLink(original, c.derived); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if err := ValidateDerivedLink(nil, original); !errors.Is(err, ErrDerivedLinkInvalid) {
		t.Errorf("nil original: got %v, want ErrDerivedLinkInvalid", err)
	}

	// The same rules apply through the reviewer, and a link written behind its
	// back still stops a group review.
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "thumb",
		OwnerUserID:         "owner-2",
		State:               e2eestore.AttachmentStateActive,
		DerivedFromObjectID: "obj",
		LifecycleVersion:    1,
	})
	r := newTestReviewer(store, nil)
	if _, err := r.AddDerivedReference(ctx, "obj", "thumb"); !errors.Is(err, ErrDerivedCrossAccount) {
		t.Errorf("AddDerivedReference across accounts: got %v, want ErrDerivedCrossAccount", err)
	}

	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID: "obj",
		Kind:     e2eestore.AttachmentReferenceDerived,
		HolderID: "thumb",
	})
	revokeAccess(t, store, "obj")
	if _, err := r.ReviewGroup(ctx, "obj", ReclaimReasonDestruction); !errors.Is(err, ErrDerivedCrossAccount) {
		t.Errorf("group review with a cross-account link: got %v, want ErrDerivedCrossAccount", err)
	}
}

// fixedRetention blocks every reclamation.
type fixedRetention struct {
	forced bool
	reason string
	err    error
}

func (f fixedRetention) ForcedRetention(context.Context, *e2eestore.AttachmentObject) (bool, string, error) {
	return f.forced, f.reason, f.err
}

// TestForcedRetentionBlocksEveryReason covers the group and system policies of
// ADR 0009 section 2.15.
func TestForcedRetentionBlocksEveryReason(t *testing.T) {
	ctx := context.Background()
	reasons := append([]ReclaimReason{ReclaimReasonStorageExpiry}, blockingReasons...)
	for _, reason := range reasons {
		store := e2eestore.NewAttachmentMemory()
		newReclaimableObject(t, store, "obj")
		if reason != ReclaimReasonStorageExpiry {
			revokeAccess(t, store, "obj")
		}
		r := newTestReviewer(store, fixedRetention{forced: true, reason: "group dissolution policy"})

		review, err := r.Review(ctx, "obj", reason)
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if review.MayReclaim {
			t.Errorf("%s: a forced retention must block", reason)
		}
		if !review.Objects[0].ForcedRetention || review.Objects[0].ForcedRetentionReason == "" {
			t.Errorf("%s: the retention reason must be reported", reason)
		}
	}

	// A policy that cannot answer must not be read as "no retention".
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	revokeAccess(t, store, "obj")
	broken := newTestReviewer(store, fixedRetention{err: errors.New("policy unavailable")})
	if _, err := broken.Review(ctx, "obj", ReclaimReasonOrphan); err == nil {
		t.Error("a policy error must not be read as no retention")
	}
}

// TestUnknownStateIsNeverReclaimed keeps an unreadable record inert.
func TestUnknownStateIsNeverReclaimed(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObject(t, store, "obj", e2eestore.AttachmentStateUnspecified)
	r := newTestReviewer(store, nil)

	review, err := r.Review(ctx, "obj", ReclaimReasonOrphan)
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if review.MayReclaim {
		t.Error("an object with an unknown state must never be reclaimed")
	}
	if !review.Objects[0].UnknownState {
		t.Error("UnknownState must be reported")
	}
}

// TestAnOversizedGroupIsRefused keeps a corrupted or hostile link graph from
// turning one review into an unbounded walk.
func TestAnOversizedGroupIsRefused(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	r := newTestReviewer(store, nil)

	newReclaimableObject(t, store, "obj-0")
	for i := 1; i <= maxGroupMembers; i++ {
		id := fmt.Sprintf("obj-%d", i)
		newTestObjectWith(t, store, &e2eestore.AttachmentObject{
			ObjectID:            id,
			OwnerUserID:         "owner-1",
			State:               e2eestore.AttachmentStateActive,
			DerivedFromObjectID: fmt.Sprintf("obj-%d", i-1),
			LifecycleVersion:    1,
		})
		if _, err := r.AddDerivedReference(ctx, fmt.Sprintf("obj-%d", i-1), id); err != nil {
			t.Fatalf("link %d: %v", i, err)
		}
	}

	if _, err := r.ReviewGroup(ctx, "obj-0", ReclaimReasonDestruction); !errors.Is(err, ErrGroupTooLarge) {
		t.Errorf("got %v, want ErrGroupTooLarge", err)
	}
}
