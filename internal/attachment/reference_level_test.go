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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

const (
	kindAccessRevoked      = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_ACCESS_REVOKED
	kindReferenceDestroyed = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_REFERENCE_DESTROYED
)

// lastEvent returns the most recently appended lifecycle event.
func lastEvent(t *testing.T, store e2eestore.AttachmentStore) *e2eestore.AttachmentLifecycleEvent {
	t.Helper()
	events, _, err := store.ListLifecycleEvents(context.Background(), 0, 1_000)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("no event was published")
	}
	return events[len(events)-1]
}

func eventCount(t *testing.T, store e2eestore.AttachmentStore) int {
	t.Helper()
	events, _, err := store.ListLifecycleEvents(context.Background(), 0, 1_000)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	return len(events)
}

// TestTheLastValidReferenceGatesTheReclamation pins ADR 0014 section 4.6: the
// object may only be reclaimed once the last VALID reference is gone.
func TestTheLastValidReferenceGatesTheReclamation(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj",
		OwnerUserID:      "owner-1",
		State:            e2eestore.AttachmentStateUploaded,
		LifecycleVersion: 1,
	})
	mgr := newTestManager(store)

	first, err := mgr.BindReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
		ClientMsgID:    "cm-1",
	})
	if err != nil {
		t.Fatalf("bind the first reference: %v", err)
	}
	second, err := mgr.BindReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "c2",
		Seq:            2,
		UserID:         "owner-1",
		HolderID:       "fwd-1",
		ClientMsgID:    "cm-2",
	})
	if err != nil {
		t.Fatalf("bind the second reference: %v", err)
	}
	if first.ReferenceID == second.ReferenceID {
		t.Fatal("two references of one object must have distinct identifiers")
	}

	// A reclamation for a blocking reason needs access to be revoked first.
	revokeAccess(t, store, "obj")

	review, err := mgr.Reviewer().Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if review.MayReclaim {
		t.Fatal("two valid references must block the reclamation")
	}
	if got := len(review.Objects[0].Blocking); got != 2 {
		t.Fatalf("blocking references: got %d, want 2", got)
	}

	if _, err := mgr.DestroyReference(ctx, first.ReferenceID); err != nil {
		t.Fatalf("destroy the first reference: %v", err)
	}
	review, err = mgr.Reviewer().Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review after one destruction: %v", err)
	}
	if review.MayReclaim {
		t.Fatal("one valid reference must still block the reclamation")
	}
	if got := len(review.Objects[0].Blocking); got != 1 {
		t.Fatalf("blocking references after one destruction: got %d, want 1", got)
	}
	if got := len(review.Objects[0].Invalid); got != 1 {
		t.Fatalf("the destroyed reference must be reported as no longer holding the object, got %d", got)
	}

	if _, err := mgr.DestroyReference(ctx, second.ReferenceID); err != nil {
		t.Fatalf("destroy the second reference: %v", err)
	}
	review, err = mgr.Reviewer().Review(ctx, "obj", ReclaimReasonDestruction)
	if err != nil {
		t.Fatalf("review after both destructions: %v", err)
	}
	if !review.MayReclaim {
		t.Fatal("once the last valid reference is gone the object may be reclaimed")
	}
	// The authoritative set still holds both rows: a destruction is a record,
	// not a physical removal.
	if got := len(review.Objects[0].References); got != 2 {
		t.Fatalf("the authoritative set must keep both rows, got %d", got)
	}
}

// TestALateValidReferenceRefusesThePhysicalDeletion pins ADR 0014 section 4.8:
// the authoritative reference set is read again immediately before anything is
// deleted, and a task that lost that race must not consume an attempt.
func TestALateValidReferenceRefusesThePhysicalDeletion(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)

	// The reference exists, as it would have been inserted next to the
	// transition that revoked access: the state check and the insert of
	// AddReference are two operations.
	stored, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
		ClientMsgID:    "cm-1",
	})
	if err != nil {
		t.Fatalf("add the reference: %v", err)
	}

	// The task was planned by a review that did not see the reference.
	task, err := store.CreateDeleteTask(ctx, &e2eestore.AttachmentDeleteTask{
		TaskID:         "task-1",
		ObjectID:       "obj",
		IdempotencyKey: "obj|1||",
		Target:         e2eestore.AttachmentDeleteTargetObject,
		State:          e2eestore.AttachmentDeleteStatePending,
		NextRunAt:      0,
		CreatedAt:      1_000,
		UpdatedAt:      1_000,
	})
	if err != nil {
		t.Fatalf("create the task: %v", err)
	}

	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 7); err != nil {
		t.Fatalf("request destruction: %v", err)
	}

	if _, err := mgr.BeginTask(ctx, task.TaskID); !errors.Is(err, ErrReclaimBlockedByReferences) {
		t.Fatalf("the physical deletion must be refused, got %v", err)
	}
	object, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatal(err)
	}
	if object.State != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("the object must stay in DELETE_PENDING, got %s", StateName(object.State))
	}
	after, err := store.GetDeleteTask(ctx, task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Attempts != 0 || after.State != e2eestore.AttachmentDeleteStatePending {
		t.Fatalf("a refused task must not consume an attempt: %+v", after)
	}

	// The worker must not consume an attempt either: a task that can still
	// succeed must never be pushed towards a dead letter.
	worker := NewWorker(mgr, NewExecutor(store, nil), store, NopLogger{}, nil, func() int64 { return 2_000 })
	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run the due tasks: %v", err)
	}
	if report.Considered != 1 || report.Skipped != 1 || report.Completed != 0 {
		t.Fatalf("the pass must skip the refused task: %+v", report)
	}
	after, err = store.GetDeleteTask(ctx, task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Attempts != 0 || after.DeadLetter {
		t.Fatalf("a refused task must stay untouched: %+v", after)
	}
	_ = stored
}

// TestStorageExpiryStillReclaimsWhileAReferenceIsValid keeps the one reason
// that does not wait for references: an object whose server storage lifetime
// ended must not become downloadable again, and the message keeps a
// placeholder.
func TestStorageExpiryStillReclaimsWhileAReferenceIsValid(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)

	if _, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
		ClientMsgID:    "cm-1",
	}); err != nil {
		t.Fatalf("add the reference: %v", err)
	}

	if _, err := mgr.ExpireStorage(ctx, "obj"); err != nil {
		t.Fatalf("expire the storage lifetime: %v", err)
	}
	if _, err := mgr.RequestStorageReclaim(ctx, "obj"); err != nil {
		t.Fatalf("revoke access: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonStorageExpiry,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan the deletion: %v", err)
	}
	if plan.Blocked {
		t.Fatal("a server storage expiry must not wait for references")
	}
	if len(plan.Tasks) != 1 {
		t.Fatalf("one task was expected, got %d", len(plan.Tasks))
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("the storage expiry deletion must not be refused: %v", err)
	}
	object, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatal(err)
	}
	if object.State != e2eestore.AttachmentStateDeleting {
		t.Fatalf("the object must be DELETING, got %s", StateName(object.State))
	}
}

// TestReferenceLevelEventsCarryTheContractFields pins the reference level event
// fields of protocol slice S1 against the event contract.
func TestReferenceLevelEventsCarryTheContractFields(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj",
		OwnerUserID:      "owner-1",
		State:            e2eestore.AttachmentStateUploaded,
		StorageExpiresAt: 5_000,
		LifecycleVersion: 1,
	})
	mgr := newTestManager(store)

	stored, err := mgr.BindReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
		ClientMsgID:    "cm-1",
	})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if stored.ReferenceID == "" || stored.AttachmentID == "" {
		t.Fatalf("the store must generate both identifiers: %+v", stored)
	}

	bound := lastEvent(t, store)
	if pbattachment.AttachmentLifecycleEventKind(bound.Kind) != kindBound {
		t.Fatalf("the bound event kind: got %d, want %d", bound.Kind, kindBound)
	}
	if bound.ReferenceID != stored.ReferenceID || bound.AttachmentID != stored.AttachmentID {
		t.Fatalf("the bound event must name the reference: %+v", bound)
	}
	if bound.ConversationID != "c1" || bound.ClientMsgID != "cm-1" {
		t.Fatalf("the bound event must carry the message coordinates: %+v", bound)
	}
	if bound.StorageExpiresAt != 5_000 {
		t.Fatalf("the bound event must carry the storage deadline, got %d", bound.StorageExpiresAt)
	}
	if bound.DestroyVersion != 0 || bound.Reason != "" || bound.RequestID != "" {
		t.Fatalf("a bound event must not carry the fields of another kind: %+v", bound)
	}

	if _, err := mgr.RevokeReferenceAccess(ctx, stored.ReferenceID,
		e2eestore.AttachmentReferenceReasonDestruction); err != nil {
		t.Fatalf("revoke access: %v", err)
	}
	revoked := lastEvent(t, store)
	if pbattachment.AttachmentLifecycleEventKind(revoked.Kind) != kindAccessRevoked {
		t.Fatalf("the revocation event kind: got %d, want %d", revoked.Kind, kindAccessRevoked)
	}
	if revoked.ReferenceID != stored.ReferenceID || revoked.ClientMsgID != "cm-1" ||
		revoked.ConversationID != "c1" {
		t.Fatalf("the revocation event must name the reference: %+v", revoked)
	}
	if revoked.Reason != e2eestore.AttachmentReferenceReasonDestruction {
		t.Fatalf("the revocation event must carry the stable reason, got %q", revoked.Reason)
	}

	if _, err := mgr.DestroyReference(ctx, stored.ReferenceID); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	destroyed := lastEvent(t, store)
	if pbattachment.AttachmentLifecycleEventKind(destroyed.Kind) != kindReferenceDestroyed {
		t.Fatalf("the destruction event kind: got %d, want %d", destroyed.Kind, kindReferenceDestroyed)
	}
	if destroyed.DestroyVersion != 1 {
		t.Fatalf("the destruction event must carry the destroy version, got %d", destroyed.DestroyVersion)
	}

	// A repeated destruction publishes nothing new and never advances the
	// version a device already applied.
	before := eventCount(t, store)
	if _, err := mgr.DestroyReference(ctx, stored.ReferenceID); err != nil {
		t.Fatalf("repeat destroy: %v", err)
	}
	if after := eventCount(t, store); after != before {
		t.Fatalf("a repeated destruction must publish no event, got %d then %d", before, after)
	}
	reference, err := store.GetReference(ctx, stored.ReferenceID)
	if err != nil {
		t.Fatal(err)
	}
	if reference.DestroyVersion != 1 {
		t.Fatalf("a repeated destruction must not advance the version, got %d", reference.DestroyVersion)
	}
}

// TestAReferenceThatCannotProduceAConformingEventIsRefused keeps a caller from
// receiving a success that implies an event was published.
func TestAReferenceThatCannotProduceAConformingEventIsRefused(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj",
		OwnerUserID:      "owner-1",
		State:            e2eestore.AttachmentStateUploaded,
		LifecycleVersion: 1,
	})
	mgr := newTestManager(store)

	// The contract types clientMsgID as a required non-empty string.
	if _, err := mgr.BindReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
	}); !errors.Is(err, ErrReferenceEventIncomplete) {
		t.Fatalf("a reference without a client message identifier: got %v, want ErrReferenceEventIncomplete", err)
	}
	// A derived link is a link between objects, not a message reference.
	if _, err := mgr.BindReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceDerived,
		HolderID:       "thumb",
		ConversationID: "c1",
		ClientMsgID:    "cm-1",
	}); !errors.Is(err, ErrReferenceEventIncomplete) {
		t.Fatalf("a derived link: got %v, want ErrReferenceEventIncomplete", err)
	}
	refs, err := store.ListReferences(ctx, "obj")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 0 {
		t.Fatalf("a refused bind must write nothing, got %d rows", len(refs))
	}

	// A reference written without a client message identifier must not be
	// revoked either: nothing may be written before the event is known to be
	// deliverable.
	stored, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "owner-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RevokeReferenceAccess(ctx, stored.ReferenceID,
		e2eestore.AttachmentReferenceReasonDestruction); !errors.Is(err, ErrReferenceEventIncomplete) {
		t.Fatalf("revoking a reference without a client message identifier: got %v, want ErrReferenceEventIncomplete", err)
	}
	unchanged, err := store.GetReference(ctx, stored.ReferenceID)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.State != e2eestore.AttachmentReferenceStateActive {
		t.Fatalf("a refused revocation must write nothing, got state %d", unchanged.State)
	}
	if _, err := mgr.DestroyReference(ctx, stored.ReferenceID); !errors.Is(err, ErrReferenceEventIncomplete) {
		t.Fatalf("destroying a reference without a client message identifier: got %v, want ErrReferenceEventIncomplete", err)
	}
	if _, err := mgr.RevokeReferenceAccess(ctx, "unknown",
		e2eestore.AttachmentReferenceReasonDestruction); !errors.Is(err, ErrReferenceNotFound) {
		t.Fatalf("an unknown reference: got %v, want ErrReferenceNotFound", err)
	}
}

// TestTheOrphanScanIgnoresAReferenceThatNoLongerHoldsTheObject keeps a
// tombstone from keeping an upload alive forever.
func TestTheOrphanScanIgnoresAReferenceThatNoLongerHoldsTheObject(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	mgr := newTestManager(store)
	now := func() int64 { return 2_000 }

	for _, objectID := range []string{"held", "released"} {
		newTestObjectWith(t, store, &e2eestore.AttachmentObject{
			ObjectID:         objectID,
			OwnerUserID:      "owner-1",
			Provider:         "minio",
			Bucket:           "bucket-a",
			ObjectKey:        "objects/" + objectID,
			State:            e2eestore.AttachmentStateUploaded,
			LifecycleVersion: 1,
			CreatedAt:        1_000,
			UpdatedAt:        1_000,
		})
	}
	held, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "held",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            1,
		UserID:         "owner-1",
		ClientMsgID:    "cm-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	released, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "released",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c2",
		Seq:            2,
		UserID:         "owner-1",
		ClientMsgID:    "cm-2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DestroyReference(ctx, released.ReferenceID); err != nil {
		t.Fatalf("destroy the released reference: %v", err)
	}

	scanner := NewScanner(store, mgr, nil, nil, now)
	report, err := scanner.ScanOrphans(ctx, 10, 500)
	if err != nil {
		t.Fatalf("scan orphans: %v", err)
	}
	if report.Planned != 1 {
		t.Fatalf("only the object whose last valid reference is gone may be planned, got %+v", report)
	}
	if report.Skipped != 1 {
		t.Fatalf("the object that still holds a valid reference must be skipped, got %+v", report)
	}
	object, err := store.GetObject(ctx, "held")
	if err != nil {
		t.Fatal(err)
	}
	if object.State != e2eestore.AttachmentStateUploaded {
		t.Fatalf("a held object must stay UPLOADED, got %s", StateName(object.State))
	}
	if _, err := store.GetReference(ctx, held.ReferenceID); err != nil {
		t.Fatalf("the held reference must still exist: %v", err)
	}
}
