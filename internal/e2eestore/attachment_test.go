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

package e2eestore

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
)

// reviewedAttachmentFields is the complete, reviewed field set of every
// attachment type.
//
// AGENTS.md section 16.2 requires the attachment key, the original file name,
// the original MIME type, the plaintext hash and every media property to stay
// inside the end-to-end encrypted body. The guard below therefore fails on any
// new field, so that adding one is a deliberate, reviewed change rather than
// an accident.
var reviewedAttachmentFields = map[string][]string{
	"AttachmentObject": {
		"ObjectID",
		// Reviewed 2026-12-30 (T10.20, ADR 0015): the server generated
		// identifier of the logical attachment. It is an opaque random value
		// that is independent of ObjectID and of every referenceID, it is not
		// a credential, and it carries no key, no file name, no MIME type, no
		// plaintext hash and no media property.
		"AttachmentID",
		"OwnerUserID", "OwnerDeviceID",
		"Provider", "Bucket", "ObjectKey", "VersionID",
		"ContainerVersion", "CiphertextLength", "ChunkSize", "Role",
		"DerivedFromObjectID",
		"State", "ReclaimOrigin",
		"StorageExpiresAt", "AttachmentDestroyAt", "UnreferencedExpiresAt",
		"LifecycleVersion", "CreatedAt", "UpdatedAt",
	},
	"AttachmentUploadSession": {
		"UploadID", "ObjectID", "OwnerUserID", "OwnerDeviceID",
		"PartSize", "MaxParts",
		"StoragePolicy", "RequestedStorageTTLSeconds", "StorageExpiresAt", "ExpiresAt",
		"State", "CiphertextLength", "CreatedAt", "UpdatedAt",
		// Reviewed 2026-12-30 (T10.2): the provider upload id an abort has to
		// name, and the transport check of the CIPHERTEXT. None of them is an
		// attachment key, an original file name, an original MIME type, a
		// plaintext hash or a media property, and the checksum is never used
		// for deduplication.
		"ProviderUploadID", "ChecksumAlgorithm", "CiphertextChecksum",
	},
	"AttachmentReference": {
		"ObjectID", "Kind",
		// Reviewed 2026-12-30 (T10.20, ADR 0014): the server generated
		// reference identifier, the attachment identifier copied from the
		// object record, the client message identifier a device needs in order
		// to attach a reference level event to the message it holds, and the
		// reference level access, expiry and deletion state. None of them is an
		// attachment key, an original file name, an original MIME type, a
		// plaintext hash or a media property, and the client message
		// identifier is never used for authorization or for the idempotency of
		// an authoritative decision.
		"ReferenceID", "AttachmentID", "ClientMsgID",
		"ConversationID", "Seq", "UserID", "HolderID",
		"State", "ExpiresAt", "DestroyVersion", "DestroyedAt", "RevokeReason",
		"CreatedAt", "UpdatedAt",
	},
	"AttachmentDeleteTask": {
		"TaskID", "ObjectID", "IdempotencyKey",
		"Target", "TargetVersionID", "TargetUploadID",
		"State", "Attempts", "NextRunAt", "LastError", "DeadLetter",
		"CreatedAt", "UpdatedAt",
	},
	"AttachmentLifecycleEvent": {
		"ObjectID", "Kind", "OccurredAt", "LifecycleVersion", "ConversationID", "Seq",
		// Reviewed 2026-12-30 (T10.20, protocol slice S1): the reference level
		// fields of the protocol event. They carry identifiers, an unsigned
		// storage deadline, a monotonic destroy version, a stable machine
		// readable reason and a resend request identifier. None of them is an
		// attachment key, an original file name, an original MIME type, a
		// plaintext hash or a media property.
		"ReferenceID", "AttachmentID", "ClientMsgID",
		"StorageExpiresAt", "DestroyVersion", "Reason", "RequestID",
	},
	"AttachmentUsage": {
		"Scope", "Day",
		"AddedBytes", "ReleasedBytes", "ObjectCount",
		"OrphanedObjects", "OrphanedBytes",
		"PendingUploads", "HistoricalVersionBytes",
	},
}

func TestAttachmentTypesCarryOnlyReviewedFields(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(AttachmentObject{}),
		reflect.TypeOf(AttachmentUploadSession{}),
		reflect.TypeOf(AttachmentReference{}),
		reflect.TypeOf(AttachmentDeleteTask{}),
		reflect.TypeOf(AttachmentLifecycleEvent{}),
		reflect.TypeOf(AttachmentUsage{}),
	}
	seen := make(map[string]bool, len(types))
	for _, typ := range types {
		name := typ.Name()
		want, ok := reviewedAttachmentFields[name]
		if !ok {
			t.Fatalf("type %q is new; review it against AGENTS.md section 16.2 and add it to reviewedAttachmentFields before it can ship", name)
		}
		seen[name] = true

		got := make(map[string]bool, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			got[typ.Field(i).Name] = true
		}
		for _, field := range want {
			if !got[field] {
				t.Errorf("type %q lost field %q", name, field)
			}
			delete(got, field)
		}
		for field := range got {
			t.Errorf("type %q gained field %q; an attachment key, an original file name, an original MIME type, a plaintext hash and every media property must stay inside the encrypted body", name, field)
		}
	}
	for name := range reviewedAttachmentFields {
		if !seen[name] {
			t.Errorf("type %q disappeared from the package", name)
		}
	}
}

func newAttachmentObject(objectID, owner string) *AttachmentObject {
	return &AttachmentObject{
		ObjectID:         objectID,
		OwnerUserID:      owner,
		OwnerDeviceID:    "dev-1",
		Provider:         "minio",
		Bucket:           "bucket-a",
		ObjectKey:        "objects/" + objectID,
		VersionID:        "v-1",
		ContainerVersion: 1,
		CiphertextLength: 214,
		ChunkSize:        65536,
		Role:             1,
		State:            AttachmentStateUploaded,
		LifecycleVersion: 1,
		CreatedAt:        1000,
		UpdatedAt:        1000,
	}
}

func TestAttachmentObjectRecordsItsExactStorageLocation(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetObject(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	// A provider or bucket switch must not make a historical object
	// impossible to clean up, so every part of the location is kept.
	if got.Provider != "minio" || got.Bucket != "bucket-a" ||
		got.ObjectKey != "objects/obj-1" || got.VersionID != "v-1" {
		t.Fatalf("storage location was not preserved: %+v", got)
	}
}

func TestCreateObjectRefusesAReferenceOwnedByAnotherAccount(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-b"))
	if !errors.Is(err, ErrObjectOwnedByAnotherAccount) {
		t.Fatalf("a client must never be able to reference an object another user uploaded, got %v", err)
	}
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("the same owner must get ErrDuplicate, got %v", err)
	}
}

func TestUpdateObjectStateRefusesARolledBackVersion(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	if err := m.UpdateObjectState(ctx, &AttachmentObject{
		ObjectID:         "obj-1",
		State:            AttachmentStateActive,
		LifecycleVersion: 2,
		UpdatedAt:        2000,
	}); err != nil {
		t.Fatal(err)
	}
	// A snapshot restored from an old backup must never put a deleted object
	// back into a downloadable state.
	err := m.UpdateObjectState(ctx, &AttachmentObject{
		ObjectID:         "obj-1",
		State:            AttachmentStateActive,
		LifecycleVersion: 1,
		UpdatedAt:        1500,
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("a lower lifecycle version must be refused, got %v", err)
	}
	if err := m.UpdateObjectState(ctx, &AttachmentObject{
		ObjectID:         "missing",
		LifecycleVersion: 9,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown object must report ErrNotFound, got %v", err)
	}
}

func TestOnlyStatesBeforeDeletionAcceptReferences(t *testing.T) {
	accepting := []AttachmentState{
		AttachmentStatePendingUpload,
		AttachmentStateUploading,
		AttachmentStateUploaded,
		AttachmentStateBound,
		AttachmentStateActive,
		AttachmentStateExpired,
		AttachmentStateOrphaned,
	}
	for _, state := range accepting {
		if !state.AcceptsReferences() {
			t.Errorf("state %d must still accept references", state)
		}
	}
	refusing := []AttachmentState{
		AttachmentStateUnspecified,
		AttachmentStateDeletePending,
		AttachmentStateDeleting,
		AttachmentStateDeleted,
		AttachmentStateDeleteFailed,
		AttachmentStateRetentionBlocked,
	}
	for _, state := range refusing {
		if state.AcceptsReferences() {
			t.Errorf("state %d must refuse new references", state)
		}
	}
}

func TestReferenceIsRejectedOnceDeletionStarted(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	o := newAttachmentObject("obj-1", "user-a")
	o.State = AttachmentStateDeletePending
	if err := m.CreateObject(ctx, o); err != nil {
		t.Fatal(err)
	}
	_, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceForward,
		ConversationID: "conv-1",
		Seq:            7,
		HolderID:       "fwd-1",
	})
	if !errors.Is(err, ErrReferenceRejected) {
		t.Fatalf("a racing forward must not undo a deletion, got %v", err)
	}
}

func TestReferenceIdentityIsIdempotentAndRemovable(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	ref := &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            7,
	}
	for i := 0; i < 3; i++ {
		if _, err := m.AddReference(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
	list, err := m.ListReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("a repeated reference must not create a second one, got %d", len(list))
	}
	// A forward of the same message is a different reference.
	if _, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceForward,
		ConversationID: "conv-1",
		Seq:            7,
		HolderID:       "fwd-1",
	}); err != nil {
		t.Fatal(err)
	}
	if list, err = m.ListReferences(ctx, "obj-1"); err != nil || len(list) != 2 {
		t.Fatalf("a forward must be a separate reference, got %d (%v)", len(list), err)
	}
	// Removing twice must not be an error: a retried delete is not a failure.
	for i := 0; i < 2; i++ {
		if err := m.RemoveReference(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
	if list, err = m.ListReferences(ctx, "obj-1"); err != nil || len(list) != 1 {
		t.Fatalf("only the forward must remain, got %d (%v)", len(list), err)
	}
}

// A counter can drift. The authoritative query must stay correct, which is
// exactly why a deletion may never rely on the counter alone.
func TestAuthoritativeReferencesSurviveACounterThatDrifted(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            1,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate a drifted counter.
	m.mu.Lock()
	m.refCount["obj-1"] = 0
	m.mu.Unlock()

	count, err := m.CountReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("the simulated drift did not take effect, count=%d", count)
	}
	list, err := m.ListReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("the authoritative query must still report the reference, got %d", len(list))
	}
}

func TestDeleteTaskIsIdempotentOnItsKey(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	task := &AttachmentDeleteTask{
		TaskID:         "task-1",
		ObjectID:       "obj-1",
		IdempotencyKey: "delete:obj-1:object",
		Target:         AttachmentDeleteTargetObject,
		State:          AttachmentDeleteStatePending,
		NextRunAt:      1000,
		CreatedAt:      1000,
		UpdatedAt:      1000,
	}
	first, err := m.CreateDeleteTask(ctx, task)
	if err != nil {
		t.Fatal(err)
	}
	// A repeated delete request with a different task id must still resolve to
	// the task that already exists, so no second physical deletion is created.
	repeat := *task
	repeat.TaskID = "task-2"
	second, err := m.CreateDeleteTask(ctx, &repeat)
	if err != nil {
		t.Fatal(err)
	}
	if second.TaskID != first.TaskID {
		t.Fatalf("a repeated delete must return the existing task, got %q want %q", second.TaskID, first.TaskID)
	}
}

func TestDueDeleteTasksExcludeDeadLetterAndFutureRuns(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	newTask := func(id string, nextRunAt int64, state AttachmentDeleteState, dead bool) *AttachmentDeleteTask {
		return &AttachmentDeleteTask{
			TaskID:         id,
			ObjectID:       "obj-" + id,
			IdempotencyKey: "key-" + id,
			Target:         AttachmentDeleteTargetObject,
			State:          state,
			NextRunAt:      nextRunAt,
			DeadLetter:     dead,
		}
	}
	for _, task := range []*AttachmentDeleteTask{
		newTask("due", 1000, AttachmentDeleteStatePending, false),
		newTask("retry", 900, AttachmentDeleteStateFailed, false),
		newTask("future", 5000, AttachmentDeleteStatePending, false),
		newTask("dead", 1000, AttachmentDeleteStateFailed, true),
		newTask("done", 1000, AttachmentDeleteStateDone, false),
	} {
		if _, err := m.CreateDeleteTask(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	due, err := m.ListDueDeleteTasks(ctx, 2000, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool, len(due))
	for _, task := range due {
		got[task.TaskID] = true
	}
	if len(got) != 2 || !got["due"] || !got["retry"] {
		t.Fatalf("only the due pending and failed tasks may run, got %v", got)
	}
}

func TestDeleteTaskRetryStateIsPersisted(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	task := &AttachmentDeleteTask{
		TaskID:          "task-1",
		ObjectID:        "obj-1",
		IdempotencyKey:  "key-1",
		Target:          AttachmentDeleteTargetVersion,
		TargetVersionID: "v-1",
		State:           AttachmentDeleteStatePending,
		NextRunAt:       1000,
	}
	if _, err := m.CreateDeleteTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	task.State = AttachmentDeleteStateFailed
	task.Attempts = 3
	task.NextRunAt = 4000
	task.LastError = "provider timeout"
	if err := m.UpdateDeleteTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetDeleteTask(ctx, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Attempts != 3 || got.NextRunAt != 4000 || got.LastError != "provider timeout" {
		t.Fatalf("retry state was not persisted: %+v", got)
	}
	if got.TargetVersionID != "v-1" {
		t.Fatalf("a versioned deletion must keep its version id: %+v", got)
	}
	if err := m.UpdateDeleteTask(ctx, &AttachmentDeleteTask{TaskID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown task must report ErrNotFound, got %v", err)
	}
}

func TestLifecycleVersionsAreStrictlyIncreasing(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	const writers = 8
	const perWriter = 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, err := m.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
					ObjectID:   "obj-1",
					Kind:       2,
					OccurredAt: int64(i),
				}); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	events, _, err := m.ListLifecycleEvents(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != writers*perWriter {
		t.Fatalf("every event must be stored, got %d", len(events))
	}
	for i := 1; i < len(events); i++ {
		if events[i].LifecycleVersion <= events[i-1].LifecycleVersion {
			t.Fatalf("versions must strictly increase, %d then %d", events[i-1].LifecycleVersion, events[i].LifecycleVersion)
		}
	}
}

func TestLifecycleCursorPagesAndReportsTheOldestVersion(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	oldest, err := m.OldestLifecycleVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if oldest != 0 {
		t.Fatalf("an empty stream must report 0, got %d", oldest)
	}
	for i := 0; i < 5; i++ {
		if _, err := m.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{ObjectID: "obj-1", Kind: 1}); err != nil {
			t.Fatal(err)
		}
	}
	oldest, err = m.OldestLifecycleVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if oldest != 1 {
		t.Fatalf("the oldest retained version must be 1, got %d", oldest)
	}
	page, hasMore, err := m.ListLifecycleEvents(ctx, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || !hasMore {
		t.Fatalf("first page must hold 2 events and report more, got %d hasMore=%v", len(page), hasMore)
	}
	// A cursor below the oldest retained version is what makes a caller take a
	// full snapshot instead of replaying an old cursor.
	if oldest > 1 {
		t.Fatalf("the retention window must be visible to the caller, oldest=%d", oldest)
	}
}

func TestUploadSessionCannotBeCompletedTwiceOrAfterAnAbort(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	session := &AttachmentUploadSession{
		UploadID:         "up-1",
		ObjectID:         "obj-1",
		OwnerUserID:      "user-a",
		PartSize:         5 * 1024 * 1024,
		MaxParts:         32,
		StoragePolicy:    3,
		StorageExpiresAt: 9000,
		ExpiresAt:        2000,
		State:            AttachmentUploadStatePending,
		CreatedAt:        1000,
	}
	if err := m.CreateUploadSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateUploadSession(ctx, session); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a duplicate upload id must be refused, got %v", err)
	}
	done, err := m.CompleteUploadSession(ctx, "up-1", 214, 1500)
	if err != nil {
		t.Fatal(err)
	}
	if done.State != AttachmentUploadStateCompleted || done.CiphertextLength != 214 {
		t.Fatalf("completion was not recorded: %+v", done)
	}
	if _, err := m.CompleteUploadSession(ctx, "up-1", 214, 1600); !errors.Is(err, ErrUploadSessionClosed) {
		t.Fatalf("a closed session must never be completed again, got %v", err)
	}
	if _, err := m.CompleteUploadSession(ctx, "missing", 1, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown session must report ErrNotFound, got %v", err)
	}

	aborted := *session
	aborted.UploadID = "up-2"
	aborted.State = AttachmentUploadStatePending
	if err := m.CreateUploadSession(ctx, &aborted); err != nil {
		t.Fatal(err)
	}
	if err := m.AbortUploadSession(ctx, "up-2", 1500); err != nil {
		t.Fatal(err)
	}
	if err := m.AbortUploadSession(ctx, "up-2", 1600); err != nil {
		t.Fatalf("aborting twice must be idempotent, got %v", err)
	}
	if _, err := m.CompleteUploadSession(ctx, "up-2", 1, 1700); !errors.Is(err, ErrUploadSessionClosed) {
		t.Fatalf("an aborted session must never complete, got %v", err)
	}
}

func TestExpiryScanCoversBothLifetimesAndSkipsObjectsBeingDeleted(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	storageExpired := newAttachmentObject("obj-storage", "user-a")
	storageExpired.State = AttachmentStateActive
	storageExpired.StorageExpiresAt = 1000

	unreferenced := newAttachmentObject("obj-unreferenced", "user-a")
	unreferenced.State = AttachmentStateUploaded
	unreferenced.UnreferencedExpiresAt = 1000

	alive := newAttachmentObject("obj-alive", "user-a")
	alive.State = AttachmentStateActive
	alive.StorageExpiresAt = 9000

	deleting := newAttachmentObject("obj-deleting", "user-a")
	deleting.State = AttachmentStateDeleting
	deleting.StorageExpiresAt = 1000

	for _, o := range []*AttachmentObject{storageExpired, unreferenced, alive, deleting} {
		if err := m.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got, err := m.ListExpiredObjects(ctx, 2000, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]bool, len(got))
	for _, o := range got {
		ids[o.ObjectID] = true
	}
	if len(ids) != 2 || !ids["obj-storage"] || !ids["obj-unreferenced"] {
		t.Fatalf("only the two expired objects may be scanned, got %v", ids)
	}
}

func TestDestructionScanCoversEveryStateAndSkipsAnAnnouncedDestruction(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()

	due := newAttachmentObject("obj-due", "user-a")
	due.State = AttachmentStateActive
	due.AttachmentDestroyAt = 1000

	// A destruction deadline that ends after a storage expiry already
	// reclaimed the remote copy must still be found.
	reclaimed := newAttachmentObject("obj-reclaimed", "user-a")
	reclaimed.State = AttachmentStateDeleted
	reclaimed.ReclaimOrigin = AttachmentReclaimOriginStorageExpiry
	reclaimed.AttachmentDestroyAt = 1000

	announced := newAttachmentObject("obj-announced", "user-a")
	announced.State = AttachmentStateDeletePending
	announced.ReclaimOrigin = AttachmentReclaimOriginDestruction
	announced.AttachmentDestroyAt = 1000

	later := newAttachmentObject("obj-later", "user-a")
	later.State = AttachmentStateActive
	later.AttachmentDestroyAt = 9000

	never := newAttachmentObject("obj-never", "user-a")
	never.State = AttachmentStateActive

	unknown := newAttachmentObject("obj-unknown", "user-a")
	unknown.State = AttachmentState(0)
	unknown.AttachmentDestroyAt = 1000

	for _, o := range []*AttachmentObject{due, reclaimed, announced, later, never, unknown} {
		if err := m.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	got, err := m.ListDestructionDueObjects(ctx, 2000, 0)
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]bool, len(got))
	for _, o := range got {
		ids[o.ObjectID] = true
	}
	if len(ids) != 2 || !ids["obj-due"] || !ids["obj-reclaimed"] {
		t.Fatalf("only the two unannounced due objects may be scanned, got %v", ids)
	}
}

func TestUsageAccumulatesWithoutAFileTypeDimension(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	for i := 0; i < 2; i++ {
		if err := m.AddUsage(ctx, &AttachmentUsage{
			Scope:       "user:user-a",
			Day:         "2026-12-30",
			AddedBytes:  100,
			ObjectCount: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := m.GetUsage(ctx, "user:user-a", "2026-12-30")
	if err != nil {
		t.Fatal(err)
	}
	if got.AddedBytes != 200 || got.ObjectCount != 2 {
		t.Fatalf("deltas must accumulate, got %+v", got)
	}
	if _, err := m.GetUsage(ctx, "user:user-a", "2026-12-31"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown bucket must report ErrNotFound, got %v", err)
	}
}
