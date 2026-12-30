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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// newScanFixture wires a store, a manager, a scanner and a worker over one
// provider, with a pinned clock at 2000 ms.
func newScanFixture(t *testing.T, provider *fakeProvider) (
	e2eestore.AttachmentStore,
	*Manager,
	*Scanner,
	*Worker,
) {
	t.Helper()
	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	providers := ProviderSet{provider.engine: provider}
	scanner := NewScanner(store, manager, providers, NopLogger{}, func() int64 { return 2_000 })
	executor := NewExecutor(store, providers)
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	return store, manager, scanner, worker
}

// newScanObject stores a record in a caller-chosen state.
func newScanObject(t *testing.T, store e2eestore.AttachmentStore, o *e2eestore.AttachmentObject) {
	t.Helper()
	if o.OwnerUserID == "" {
		o.OwnerUserID = "owner-1"
	}
	if o.Provider == "" {
		o.Provider = "minio"
	}
	if o.ObjectKey == "" {
		o.ObjectKey = "objects/" + o.ObjectID
	}
	if o.LifecycleVersion == 0 {
		o.LifecycleVersion = 1
	}
	if o.CreatedAt == 0 {
		o.CreatedAt = 1_000
	}
	if o.UpdatedAt == 0 {
		o.UpdatedAt = 1_000
	}
	newTestObjectWith(t, store, o)
}

// TestStorageExpiryReclaimsOnlyTheRemoteCopy is the rule the whole design
// exists for: after a server storage expiry the remote copy is gone, the chat
// message stays, and no client is ever told to destroy a local copy.
func TestStorageExpiryReclaimsOnlyTheRemoteCopy(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, worker := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj-1",
		CiphertextLength: 4096,
		State:            e2eestore.AttachmentStateActive,
		StorageExpiresAt: 1_500,
	})
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
	}

	report, err := scanner.ScanExpired(ctx, 10)
	if err != nil {
		t.Fatalf("scan expired: %v", err)
	}
	if report.Planned != 1 || report.Tasks != 1 || report.Blocked != 0 {
		t.Fatalf("unexpected scan report: %+v", report)
	}

	run, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if run.Completed != 1 {
		t.Fatalf("unexpected run report: %+v", run)
	}

	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateDeleted {
		t.Fatalf("object state = %v, want DELETED", o.State)
	}
	projection := ProjectObject(o)
	if projection != pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_EXPIRED {
		t.Fatalf("projection = %v, want EXPIRED", projection)
	}
	if RequiresLocalDestruction(projection) {
		t.Fatal("a server storage expiry must never oblige a client to destroy anything")
	}
	if AvailabilityGrantsDownload(projection) {
		t.Fatal("an expired remote copy must refuse a download")
	}
	for _, kind := range eventKinds(t, store) {
		if kind == kindDeleted || kind == kindDestroyRequested {
			t.Fatalf("a storage expiry published %v", kind)
		}
	}
}

// TestAnInFlightUploadIsNotExpired pins that an upload in progress is never
// expired from under the client.
func TestAnInFlightUploadIsNotExpired(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj-1",
		State:            e2eestore.AttachmentStateUploading,
		StorageExpiresAt: 1_500,
	})

	report, err := scanner.ScanExpired(ctx, 10)
	if err != nil {
		t.Fatalf("scan expired: %v", err)
	}
	if report.Planned != 0 || report.Skipped != 1 || report.Tasks != 0 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateUploading {
		t.Fatalf("object state = %v, want UPLOADING", got)
	}
}

// TestAnUnreferencedUploadIsReclaimed covers an upload no message ever bound.
func TestAnUnreferencedUploadIsReclaimed(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:              "obj-1",
		State:                 e2eestore.AttachmentStateUploaded,
		UnreferencedExpiresAt: 1_500,
	})

	report, err := scanner.ScanExpired(ctx, 10)
	if err != nil {
		t.Fatalf("scan expired: %v", err)
	}
	if report.Planned != 1 || report.Tasks != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("object state = %v, want DELETE_PENDING", o.State)
	}
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		t.Fatalf("origin = %v, want the least destructive one", o.ReclaimOrigin)
	}
}

// TestAnOrphanWithAReferenceIsLeftAlone pins that the orphan scan never
// reclaims an object that still holds an authoritative reference.
func TestAnOrphanWithAReferenceIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:  "obj-1",
		State:     e2eestore.AttachmentStateUploaded,
		UpdatedAt: 1_000,
		CreatedAt: 1_000,
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "conv-1",
		Seq:            1,
		UserID:         "owner-1",
		HolderID:       "forward-1",
		CreatedAt:      1_000,
	})

	report, err := scanner.ScanOrphans(ctx, 10, 500)
	if err != nil {
		t.Fatalf("scan orphans: %v", err)
	}
	if report.Planned != 0 || report.Tasks != 0 || report.Skipped != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateUploaded {
		t.Fatalf("object state = %v, want UPLOADED", got)
	}
}

// TestAnIdleUploadBecomesAnOrphanAndIsReclaimed covers the periodic orphan
// sweep: an idle upload with no reference is marked and then planned.
func TestAnIdleUploadBecomesAnOrphanAndIsReclaimed(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:  "obj-1",
		State:     e2eestore.AttachmentStateUploaded,
		UpdatedAt: 1_000,
		CreatedAt: 1_000,
	})

	report, err := scanner.ScanOrphans(ctx, 10, 500)
	if err != nil {
		t.Fatalf("scan orphans: %v", err)
	}
	if report.Planned != 1 || report.Tasks != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("object state = %v, want DELETE_PENDING", got)
	}
}

// TestAnUploadThatIsNotIdleYetIsLeftAlone pins the grace period: a forward may
// still bind a recent upload.
func TestAnUploadThatIsNotIdleYetIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:  "obj-1",
		State:     e2eestore.AttachmentStateUploaded,
		UpdatedAt: 1_900,
		CreatedAt: 1_900,
	})

	report, err := scanner.ScanOrphans(ctx, 10, 500)
	if err != nil {
		t.Fatalf("scan orphans: %v", err)
	}
	if report.Planned != 0 || report.Skipped != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
}

// TestAnInterruptedReclamationIsPickedUp closes the crash window between
// revoking access and persisting the task.
func TestAnInterruptedReclamationIsPickedUp(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj-1",
		State:            e2eestore.AttachmentStateActive,
		StorageExpiresAt: 1_500,
	})
	if _, err := manager.RequestStorageReclaim(ctx, "obj-1"); err != nil {
		t.Fatalf("revoke access: %v", err)
	}

	report, err := scanner.ScanInterrupted(ctx, 10)
	if err != nil {
		t.Fatalf("scan interrupted: %v", err)
	}
	if report.Planned != 1 || report.Tasks != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}

	// Planning again is idempotent: it returns the task that already exists.
	again, err := scanner.ScanInterrupted(ctx, 10)
	if err != nil {
		t.Fatalf("scan interrupted again: %v", err)
	}
	if again.Tasks != 1 {
		t.Fatalf("re-planning created a second task: %+v", again)
	}
}

// TestAnObjectWithoutAnOriginIsNeverPlanned pins that an unknown origin is
// never guessed: the reason decides whether references block a reclamation.
func TestAnObjectWithoutAnOriginIsNeverPlanned(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj-1",
		State:            e2eestore.AttachmentStateDeletePending,
		ReclaimOrigin:    e2eestore.AttachmentReclaimOriginUnspecified,
		StorageExpiresAt: 1_500,
	})

	report, err := scanner.ScanInterrupted(ctx, 10)
	if err != nil {
		t.Fatalf("scan interrupted: %v", err)
	}
	if report.Planned != 0 || report.Tasks != 0 || report.Skipped != 1 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
}

func createSession(t *testing.T, store e2eestore.AttachmentStore, uploadID, objectID string, expiresAt int64) {
	t.Helper()
	err := store.CreateUploadSession(context.Background(), &e2eestore.AttachmentUploadSession{
		UploadID:      uploadID,
		ObjectID:      objectID,
		OwnerUserID:   "owner-1",
		OwnerDeviceID: "device-1",
		State:         e2eestore.AttachmentUploadStatePending,
		ExpiresAt:     expiresAt,
		CreatedAt:     1_000,
		UpdatedAt:     1_000,
	})
	if err != nil {
		t.Fatalf("create upload session %s: %v", uploadID, err)
	}
}

// TestAbandonedUploadIsAbortedOnlyWhenItMatchesItsRecord pins that an unfinished
// upload is aborted only when a session ties it to an object record whose key
// and provider match. Everything else is reported, never deleted.
func TestAbandonedUploadIsAbortedOnlyWhenItMatchesItsRecord(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, worker := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID: "obj-1",
		State:    e2eestore.AttachmentStateActive,
	})
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:  "obj-2",
		ObjectKey: "objects/other",
		State:     e2eestore.AttachmentStateActive,
	})
	createSession(t, store, "up-expired", "obj-1", 1_000)
	createSession(t, store, "up-live", "obj-1", 5_000)
	createSession(t, store, "up-mismatch", "obj-2", 1_000)
	provider.uploads = []objstore.MultipartUpload{
		{Key: "objects/obj-1", UploadID: "up-expired"},
		{Key: "objects/obj-1", UploadID: "up-live"},
		{Key: "objects/obj-2", UploadID: "up-mismatch"},
		{Key: "objects/obj-3", UploadID: "up-unknown"},
	}

	report, err := scanner.ScanAbandonedUploads(ctx, "objects/", 10)
	if err != nil {
		t.Fatalf("scan abandoned uploads: %v", err)
	}
	if report.Examined != 4 {
		t.Fatalf("examined = %d, want 4", report.Examined)
	}
	if report.Planned != 1 || report.Live != 1 || report.Untracked != 2 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if len(provider.abortedUploads) != 0 {
		t.Fatal("the scan must only plan, never abort")
	}
	session, err := store.GetUploadSession(ctx, "up-expired")
	if err != nil {
		t.Fatalf("get session: %v", err)
	}
	if session.State != e2eestore.AttachmentUploadStateAborted {
		t.Fatalf("session state = %v, want ABORTED", session.State)
	}

	run, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if run.Completed != 1 {
		t.Fatalf("unexpected run report: %+v", run)
	}
	if len(provider.abortedUploads) != 1 || provider.abortedUploads[0] != "up-expired" {
		t.Fatalf("aborted uploads = %v, want only the matched one", provider.abortedUploads)
	}
}

// TestAbandonedUploadScanReportsAMissingCapability keeps the gap visible: a
// provider that cannot list unfinished uploads reclaims none and says so.
func TestAbandonedUploadScanReportsAMissingCapability(t *testing.T) {
	ctx := context.Background()
	provider := newPlainDeleteProvider("minio")
	_, _, scanner, _ := newScanFixture(t, provider)

	report, err := scanner.ScanAbandonedUploads(ctx, "objects/", 10)
	if err != nil {
		t.Fatalf("scan abandoned uploads: %v", err)
	}
	if report.Examined != 0 || report.Planned != 0 {
		t.Fatalf("unexpected scan report: %+v", report)
	}
	if len(report.Notes) != 1 {
		t.Fatalf("notes = %v, want one operator-visible note", report.Notes)
	}
}

// TestCounterDriftIsDetectedAndRepaired pins the reconciliation: the advisory
// counter is compared with the authoritative set and repaired by the store
// itself.
func TestCounterDriftIsDetectedAndRepaired(t *testing.T) {
	ctx := context.Background()
	store := newCachedCounterStore(e2eestore.NewAttachmentMemory())
	manager := newTestManager(store)
	scanner := NewScanner(store, manager, nil, NopLogger{}, func() int64 { return 2_000 })
	newReclaimableObject(t, store, "obj-1")
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            1,
		UserID:         "owner-1",
		HolderID:       "msg-1",
		CreatedAt:      1_000,
	})
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "conv-2",
		Seq:            1,
		UserID:         "owner-1",
		HolderID:       "forward-1",
		CreatedAt:      1_000,
	})

	report, err := scanner.ReconcileReferences(ctx, 10)
	if err != nil {
		t.Fatalf("reconcile references: %v", err)
	}
	if report.Drifted != 1 || report.Repaired != 1 || report.Errors != 0 {
		t.Fatalf("unexpected reconcile report: %+v", report)
	}
	if len(report.Drifts) != 1 || report.Drifts[0].Authoritative != 2 {
		t.Fatalf("drifts = %+v, want one entry with two authoritative references", report.Drifts)
	}
	count, err := store.CountReferences(ctx, "obj-1")
	if err != nil {
		t.Fatalf("count references: %v", err)
	}
	if count != 2 {
		t.Fatalf("counter after repair = %d, want 2", count)
	}
}
