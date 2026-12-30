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
	"strings"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

// fakeProvider is a stand-in for an object-storage provider. It is not a
// cryptographic double: it records what the collector asked for, so a test can
// prove that a deletion is only recorded when it was actually verified.
type fakeProvider struct {
	engine string
	caps   map[objstore.Capability]bool

	mu       sync.Mutex
	versions map[string][]objstore.ObjectVersion
	uploads  []objstore.MultipartUpload
	locked   map[string]bool
	objects  map[string]int64

	deletedObjects  []string
	deletedVersions []string
	abortedUploads  []string

	deleteObjectErr  error
	deleteVersionErr error
	abortErr         error
	verifyErr        error
	listVersionsErr  error
	listUploadsErr   error
	listObjectsErr   error
	lockErr          error
}

func capSet(caps ...objstore.Capability) map[objstore.Capability]bool {
	out := make(map[objstore.Capability]bool, len(caps))
	for _, c := range caps {
		out[c] = true
	}
	return out
}

// newFullProvider can prove a complete physical deletion.
func newFullProvider(engine string) *fakeProvider {
	return &fakeProvider{
		engine:   engine,
		caps:     capSet(objstore.AllCapabilities...),
		versions: make(map[string][]objstore.ObjectVersion),
		locked:   make(map[string]bool),
	}
}

// newPlainDeleteProvider is what the upstream abstraction offers today: a plain
// delete and an abort, and no way to enumerate or verify anything.
func newPlainDeleteProvider(engine string) *fakeProvider {
	return &fakeProvider{
		engine: engine,
		caps: capSet(
			objstore.CapabilityDeleteObject,
			objstore.CapabilityAbortMultipartUpload,
		),
		versions: make(map[string][]objstore.ObjectVersion),
		locked:   make(map[string]bool),
	}
}

func (f *fakeProvider) Engine() string { return f.engine }

// bucketBoundProvider makes a fake adapter bound to exactly one bucket, so the
// collector has to confirm the bucket recorded on the object.
type bucketBoundProvider struct {
	*fakeProvider
	bucket string
}

func (b *bucketBoundProvider) Bucket() string { return b.bucket }

func (f *fakeProvider) Capabilities() map[objstore.Capability]bool { return f.caps }

func (f *fakeProvider) Supports(c objstore.Capability) bool { return f.caps[c] }

func capUnsupported(c objstore.Capability) error {
	return fmt.Errorf("%w: %s", objstore.ErrUnsupported, c)
}

func (f *fakeProvider) DeleteObject(ctx context.Context, key string) error {
	if !f.caps[objstore.CapabilityDeleteObject] {
		return capUnsupported(objstore.CapabilityDeleteObject)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteObjectErr != nil {
		return f.deleteObjectErr
	}
	f.deletedObjects = append(f.deletedObjects, key)
	// A plain delete removes at most the current version. The rest stays,
	// which is exactly why it must never be recorded as a complete deletion.
	if versions := f.versions[key]; len(versions) > 0 {
		f.versions[key] = versions[1:]
	}
	return nil
}

func (f *fakeProvider) DeleteObjects(ctx context.Context, keys []string) error {
	if !f.caps[objstore.CapabilityDeleteObjects] {
		return capUnsupported(objstore.CapabilityDeleteObjects)
	}
	for _, key := range keys {
		if err := f.DeleteObject(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeProvider) DeleteObjectVersion(ctx context.Context, key, versionID string) error {
	if !f.caps[objstore.CapabilityDeleteObjectVersion] {
		return capUnsupported(objstore.CapabilityDeleteObjectVersion)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteVersionErr != nil {
		return f.deleteVersionErr
	}
	f.deletedVersions = append(f.deletedVersions, key+"@"+versionID)
	kept := f.versions[key][:0]
	for _, v := range f.versions[key] {
		if v.VersionID != versionID {
			kept = append(kept, v)
		}
	}
	f.versions[key] = kept
	return nil
}

func (f *fakeProvider) ListObjectVersions(ctx context.Context, key string) ([]objstore.ObjectVersion, error) {
	if !f.caps[objstore.CapabilityListObjectVersions] {
		return nil, capUnsupported(objstore.CapabilityListObjectVersions)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listVersionsErr != nil {
		return nil, f.listVersionsErr
	}
	out := make([]objstore.ObjectVersion, len(f.versions[key]))
	copy(out, f.versions[key])
	return out, nil
}

func (f *fakeProvider) AbortMultipartUpload(ctx context.Context, uploadID, key string) error {
	if !f.caps[objstore.CapabilityAbortMultipartUpload] {
		return capUnsupported(objstore.CapabilityAbortMultipartUpload)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.abortErr != nil {
		return f.abortErr
	}
	f.abortedUploads = append(f.abortedUploads, uploadID)
	kept := f.uploads[:0]
	for _, u := range f.uploads {
		if u.UploadID != uploadID {
			kept = append(kept, u)
		}
	}
	f.uploads = kept
	return nil
}

func (f *fakeProvider) ListMultipartUploads(ctx context.Context, prefix string) ([]objstore.MultipartUpload, error) {
	if !f.caps[objstore.CapabilityListMultipartUploads] {
		return nil, capUnsupported(objstore.CapabilityListMultipartUploads)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listUploadsErr != nil {
		return nil, f.listUploadsErr
	}
	out := make([]objstore.MultipartUpload, 0, len(f.uploads))
	for _, u := range f.uploads {
		if strings.HasPrefix(u.Key, prefix) {
			out = append(out, u)
		}
	}
	return out, nil
}

func (f *fakeProvider) ListObjects(ctx context.Context, prefix string, visit func(objstore.ObjectSummary) error) error {
	if !f.caps[objstore.CapabilityListObjects] {
		return capUnsupported(objstore.CapabilityListObjects)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listObjectsErr != nil {
		return f.listObjectsErr
	}
	for key, size := range f.objects {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		if err := visit(objstore.ObjectSummary{Key: key, Size: size}); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeProvider) ObjectLockBlocksDelete(ctx context.Context, key string) (bool, error) {
	if !f.caps[objstore.CapabilityObjectLockDetection] {
		return false, capUnsupported(objstore.CapabilityObjectLockDetection)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockErr != nil {
		return false, f.lockErr
	}
	return f.locked[key], nil
}

func (f *fakeProvider) VerifyDeleted(ctx context.Context, key string) error {
	if !f.caps[objstore.CapabilityDeleteVerification] {
		return capUnsupported(objstore.CapabilityDeleteVerification)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.verifyErr != nil {
		return f.verifyErr
	}
	if len(f.versions[key]) > 0 {
		return errors.New("object still has versions")
	}
	return nil
}

// newGCFixture wires a store, a manager and a worker over one provider, with a
// pinned clock.
func newGCFixture(t *testing.T, provider *fakeProvider) (e2eestore.AttachmentStore, *Manager, *Worker) {
	t.Helper()
	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	executor := NewExecutor(store, ProviderSet{provider.engine: provider})
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	return store, manager, worker
}

// newGCObject stores an ACTIVE object whose deadlines have already ended.
func newGCObject(t *testing.T, store e2eestore.AttachmentStore, objectID, engine string) {
	t.Helper()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:              objectID,
		OwnerUserID:           "owner-1",
		Provider:              engine,
		Bucket:                "bucket-1",
		ObjectKey:             "objects/" + objectID,
		VersionID:             "v1",
		CiphertextLength:      4096,
		State:                 e2eestore.AttachmentStateActive,
		StorageExpiresAt:      1_500,
		UnreferencedExpiresAt: 1_500,
		LifecycleVersion:      1,
		CreatedAt:             1_000,
		UpdatedAt:             1_000,
	})
}

// planDestruction revokes access and persists one object-target task.
func planDestruction(t *testing.T, manager *Manager, objectID string) *DeletionPlan {
	t.Helper()
	ctx := context.Background()
	if _, err := manager.RequestDestruction(ctx, objectID, "conv-1", 7); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := manager.PlanDeletion(ctx, objectID, ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan deletion: %v", err)
	}
	if plan.Blocked {
		t.Fatalf("plan was blocked: %+v", plan.Review.Objects[0])
	}
	if len(plan.Tasks) != 1 {
		t.Fatalf("expected one task, got %d", len(plan.Tasks))
	}
	return plan
}

func objectState(t *testing.T, store e2eestore.AttachmentStore, objectID string) *e2eestore.AttachmentObject {
	t.Helper()
	o, err := store.GetObject(context.Background(), objectID)
	if err != nil {
		t.Fatalf("get object %s: %v", objectID, err)
	}
	return o
}

// TestAVerifiedDeletionCompletesTheTaskAndReleasesCapacity is the happy path:
// the provider confirmed that nothing remains, so the task is done, the object
// is DELETED and the freed capacity is recorded.
func TestAVerifiedDeletionCompletesTheTaskAndReleasesCapacity(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
	}
	plan := planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 1 || report.Blocked != 0 || report.Retried != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateDeleted {
		t.Fatalf("object state = %v, want DELETED", got)
	}
	if report.ReleasedBytes != 4096 {
		t.Fatalf("released bytes = %d, want 4096", report.ReleasedBytes)
	}
	usage, err := store.GetUsage(ctx, "total", "1970-01-01")
	if err != nil {
		t.Fatalf("get usage: %v", err)
	}
	if usage.ReleasedBytes != 4096 {
		t.Fatalf("usage released bytes = %d, want 4096", usage.ReleasedBytes)
	}
	task, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if task.State != e2eestore.AttachmentDeleteStateDone || task.DeadLetter {
		t.Fatalf("task = %+v, want done and not dead-lettered", task)
	}
	kinds := eventKinds(t, store)
	if kinds[len(kinds)-1] != kindDeleted {
		t.Fatalf("last event = %v, want DELETED", kinds[len(kinds)-1])
	}
}

// TestAPlainDeleteIsNeverRecordedAsACompleteDeletion is the central safety
// rule: a provider that cannot verify a deletion must never produce a
// completed task, and the object must keep refusing a download.
func TestAPlainDeleteIsNeverRecordedAsACompleteDeletion(t *testing.T) {
	ctx := context.Background()
	provider := newPlainDeleteProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 2048},
		{Key: "objects/obj-1", VersionID: "v0", Size: 2048},
	}
	plan := planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 0 || report.Blocked != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateRetentionBlocked {
		t.Fatalf("object state = %v, want RETENTION_BLOCKED", o.State)
	}
	if AvailabilityGrantsDownload(ProjectObject(o)) {
		t.Fatal("a blocked deletion must keep refusing a download")
	}
	task, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if task.State == e2eestore.AttachmentDeleteStateDone || !task.DeadLetter {
		t.Fatalf("task = %+v, want failed and dead-lettered", task)
	}
	for _, kind := range eventKinds(t, store) {
		if kind == kindDeleted {
			t.Fatal("an unverified deletion must never publish DELETED")
		}
	}
	if len(provider.versions["objects/obj-1"]) != 1 {
		t.Fatalf("expected one version to survive, got %d", len(provider.versions["objects/obj-1"]))
	}
}

// TestEveryVersionIsRemovedBeforeTheDeletionIsVerified proves that a versioned
// object is reclaimed completely, delete markers included, and that no plain
// delete is used as a shortcut.
func TestEveryVersionIsRemovedBeforeTheDeletionIsVerified(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
		{Key: "objects/obj-1", VersionID: "v0", Size: 4096},
		{Key: "objects/obj-1", VersionID: "marker", IsDeleteMarker: true},
	}
	planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedVersions) != 3 {
		t.Fatalf("deleted versions = %v, want three", provider.deletedVersions)
	}
	if len(provider.deletedObjects) != 0 {
		t.Fatalf("a plain delete was used: %v", provider.deletedObjects)
	}
	if len(provider.versions["objects/obj-1"]) != 0 {
		t.Fatal("a version survived the reclamation")
	}
}

// TestAnObjectLockBlocksTheDeletion pins that a locked object is blocked, not
// silently deleted and not retried forever.
func TestAnObjectLockBlocksTheDeletion(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
	}
	provider.locked["objects/obj-1"] = true
	plan := planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Blocked != 1 || report.Completed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedVersions) != 0 || len(provider.deletedObjects) != 0 {
		t.Fatal("a locked object must not be deleted at all")
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateRetentionBlocked {
		t.Fatalf("object state = %v, want RETENTION_BLOCKED", got)
	}
	task, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if !task.DeadLetter {
		t.Fatal("a locked deletion must be dead-lettered, not retried on its own")
	}
}

// TestAnUnknownProviderBlocksInsteadOfDeleting covers a storage backend switch:
// an object whose recorded provider has no client must never be deleted by
// guesswork.
func TestAnUnknownProviderBlocksInsteadOfDeleting(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	provider := newFullProvider("minio")
	executor := NewExecutor(store, ProviderSet{"minio": provider})
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	newGCObject(t, store, "obj-1", "retired-engine")
	planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Blocked != 1 || report.Completed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedObjects) != 0 || len(provider.deletedVersions) != 0 {
		t.Fatal("nothing may be deleted for an unknown provider")
	}
}

// TestABucketMismatchIsNeverDeleted pins that an adapter bound to one bucket is
// never used for an object that records another bucket, or for a record that
// does not name its bucket at all.
func TestABucketMismatchIsNeverDeleted(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	executor := NewExecutor(store, ProviderSet{
		"minio": &bucketBoundProvider{fakeProvider: provider, bucket: "other-bucket"},
	})
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
	}
	planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Blocked != 1 || report.Completed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedVersions) != 0 || len(provider.deletedObjects) != 0 {
		t.Fatal("nothing may be deleted in a bucket the adapter is not bound to")
	}
}

// versionLockedProvider reports one specific version as protected by an object
// lock.
type versionLockedProvider struct {
	*fakeProvider
	lockedVersion string
}

func (v *versionLockedProvider) ObjectLockBlocksVersionDelete(
	_ context.Context, _, versionID string,
) (bool, error) {
	return versionID == v.lockedVersion, nil
}

// TestALockedVersionBlocksBeforeAnythingIsRemoved pins that every version is
// checked before any of them is removed: a locked version must not leave a
// half-reclaimed object behind.
func TestALockedVersionBlocksBeforeAnythingIsRemoved(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	executor := NewExecutor(store, ProviderSet{
		"minio": &versionLockedProvider{fakeProvider: provider, lockedVersion: "v0"},
	})
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
		{Key: "objects/obj-1", VersionID: "v0", Size: 4096},
	}
	planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Blocked != 1 || report.Completed != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedVersions) != 0 {
		t.Fatalf("nothing may be removed while a version is locked: %v", provider.deletedVersions)
	}
	if len(provider.versions["objects/obj-1"]) != 2 {
		t.Fatal("every version must survive a blocked reclamation")
	}
}

// TestATransientFailureRetriesWithBackoff pins that a timeout is a retry, not a
// block and never a completed deletion.
func TestATransientFailureRetriesWithBackoff(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
	}
	provider.deleteVersionErr = errors.New("provider timeout")
	plan := planDestruction(t, manager, "obj-1")

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Retried != 1 || report.Completed != 0 || report.Blocked != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateDeleteFailed {
		t.Fatalf("object state = %v, want DELETE_FAILED", got)
	}
	task, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if task.DeadLetter || task.NextRunAt <= 2_000 {
		t.Fatalf("task = %+v, want a scheduled retry", task)
	}
	for _, kind := range eventKinds(t, store) {
		if kind == kindDeleted {
			t.Fatal("a failed deletion must never publish DELETED")
		}
	}
}

// TestAnUnfinishedUploadIsAbortedAndVerified covers the multipart target: the
// upload is aborted and its absence is verified.
func TestAnUnfinishedUploadIsAbortedAndVerified(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.uploads = []objstore.MultipartUpload{{Key: "objects/obj-1", UploadID: "up-1"}}
	if _, err := manager.RequestStorageReclaim(ctx, "obj-1"); err != nil {
		t.Fatalf("revoke access: %v", err)
	}
	plan, err := manager.PlanDeletion(ctx, "obj-1", ReclaimReasonCompensation,
		e2eestore.AttachmentDeleteTargetMultipart, "", "up-1")
	if err != nil {
		t.Fatalf("plan deletion: %v", err)
	}
	if plan.Blocked || len(plan.Tasks) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.abortedUploads) != 1 || provider.abortedUploads[0] != "up-1" {
		t.Fatalf("aborted uploads = %v", provider.abortedUploads)
	}
	if len(provider.uploads) != 0 {
		t.Fatal("the unfinished upload survived")
	}
}

// TestASingleVersionTargetLeavesTheOtherVersions proves that a version target
// removes exactly what it was asked to remove.
func TestASingleVersionTargetLeavesTheOtherVersions(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	newGCObject(t, store, "obj-1", provider.engine)
	provider.versions["objects/obj-1"] = []objstore.ObjectVersion{
		{Key: "objects/obj-1", VersionID: "v1", Size: 4096},
		{Key: "objects/obj-1", VersionID: "v0", Size: 4096},
	}
	if _, err := manager.RequestStorageReclaim(ctx, "obj-1"); err != nil {
		t.Fatalf("revoke access: %v", err)
	}
	if _, err := manager.PlanDeletion(ctx, "obj-1", ReclaimReasonStorageExpiry,
		e2eestore.AttachmentDeleteTargetVersion, "v0", ""); err != nil {
		t.Fatalf("plan deletion: %v", err)
	}

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	remaining := provider.versions["objects/obj-1"]
	if len(remaining) != 1 || remaining[0].VersionID != "v1" {
		t.Fatalf("remaining versions = %+v, want only v1", remaining)
	}
}

// TestATaskWithoutAnObjectRecordIsBlocked pins that nothing is deleted when the
// record that names the object key is gone.
func TestATaskWithoutAnObjectRecordIsBlocked(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, manager, worker := newGCFixture(t, provider)
	if _, err := store.CreateDeleteTask(ctx, &e2eestore.AttachmentDeleteTask{
		TaskID:         "task-ghost",
		ObjectID:       "ghost",
		IdempotencyKey: "ghost|1||",
		Target:         e2eestore.AttachmentDeleteTargetObject,
		State:          e2eestore.AttachmentDeleteStatePending,
		NextRunAt:      0,
	}); err != nil {
		t.Fatalf("create task: %v", err)
	}

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Blocked != 1 || report.Retried != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(provider.deletedObjects) != 0 || len(provider.deletedVersions) != 0 {
		t.Fatal("nothing may be deleted without the object record")
	}
	task, err := store.GetDeleteTask(ctx, "task-ghost")
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if !task.DeadLetter {
		t.Fatal("a task that can never run must be dead-lettered immediately")
	}
	_ = manager
}

// TestReadinessReportsTheCapabilityGap makes the gap visible without reading
// prose: a provider that cannot verify a deletion is reported as unable to
// reclaim completely.
func TestReadinessReportsTheCapabilityGap(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	limited := NewExecutor(store, ProviderSet{"minio": newPlainDeleteProvider("minio")}).Readiness()
	if len(limited) != 1 {
		t.Fatalf("readiness = %+v, want one entry", limited)
	}
	if limited[0].ReclaimsCompletely {
		t.Fatal("a provider without verification cannot reclaim completely")
	}
	found := false
	for _, c := range limited[0].Missing {
		if c == objstore.CapabilityDeleteVerification {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing capabilities = %v, want delete verification", limited[0].Missing)
	}

	full := NewExecutor(store, ProviderSet{"minio": newFullProvider("minio")}).Readiness()
	if len(full) != 1 || !full[0].ReclaimsCompletely || len(full[0].Missing) != 0 {
		t.Fatalf("readiness = %+v, want a complete provider", full)
	}
}
