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

// newTestManager returns a manager whose clock is pinned at 2000 ms.
func newTestManager(store e2eestore.AttachmentStore) *Manager {
	return NewManager(store, nil, func() int64 { return 2_000 })
}

// eventKinds returns the kinds of every published event, oldest first.
func eventKinds(t *testing.T, store e2eestore.AttachmentStore) []pbattachment.AttachmentLifecycleEventKind {
	t.Helper()
	events, _, err := store.ListLifecycleEvents(context.Background(), 0, 100)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	kinds := make([]pbattachment.AttachmentLifecycleEventKind, 0, len(events))
	for _, e := range events {
		kinds = append(kinds, pbattachment.AttachmentLifecycleEventKind(e.Kind))
	}
	return kinds
}

const (
	kindBound            = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_BOUND
	kindStorageExpired   = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_STORAGE_EXPIRED
	kindDestroyRequested = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DESTROY_REQUESTED
	kindDeleted          = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DELETED
	kindDeleteFailed     = pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DELETE_FAILED
)

// TestBoundAndDestructionPublishTheReviewedEvents pins the event semantics of a
// normal destruction.
func TestBoundAndDestructionPublishTheReviewedEvents(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:         "obj",
		OwnerUserID:      "owner-1",
		State:            e2eestore.AttachmentStateUploaded,
		LifecycleVersion: 1,
	})
	mgr := newTestManager(store)

	if _, err := mgr.MarkBound(ctx, "obj", "c1", 7); err != nil {
		t.Fatalf("bind: %v", err)
	}
	// A repeated bind is idempotent and publishes no second event.
	if _, err := mgr.MarkBound(ctx, "obj", "c1", 7); err != nil {
		t.Fatalf("repeat bind: %v", err)
	}
	if got := eventKinds(t, store); len(got) != 1 || got[0] != kindBound {
		t.Fatalf("events after bind: %v", got)
	}

	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 7); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 7); err != nil {
		t.Fatalf("repeat destruction request: %v", err)
	}
	got := eventKinds(t, store)
	if len(got) != 2 || got[1] != kindDestroyRequested {
		t.Fatalf("events after a destruction request: %v", got)
	}

	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Blocked || len(plan.Tasks) != 1 {
		t.Fatalf("plan blocked=%v tasks=%d", plan.Blocked, len(plan.Tasks))
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("begin task: %v", err)
	}
	if err := mgr.CompleteTask(ctx, plan.Tasks[0].TaskID, true); err != nil {
		t.Fatalf("complete task: %v", err)
	}
	got = eventKinds(t, store)
	if len(got) != 3 || got[2] != kindDeleted {
		t.Fatalf("events after a verified deletion: %v", got)
	}

	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if ProjectObject(o) != destroyed {
		t.Errorf("a destroyed object projects to %s, want DESTROYED", ProjectObject(o))
	}
}

// TestStorageExpiryReclamationNeverLooksLikeADestruction is the rule that keeps
// the three lifetimes apart: reclaiming the remote copy must never tell a client
// to destroy what it already downloaded.
func TestStorageExpiryReclamationNeverLooksLikeADestruction(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)

	if _, err := mgr.ExpireStorage(ctx, "obj"); err != nil {
		t.Fatalf("expire storage: %v", err)
	}
	if _, err := mgr.RequestStorageReclaim(ctx, "obj"); err != nil {
		t.Fatalf("request storage reclaim: %v", err)
	}

	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonStorageExpiry,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Blocked || len(plan.Tasks) != 1 {
		t.Fatalf("plan blocked=%v tasks=%d", plan.Blocked, len(plan.Tasks))
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("begin task: %v", err)
	}
	if err := mgr.CompleteTask(ctx, plan.Tasks[0].TaskID, true); err != nil {
		t.Fatalf("complete task: %v", err)
	}

	for _, kind := range eventKinds(t, store) {
		if kind == kindDestroyRequested || kind == kindDeleted {
			t.Errorf("a storage expiry reclamation published %s", kind)
		}
	}
	got := eventKinds(t, store)
	if len(got) != 1 || got[0] != kindStorageExpired {
		t.Fatalf("events of a storage expiry reclamation: %v", got)
	}

	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if o.State != e2eestore.AttachmentStateDeleted {
		t.Fatalf("state is %s, want DELETED", StateName(o.State))
	}
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		t.Fatalf("origin is %d, want StorageExpiry", o.ReclaimOrigin)
	}
	if ProjectObject(o) != expired {
		t.Errorf("a reclaimed storage expiry projects to %s, want EXPIRED", ProjectObject(o))
	}
	if RequiresLocalDestruction(ProjectObject(o)) {
		t.Error("a storage expiry reclamation must never oblige a local destruction")
	}
}

// TestADestructionAfterAStorageExpiryEscalates pins the origin rule: a
// destruction must win over an earlier storage-expiry reclamation.
func TestADestructionAfterAStorageExpiryEscalates(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)

	if _, err := mgr.ExpireStorage(ctx, "obj"); err != nil {
		t.Fatalf("expire storage: %v", err)
	}
	if _, err := mgr.RequestStorageReclaim(ctx, "obj"); err != nil {
		t.Fatalf("request storage reclaim: %v", err)
	}
	res, err := mgr.RequestDestruction(ctx, "obj", "c1", 1)
	if err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	if !res.Changed {
		t.Error("a destruction must be recorded even when access was already revoked")
	}
	if res.Object.State != e2eestore.AttachmentStateDeletePending {
		t.Errorf("the state must not change, got %s", StateName(res.Object.State))
	}
	if res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Fatalf("origin is %d, want Destruction", res.Object.ReclaimOrigin)
	}
	if ProjectObject(res.Object) != pending {
		t.Errorf("a destruction in flight projects to %s, want PENDING_DELETION", ProjectObject(res.Object))
	}
	kinds := eventKinds(t, store)
	if len(kinds) != 2 || kinds[0] != kindStorageExpired || kinds[1] != kindDestroyRequested {
		t.Fatalf("events: %v", kinds)
	}

	// A repeated destruction request is now a no-op and publishes nothing.
	again, err := mgr.RequestDestruction(ctx, "obj", "c1", 1)
	if err != nil {
		t.Fatalf("repeat destruction request: %v", err)
	}
	if again.Changed {
		t.Error("a repeated destruction request must not write")
	}
	if len(eventKinds(t, store)) != 2 {
		t.Error("a repeated destruction request must not publish a second event")
	}
}

// TestAPlanIsBlockedByAReferenceAndCreatesNoTask keeps a blocked reclamation
// from producing a physical deletion.
func TestAPlanIsBlockedByAReferenceAndCreatesNoTask(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	addTestReference(t, store, &e2eestore.AttachmentReference{
		ObjectID:       "obj",
		Kind:           e2eestore.AttachmentReferenceForward,
		ConversationID: "c2",
		Seq:            9,
		UserID:         "user-c",
	})
	mgr := newTestManager(store)

	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !plan.Blocked {
		t.Fatal("an independent reference must block the plan")
	}
	if len(plan.Tasks) != 0 {
		t.Fatalf("a blocked plan created %d tasks", len(plan.Tasks))
	}
	if len(plan.Review.Objects) != 1 || len(plan.Review.Objects[0].Blocking) != 1 {
		t.Error("the review must report the blocking reference")
	}

	due, err := mgr.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list due tasks: %v", err)
	}
	if len(due) != 0 {
		t.Error("a blocked plan must not leave a runnable task")
	}
}

// TestAPlanIsIdempotentAndCreatesNoSecondTask protects against a double physical
// deletion.
func TestAPlanIsIdempotentAndCreatesNoSecondTask(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}

	first, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("first plan: %v", err)
	}
	second, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("second plan: %v", err)
	}
	if len(first.Tasks) != 1 || len(second.Tasks) != 1 {
		t.Fatalf("each plan must return one task, got %d and %d", len(first.Tasks), len(second.Tasks))
	}
	if first.Tasks[0].TaskID != second.Tasks[0].TaskID {
		t.Error("a repeated plan must return the task that already exists")
	}

	due, err := mgr.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list due tasks: %v", err)
	}
	if len(due) != 1 {
		t.Fatalf("there must be exactly one task, got %d", len(due))
	}
}

// TestAPlanRefusesAnInconsistentTarget keeps a task from describing something
// that cannot be removed.
func TestAPlanRefusesAnInconsistentTarget(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}

	cases := []struct {
		name     string
		target   e2eestore.AttachmentDeleteTarget
		version  string
		uploadID string
	}{
		{name: "unspecified", target: e2eestore.AttachmentDeleteTargetUnspecified},
		{name: "object with a version", target: e2eestore.AttachmentDeleteTargetObject, version: "v1"},
		{name: "object with an upload", target: e2eestore.AttachmentDeleteTargetObject, uploadID: "u1"},
		{name: "version without an id", target: e2eestore.AttachmentDeleteTargetVersion},
		{name: "multipart without an id", target: e2eestore.AttachmentDeleteTargetMultipart},
	}
	for _, c := range cases {
		if _, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction, c.target, c.version, c.uploadID); !errors.Is(err, ErrTaskTargetRequired) {
			t.Errorf("%s: got %v, want ErrTaskTargetRequired", c.name, err)
		}
	}
}

// TestBeginTaskRevokesTheDownloadBeforeTheTaskRuns pins the ordering: the object
// is in DELETING before any physical deletion is attempted.
func TestBeginTaskRevokesTheDownloadBeforeTheTaskRuns(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("begin task: %v", err)
	}

	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if o.State != e2eestore.AttachmentStateDeleting {
		t.Fatalf("state is %s, want DELETING", StateName(o.State))
	}
	if AvailabilityGrantsDownload(ProjectObject(o)) {
		t.Error("an object that is being deleted must not be downloadable")
	}

	stored, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.State != e2eestore.AttachmentDeleteStateRunning || stored.Attempts != 1 {
		t.Errorf("task state=%v attempts=%d", stored.State, stored.Attempts)
	}
}

// TestAnUnverifiedDeletionIsRefused keeps a plain DeleteObject on a versioned
// bucket from being recorded as a complete reclamation.
func TestAnUnverifiedDeletionIsRefused(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("begin task: %v", err)
	}

	if err := mgr.CompleteTask(ctx, plan.Tasks[0].TaskID, false); !errors.Is(err, ErrDeletionNotVerified) {
		t.Fatalf("got %v, want ErrDeletionNotVerified", err)
	}
	stored, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.State == e2eestore.AttachmentDeleteStateDone {
		t.Error("an unverified deletion must not be recorded as done")
	}
	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if o.State == e2eestore.AttachmentStateDeleted {
		t.Error("an unverified deletion must not move the object to DELETED")
	}

	if err := mgr.CompleteTask(ctx, plan.Tasks[0].TaskID, true); err != nil {
		t.Fatalf("verified completion: %v", err)
	}
}

// TestAFailedTaskRetriesWithBackoffAndBecomesDeadLetter covers the retry policy.
func TestAFailedTaskRetriesWithBackoffAndBecomesDeadLetter(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	taskID := plan.Tasks[0].TaskID
	max := int(DefaultBackoff().MaxAttempts)

	for attempt := 1; attempt <= max; attempt++ {
		if _, err := mgr.BeginTask(ctx, taskID); err != nil {
			t.Fatalf("begin %d: %v", attempt, err)
		}
		if err := mgr.FailTask(ctx, taskID, errors.New("provider timeout")); err != nil {
			t.Fatalf("fail %d: %v", attempt, err)
		}
		stored, err := store.GetDeleteTask(ctx, taskID)
		if err != nil {
			t.Fatalf("get task: %v", err)
		}
		if stored.Attempts != int32(attempt) {
			t.Errorf("attempt %d: recorded %d", attempt, stored.Attempts)
		}
		if stored.NextRunAt <= 2_000 {
			t.Errorf("attempt %d: the next run must be scheduled in the future", attempt)
		}
		if attempt < max && stored.DeadLetter {
			t.Errorf("attempt %d must not be a dead letter yet", attempt)
		}
		if attempt == max && !stored.DeadLetter {
			t.Error("the last attempt must become a dead letter")
		}
	}

	if _, err := mgr.BeginTask(ctx, taskID); !errors.Is(err, ErrDeadLetter) {
		t.Errorf("a dead letter must not run: got %v", err)
	}

	replayed, err := mgr.ReplayDeadLetter(ctx, taskID)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if replayed.DeadLetter || replayed.Attempts != 0 || replayed.State != e2eestore.AttachmentDeleteStatePending {
		t.Errorf("a replayed task is %+v", replayed)
	}
	if _, err := mgr.BeginTask(ctx, taskID); err != nil {
		t.Fatalf("a replayed task must run: %v", err)
	}

	// A failed deletion never restores a download.
	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if AvailabilityGrantsDownload(ProjectObject(o)) {
		t.Error("a failed deletion must not restore a download")
	}
}

// TestABlockedTaskIsDeadLetteredAndKeepsItsOrigin covers an object lock.
func TestABlockedTaskIsDeadLetteredAndKeepsItsOrigin(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	mgr := newTestManager(store)
	if _, err := mgr.ExpireStorage(ctx, "obj"); err != nil {
		t.Fatalf("expire storage: %v", err)
	}
	if _, err := mgr.RequestStorageReclaim(ctx, "obj"); err != nil {
		t.Fatalf("request storage reclaim: %v", err)
	}
	plan, err := mgr.PlanDeletion(ctx, "obj", ReclaimReasonStorageExpiry,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("begin task: %v", err)
	}
	if err := mgr.BlockTask(ctx, plan.Tasks[0].TaskID,
		e2eestore.AttachmentReclaimOriginStorageExpiry, errors.New("object lock")); err != nil {
		t.Fatalf("block task: %v", err)
	}

	o, err := store.GetObject(ctx, "obj")
	if err != nil {
		t.Fatalf("get object: %v", err)
	}
	if o.State != e2eestore.AttachmentStateRetentionBlocked {
		t.Fatalf("state is %s, want RETENTION_BLOCKED", StateName(o.State))
	}
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		t.Fatalf("origin is %d, want StorageExpiry", o.ReclaimOrigin)
	}
	if ProjectObject(o) != expired {
		t.Errorf("a blocked storage expiry projects to %s, want EXPIRED", ProjectObject(o))
	}

	stored, err := store.GetDeleteTask(ctx, plan.Tasks[0].TaskID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if !stored.DeadLetter {
		t.Error("a blocked task must not retry on its own")
	}

	// An operator may replay it once the lock is gone.
	if _, err := mgr.ReplayDeadLetter(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if _, err := mgr.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("a replayed task must run: %v", err)
	}
}

// TestTasksSurviveARestart shows that recovery depends on persisted tasks only.
func TestTasksSurviveARestart(t *testing.T) {
	ctx := context.Background()
	store := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, store, "obj")
	first := newTestManager(store)
	if _, err := first.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := first.PlanDeletion(ctx, "obj", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan: %v", err)
	}

	// A restart is a new manager over the same store.
	second := newTestManager(store)
	due, err := second.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list due tasks: %v", err)
	}
	if len(due) != 1 || due[0].TaskID != plan.Tasks[0].TaskID {
		t.Fatalf("a restarted manager must find the persisted task, got %d", len(due))
	}
	if _, err := second.BeginTask(ctx, plan.Tasks[0].TaskID); err != nil {
		t.Fatalf("a restarted manager must be able to run it: %v", err)
	}
}

// prunedEventStore simulates an event stream whose retention window already
// dropped the oldest versions.
type prunedEventStore struct {
	e2eestore.AttachmentStore
	oldest int64
}

func (p *prunedEventStore) OldestLifecycleVersion(context.Context) (int64, error) {
	return p.oldest, nil
}

// TestAnEventPageReportsWhenTheCursorFellBehind pins needsFullSnapshot.
func TestAnEventPageReportsWhenTheCursorFellBehind(t *testing.T) {
	ctx := context.Background()
	inner := e2eestore.NewAttachmentMemory()
	newReclaimableObject(t, inner, "obj")
	mgr := newTestManager(inner)
	if _, err := mgr.RequestDestruction(ctx, "obj", "c1", 1); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	store := &prunedEventStore{AttachmentStore: inner, oldest: 3}
	pruned := newTestManager(store)

	page, err := pruned.ListEvents(ctx, 0, 10)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if !page.NeedsFullSnapshot {
		t.Error("a cursor below the retention window must require a full snapshot")
	}
	if page.OldestRetained != 3 {
		t.Errorf("oldest retained is %d, want 3", page.OldestRetained)
	}

	page, err = pruned.ListEvents(ctx, 2, 10)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if page.NeedsFullSnapshot {
		t.Error("a cursor inside the retention window must not require a full snapshot")
	}

	// A limit outside the reviewed bounds is clamped instead of being trusted.
	if _, err := pruned.ListEvents(ctx, 0, 0); err != nil {
		t.Errorf("a zero limit must fall back to the default: %v", err)
	}
	if _, err := pruned.ListEvents(ctx, 0, 100_000); err != nil {
		t.Errorf("an oversized limit must be clamped: %v", err)
	}
}

// TestBackoffGrowsAndIsCapped pins the retry policy.
func TestBackoffGrowsAndIsCapped(t *testing.T) {
	b := DefaultBackoff()
	if got := b.NextDelayMs(1); got != b.BaseMs {
		t.Errorf("first delay is %d, want %d", got, b.BaseMs)
	}
	if got := b.NextDelayMs(2); got != 2*b.BaseMs {
		t.Errorf("second delay is %d, want %d", got, 2*b.BaseMs)
	}
	if got := b.NextDelayMs(100); got != b.MaxMs {
		t.Errorf("a long outage must be capped at %d, got %d", b.MaxMs, got)
	}
	if b.Exhausted(b.MaxAttempts - 1) {
		t.Error("the last attempt must still run")
	}
	if !b.Exhausted(b.MaxAttempts) {
		t.Error("the attempts must be exhausted at the maximum")
	}
}
