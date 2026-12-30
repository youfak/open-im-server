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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// Errors of the lifecycle manager.
var (
	// ErrTaskTargetRequired means a delete task was requested without saying
	// what has to be removed.
	ErrTaskTargetRequired = errors.New("attachment: a delete task needs its target")
	// ErrDeletionNotVerified means a task was reported as finished without the
	// deletion being verified. An unverified deletion is never recorded as done.
	ErrDeletionNotVerified = errors.New("attachment: a deletion must be verified before it is recorded as done")
	// ErrDeadLetter means the task exhausted its attempts and now needs a manual
	// replay.
	ErrDeadLetter = errors.New("attachment: delete task is dead-lettered")
	// ErrTaskNotFound is returned when the task does not exist.
	ErrTaskNotFound = errors.New("attachment: delete task not found")
	// ErrReferenceNotFound is returned when a reference identifier names no
	// stored reference. A row written before reference identifiers existed
	// cannot be addressed this way and has to be migrated first.
	ErrReferenceNotFound = errors.New("attachment: reference not found")
	// ErrReclaimBlockedByReferences means a valid reference appeared after the
	// review that planned the physical deletion. ADR 0014 section 4.8 requires
	// the authoritative reference set to be read again immediately before
	// anything is deleted, so the deletion is refused and the task stays due.
	ErrReclaimBlockedByReferences = errors.New("attachment: a valid reference appeared after the review; the physical deletion is refused")
	// ErrReferenceEventIncomplete means a reference cannot produce an event
	// that satisfies the event contract, because it carries no client message
	// identifier or no conversation. Nothing is written: a caller must never
	// receive a success that implies an event was published.
	ErrReferenceEventIncomplete = errors.New("attachment: the reference cannot produce a contract conforming event")
	// ErrEventValueOutOfRange means a value the event contract types as
	// unsigned is negative in the server record. It is refused instead of being
	// wrapped into a huge unsigned value.
	ErrEventValueOutOfRange = errors.New("attachment: an event value is out of range")
)

const (
	// defaultBaseBackoffMs is the first retry delay.
	defaultBaseBackoffMs = int64(30 * 1000)
	// defaultMaxBackoffMs caps the exponential growth.
	defaultMaxBackoffMs = int64(6 * 60 * 60 * 1000)
	// defaultMaxTaskAttempts is the number of executions before a task becomes a
	// dead letter.
	defaultMaxTaskAttempts = int32(8)
	// defaultEventPageLimit and maxEventPageLimit bound one event page.
	defaultEventPageLimit = 100
	maxEventPageLimit     = 500
)

// Backoff is the retry policy of a persisted delete task.
type Backoff struct {
	BaseMs      int64
	MaxMs       int64
	MaxAttempts int32
}

// DefaultBackoff returns the reviewed retry policy.
func DefaultBackoff() Backoff {
	return Backoff{BaseMs: defaultBaseBackoffMs, MaxMs: defaultMaxBackoffMs, MaxAttempts: defaultMaxTaskAttempts}
}

// NextDelayMs returns the delay before the next attempt. It grows exponentially
// and is capped, so a long outage cannot push a retry arbitrarily far away.
func (b Backoff) NextDelayMs(attempts int32) int64 {
	if attempts < 1 {
		attempts = 1
	}
	delay := b.BaseMs
	for i := int32(1); i < attempts; i++ {
		delay *= 2
		if delay >= b.MaxMs {
			return b.MaxMs
		}
	}
	if delay > b.MaxMs {
		return b.MaxMs
	}
	return delay
}

// Exhausted reports whether the task must become a dead letter.
func (b Backoff) Exhausted(attempts int32) bool {
	return attempts >= b.MaxAttempts
}

// Manager is the Attachment Lifecycle Manager (T10.5).
//
// It drives the state machine, asks the authoritative reviewer, persists delete
// tasks and publishes lifecycle events. It holds no state of its own: a restart
// continues from the persisted object states, the persisted tasks and the
// persisted events.
//
// It does not execute a physical deletion; that is the GC Worker (T10.6). It
// also does not introduce a new deployment unit: events are persisted in the
// existing store and pulled by the existing RPC surface, and the message queue
// is only used to wake the collector.
type Manager struct {
	store    e2eestore.AttachmentStore
	machine  *Machine
	reviewer *Reviewer
	backoff  Backoff
	now      func() int64
	newID    func() (string, error)
}

// NewManager returns a manager over store. A nil now uses the wall clock.
func NewManager(store e2eestore.AttachmentStore, policy RetentionPolicy, now func() int64) *Manager {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Manager{
		store:    store,
		machine:  NewMachine(store, now),
		reviewer: NewReviewer(store, policy, now),
		backoff:  DefaultBackoff(),
		now:      now,
		newID:    randomID,
	}
}

// Reviewer exposes the authoritative reviewer, so a caller can ask "may this be
// reclaimed" without going through a plan.
func (m *Manager) Reviewer() *Reviewer { return m.reviewer }

// Machine exposes the state machine.
func (m *Manager) Machine() *Machine { return m.machine }

// randomID returns an unpredictable identifier. It never derives from the
// attachment, its name, its size or any of its properties.
func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// publish appends one lifecycle event. The version comes from the single
// monotonic sequence of the store, so a device can apply events in order and
// can never apply an older version over a newer one.
func (m *Manager) publish(
	ctx context.Context,
	objectID string,
	kind pbattachment.AttachmentLifecycleEventKind,
	conversationID string,
	seq int64,
) (*e2eestore.AttachmentLifecycleEvent, error) {
	return m.store.AppendLifecycleEvent(ctx, &e2eestore.AttachmentLifecycleEvent{
		ObjectID:       objectID,
		Kind:           int32(kind),
		OccurredAt:     m.now(),
		ConversationID: conversationID,
		Seq:            seq,
	})
}

// publishEvent appends one prepared event. The version comes from the single
// monotonic sequence of the store.
func (m *Manager) publishEvent(
	ctx context.Context,
	e *e2eestore.AttachmentLifecycleEvent,
) (*e2eestore.AttachmentLifecycleEvent, error) {
	if e == nil {
		return nil, ErrReferenceEventIncomplete
	}
	e.OccurredAt = m.now()
	return m.store.AppendLifecycleEvent(ctx, e)
}

// unsignedEventValue converts a server record value into the unsigned type the
// event contract uses. A negative value is refused instead of being wrapped
// into a huge unsigned number, and a platform binding must never pass the
// result through a floating point value.
func unsignedEventValue(v int64) (uint64, error) {
	if v < 0 {
		return 0, ErrEventValueOutOfRange
	}
	return uint64(v), nil
}

// requireReferenceEventFields refuses a reference that cannot produce a
// contract conforming reference level event.
//
// The contract types referenceID, conversationID and clientMsgID of
// attachment.bound.v1, attachment.access_revoked.v1 and
// attachment.destroyed.v1 as required non-empty strings, and attachmentID as a
// required field of attachment.bound.v1. A reference that cannot satisfy them
// must never produce an event that looks as if it did.
func requireReferenceEventFields(ref *e2eestore.AttachmentReference, needAttachmentID bool) error {
	if ref == nil || ref.ReferenceID == "" || ref.ConversationID == "" || ref.ClientMsgID == "" {
		return ErrReferenceEventIncomplete
	}
	if needAttachmentID && ref.AttachmentID == "" {
		return ErrReferenceEventIncomplete
	}
	return nil
}

// BindReference creates one message reference and publishes the contract event
// attachment.bound.v1 for it.
//
// The store generates the reference identifier and copies the attachment
// identifier from the object record, so a caller supplies neither. A reference
// identifier is not a credential: nothing here authorizes a download.
//
// The call is idempotent. A retried submission returns the reference that
// already exists and never creates a second one, and a reference that was
// revoked or destroyed is never revived. A retry may append a second bound
// event with the same reference level content, so a device must key by
// referenceID and must never read a repeated bound event as a second
// reference.
func (m *Manager) BindReference(
	ctx context.Context,
	r *e2eestore.AttachmentReference,
) (*e2eestore.AttachmentReference, error) {
	if r == nil || r.Kind == e2eestore.AttachmentReferenceDerived {
		// A derived link is a link between two objects, not a message
		// reference: it has no conversation and no client message identifier,
		// and it must never produce a client facing reference event.
		return nil, ErrReferenceEventIncomplete
	}
	if r.ConversationID == "" || r.ClientMsgID == "" {
		return nil, ErrReferenceEventIncomplete
	}
	stored, err := m.store.AddReference(ctx, r)
	if err != nil {
		return nil, err
	}
	// The authoritative record decides. A reference that is not active any
	// more must not produce a bound event.
	if stored.State != e2eestore.AttachmentReferenceStateActive {
		return stored, nil
	}
	if err := requireReferenceEventFields(stored, true); err != nil {
		return nil, err
	}
	if _, err := m.machine.Transition(ctx, stored.ObjectID, e2eestore.AttachmentStateBound); err != nil {
		return nil, err
	}
	object, err := m.store.GetObject(ctx, stored.ObjectID)
	if err != nil {
		return nil, err
	}
	event := &e2eestore.AttachmentLifecycleEvent{
		ObjectID:       stored.ObjectID,
		Kind:           int32(pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_BOUND),
		ConversationID: stored.ConversationID,
		Seq:            stored.Seq,
		ReferenceID:    stored.ReferenceID,
		AttachmentID:   stored.AttachmentID,
		ClientMsgID:    stored.ClientMsgID,
	}
	// The contract types storageExpiresAt of a bound event as optional: it is
	// absent when the storage lifetime never ends.
	if object.StorageExpiresAt > 0 {
		v, err := unsignedEventValue(object.StorageExpiresAt)
		if err != nil {
			return nil, err
		}
		event.StorageExpiresAt = v
	}
	if _, err := m.publishEvent(ctx, event); err != nil {
		return nil, err
	}
	return stored, nil
}

// RevokeReferenceAccess revokes access to ONE reference and publishes the
// contract event attachment.access_revoked.v1 for it.
//
// It says nothing about the other references of the same object and nothing
// about whether the object still exists, and it must never be reported in
// place of an all-device destruction.
//
// Nothing is written for a reference that is not active any more: the call
// returns the authoritative record and publishes no event, so a destroyed
// reference is never rewritten and a retry publishes no second revocation
// beyond the at-least-once delivery a repeated identical event implies.
func (m *Manager) RevokeReferenceAccess(
	ctx context.Context,
	referenceID, reason string,
) (*e2eestore.AttachmentReference, error) {
	if !e2eestore.ValidReferenceReason(reason) {
		return nil, e2eestore.ErrReferenceStateInvalid
	}
	current, err := m.store.GetReference(ctx, referenceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, ErrReferenceNotFound
		}
		return nil, err
	}
	// The event is validated before anything is written, so a reference that
	// cannot produce a conforming event is never half changed.
	if err := requireReferenceEventFields(current, false); err != nil {
		return nil, err
	}
	updated, err := m.store.RevokeReferenceAccess(ctx, referenceID, reason, m.now())
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, ErrReferenceNotFound
		}
		return nil, err
	}
	if updated.State != e2eestore.AttachmentReferenceStateAccessRevoked {
		return updated, nil
	}
	// The event belongs to the call that revoked access. A reference that was
	// already revoked publishes nothing, so a retry does not repeat the
	// revocation. Two callers that race may both observe the revocation and
	// both publish an identical event; a device keys by referenceID, so a
	// repeated identical event changes nothing.
	if current.State == e2eestore.AttachmentReferenceStateAccessRevoked {
		return updated, nil
	}
	if _, err := m.publishEvent(ctx, &e2eestore.AttachmentLifecycleEvent{
		ObjectID:       updated.ObjectID,
		Kind:           int32(pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_ACCESS_REVOKED),
		ConversationID: updated.ConversationID,
		Seq:            updated.Seq,
		ReferenceID:    updated.ReferenceID,
		AttachmentID:   updated.AttachmentID,
		ClientMsgID:    updated.ClientMsgID,
		Reason:         reason,
	}); err != nil {
		return nil, err
	}
	return updated, nil
}

// DestroyReference destroys ONE reference and publishes the contract event
// attachment.destroyed.v1 for it.
//
// It says nothing about the physical object: another reference may still hold
// it, and the object may only be reclaimed once the last valid reference is
// gone. It must never be read as an instruction to destroy a client controlled
// copy: that instruction is the object level destruction.
//
// The destroy version advances exactly once per destruction, because the store
// refuses to advance it for a reference that is already destroyed. A device
// must apply a higher version and must never apply an older one over a newer
// one.
func (m *Manager) DestroyReference(
	ctx context.Context,
	referenceID string,
) (*e2eestore.AttachmentReference, error) {
	current, err := m.store.GetReference(ctx, referenceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, ErrReferenceNotFound
		}
		return nil, err
	}
	if err := requireReferenceEventFields(current, false); err != nil {
		return nil, err
	}
	updated, err := m.store.DestroyReference(ctx, referenceID, m.now())
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, ErrReferenceNotFound
		}
		return nil, err
	}
	if updated.State != e2eestore.AttachmentReferenceStateDestroyed {
		return updated, nil
	}
	// The event belongs to the call that advanced the destroy version. A
	// reference that was already destroyed keeps its version, so a retry
	// publishes nothing and a device is never told to apply a destruction it
	// already applied. Two callers that race may both observe the advance and
	// both publish an identical event; a device keys by referenceID and by
	// destroyVersion, so a repeated identical event changes nothing.
	if updated.DestroyVersion <= current.DestroyVersion {
		return updated, nil
	}
	version, err := unsignedEventValue(updated.DestroyVersion)
	if err != nil {
		return nil, err
	}
	if _, err := m.publishEvent(ctx, &e2eestore.AttachmentLifecycleEvent{
		ObjectID:       updated.ObjectID,
		Kind:           int32(pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_REFERENCE_DESTROYED),
		ConversationID: updated.ConversationID,
		Seq:            updated.Seq,
		ReferenceID:    updated.ReferenceID,
		AttachmentID:   updated.AttachmentID,
		ClientMsgID:    updated.ClientMsgID,
		DestroyVersion: version,
	}); err != nil {
		return nil, err
	}
	return updated, nil
}

// MarkBound records that an object is now referenced by a message.
//
// It is idempotent: an object that is already bound or active is left alone and
// no second event is published.
func (m *Manager) MarkBound(ctx context.Context, objectID, conversationID string, seq int64) (*Result, error) {
	res, err := m.machine.Transition(ctx, objectID, e2eestore.AttachmentStateBound)
	if err != nil {
		return nil, err
	}
	if !res.Changed {
		return res, nil
	}
	if _, err := m.publish(ctx, objectID,
		pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_BOUND,
		conversationID, seq); err != nil {
		return nil, err
	}
	return res, nil
}

// ExpireStorage records the end of the SERVER STORAGE lifetime.
//
// It publishes STORAGE_EXPIRED and never DESTROY_REQUESTED: a server storage
// expiry makes the remote copy unavailable, it keeps the chat message, it keeps
// an already downloaded local copy, and it must not trigger a local
// destruction (AGENTS.md section 16.1).
func (m *Manager) ExpireStorage(ctx context.Context, objectID string) (*Result, error) {
	res, err := m.machine.ExpireStorage(ctx, objectID)
	if err != nil {
		return nil, err
	}
	if !res.Changed {
		return res, nil
	}
	if _, err := m.publish(ctx, objectID,
		pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_STORAGE_EXPIRED,
		"", 0); err != nil {
		return nil, err
	}
	return res, nil
}

// RequestDestruction revokes access and announces an all-device destruction.
//
// Access is revoked first, then the event is published, and only afterwards may
// a physical deletion be planned. A repeated request is idempotent: it neither
// fails nor publishes a second event.
func (m *Manager) RequestDestruction(ctx context.Context, objectID, conversationID string, seq int64) (*Result, error) {
	res, err := m.machine.RequestDelete(ctx, objectID)
	if err != nil {
		return nil, err
	}
	if !res.Changed {
		return res, nil
	}
	if _, err := m.publish(ctx, objectID,
		pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DESTROY_REQUESTED,
		conversationID, seq); err != nil {
		return nil, err
	}
	return res, nil
}

// RequestStorageReclaim revokes access in order to reclaim only the remote copy
// after the server storage lifetime ended.
//
// It publishes no event: the expiry was already announced with STORAGE_EXPIRED,
// and reclaiming the remote copy must never look like a destruction, because a
// client must keep the copy it already downloaded.
func (m *Manager) RequestStorageReclaim(ctx context.Context, objectID string) (*Result, error) {
	return m.machine.RequestStorageReclaim(ctx, objectID)
}

// DeletionPlan is the outcome of planning a physical deletion.
type DeletionPlan struct {
	// Review is the authoritative review the plan is based on.
	Review *Review
	// Tasks are the persisted delete tasks, one per member of the reviewed group.
	Tasks []*e2eestore.AttachmentDeleteTask
	// Blocked is true when the authoritative review refused the reclamation. No
	// task is created in that case.
	Blocked bool
}

// PlanDeletion asks the authoritative reviewer whether an object may be
// reclaimed and, if it may, persists one delete task per member of its group.
//
// A blocked plan creates no task: the object stays in its revoked state, which
// is itself the durable intent, and a later scan or trigger plans again. A task
// is idempotent on a deterministic key, so a repeated plan returns the task that
// already exists and never creates a second physical deletion.
//
// The target decides the shape of the plan: an object target reviews the whole
// derived group and uses the version recorded on each member; a version or
// multipart target reviews the single object.
func (m *Manager) PlanDeletion(
	ctx context.Context,
	objectID string,
	reason ReclaimReason,
	target e2eestore.AttachmentDeleteTarget,
	targetVersionID, targetUploadID string,
) (*DeletionPlan, error) {
	switch {
	case target == e2eestore.AttachmentDeleteTargetUnspecified:
		return nil, ErrTaskTargetRequired
	case target == e2eestore.AttachmentDeleteTargetObject && (targetVersionID != "" || targetUploadID != ""):
		return nil, ErrTaskTargetRequired
	case target != e2eestore.AttachmentDeleteTargetObject && targetVersionID == "" && targetUploadID == "":
		return nil, ErrTaskTargetRequired
	}

	var (
		review *Review
		err    error
	)
	if target == e2eestore.AttachmentDeleteTargetObject {
		review, err = m.reviewer.ReviewGroup(ctx, objectID, reason)
	} else {
		review, err = m.reviewer.Review(ctx, objectID, reason)
	}
	if err != nil {
		return nil, err
	}
	plan := &DeletionPlan{Review: review, Blocked: !review.MayReclaim}
	if plan.Blocked {
		return plan, nil
	}

	for _, one := range review.Objects {
		versionID, uploadID := targetVersionID, targetUploadID
		if target == e2eestore.AttachmentDeleteTargetObject {
			o, err := m.store.GetObject(ctx, one.ObjectID)
			if err != nil {
				return nil, err
			}
			versionID = o.VersionID
		}
		task, err := m.createTask(ctx, one.ObjectID, target, versionID, uploadID)
		if err != nil {
			return nil, err
		}
		plan.Tasks = append(plan.Tasks, task)
	}
	return plan, nil
}

// taskIdempotencyKey is deterministic on what has to be removed, so a repeated
// plan returns the task that already exists instead of creating a second
// physical deletion.
func taskIdempotencyKey(objectID string, target e2eestore.AttachmentDeleteTarget, versionID, uploadID string) string {
	return fmt.Sprintf("%s|%d|%s|%s", objectID, int32(target), versionID, uploadID)
}

func (m *Manager) createTask(
	ctx context.Context,
	objectID string,
	target e2eestore.AttachmentDeleteTarget,
	versionID, uploadID string,
) (*e2eestore.AttachmentDeleteTask, error) {
	id, err := m.newID()
	if err != nil {
		return nil, err
	}
	now := m.now()
	return m.store.CreateDeleteTask(ctx, &e2eestore.AttachmentDeleteTask{
		TaskID:          id,
		ObjectID:        objectID,
		IdempotencyKey:  taskIdempotencyKey(objectID, target, versionID, uploadID),
		Target:          target,
		TargetVersionID: versionID,
		TargetUploadID:  uploadID,
		State:           e2eestore.AttachmentDeleteStatePending,
		NextRunAt:       now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
}

func (m *Manager) getTask(ctx context.Context, taskID string) (*e2eestore.AttachmentDeleteTask, error) {
	task, err := m.store.GetDeleteTask(ctx, taskID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, ErrTaskNotFound
		}
		return nil, err
	}
	return task, nil
}

// recheckReferences reads the AUTHORITATIVE reference set again, immediately
// before a physical deletion.
//
// ADR 0014 section 4.8 requires it. The review that planned the task read the
// references at planning time, and a reference can still be created next to the
// transition that revoked access, because the state check and the insert of
// AddReference are two operations and the store promises no atomicity across
// collections. A counter is never consulted here.
//
// A server storage expiry is the one origin that does not wait for references:
// an object whose storage lifetime ended must not become downloadable again,
// and the message keeps a placeholder while the remote copy is reclaimed. Every
// other origin is refused while a valid reference exists, and an unknown origin
// is never guessed: it is refused whenever a valid reference exists.
func (m *Manager) recheckReferences(ctx context.Context, objectID string) error {
	o, err := m.store.GetObject(ctx, objectID)
	if err != nil {
		return err
	}
	if o.ReclaimOrigin == e2eestore.AttachmentReclaimOriginStorageExpiry {
		return nil
	}
	refs, err := m.store.ListReferences(ctx, objectID)
	if err != nil {
		return err
	}
	now := m.now()
	for _, ref := range refs {
		if ref.BlocksReclaim(now) {
			return fmt.Errorf("%w: %s", ErrReclaimBlockedByReferences, objectID)
		}
	}
	return nil
}

// ListDueTasks returns the persisted tasks that may run now. It is what makes
// recovery after a restart possible: no task lives in memory.
func (m *Manager) ListDueTasks(ctx context.Context, limit int) ([]*e2eestore.AttachmentDeleteTask, error) {
	return m.store.ListDueDeleteTasks(ctx, m.now(), limit)
}

// BeginTask marks a task as running and moves its object into DELETING.
//
// The object moves first: a task must never be running while the object is
// still in a state that grants a download. Attempts are counted here, so a
// worker that crashes mid-run still consumes an attempt.
func (m *Manager) BeginTask(ctx context.Context, taskID string) (*e2eestore.AttachmentDeleteTask, error) {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if task.DeadLetter {
		return nil, ErrDeadLetter
	}
	if task.State == e2eestore.AttachmentDeleteStateDone || task.State == e2eestore.AttachmentDeleteStateRunning {
		return task, nil
	}
	// The authoritative reference set is read again immediately before the
	// physical deletion, because the review that planned this task read it at
	// planning time (ADR 0014 section 4.8).
	if err := m.recheckReferences(ctx, task.ObjectID); err != nil {
		return nil, err
	}
	if _, err := m.machine.Transition(ctx, task.ObjectID, e2eestore.AttachmentStateDeleting); err != nil {
		return nil, err
	}
	task.State = e2eestore.AttachmentDeleteStateRunning
	task.Attempts++
	task.UpdatedAt = m.now()
	if err := m.store.UpdateDeleteTask(ctx, task); err != nil {
		return nil, err
	}
	return task, nil
}

// CompleteTask records a verified physical deletion.
//
// An unverified deletion is refused: a plain DeleteObject on a versioned bucket
// is not proof that the data is gone (AGENTS.md section 16.6).
//
// A DELETED event is published only for a destruction. A storage-expiry
// reclamation publishes none, because the protocol event carries no origin and
// a client must not destroy a local copy because the remote copy was reclaimed.
func (m *Manager) CompleteTask(ctx context.Context, taskID string, verified bool) error {
	if !verified {
		return ErrDeletionNotVerified
	}
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.State == e2eestore.AttachmentDeleteStateDone {
		return nil
	}
	res, err := m.machine.Transition(ctx, task.ObjectID, e2eestore.AttachmentStateDeleted)
	if err != nil {
		return err
	}
	task.State = e2eestore.AttachmentDeleteStateDone
	task.LastError = ""
	task.UpdatedAt = m.now()
	if err := m.store.UpdateDeleteTask(ctx, task); err != nil {
		return err
	}
	if res.Changed && res.Object.ReclaimOrigin != e2eestore.AttachmentReclaimOriginStorageExpiry {
		if _, err := m.publish(ctx, task.ObjectID,
			pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DELETED,
			"", 0); err != nil {
			return err
		}
	}
	return nil
}

// maxLastErrorBytes bounds what is persisted about a failure. A caller must not
// put attachment content into an error; the bound keeps a hostile or accidental
// message from filling the task record.
const maxLastErrorBytes = 512

func boundedError(cause error) string {
	if cause == nil {
		return ""
	}
	msg := cause.Error()
	if len(msg) > maxLastErrorBytes {
		return msg[:maxLastErrorBytes]
	}
	return msg
}

// FailTask records a failed attempt, schedules the next one and moves the
// object into DELETE_FAILED.
//
// A failed deletion never restores a download: DELETE_FAILED projects to
// PENDING_DELETION, or to EXPIRED for a storage expiry. When the attempts are
// exhausted the task becomes a dead letter that only a manual replay revives.
func (m *Manager) FailTask(ctx context.Context, taskID string, cause error) error {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.State == e2eestore.AttachmentDeleteStateDone {
		return nil
	}
	res, err := m.machine.Transition(ctx, task.ObjectID, e2eestore.AttachmentStateDeleteFailed)
	if err != nil {
		return err
	}
	now := m.now()
	task.State = e2eestore.AttachmentDeleteStateFailed
	task.LastError = boundedError(cause)
	task.NextRunAt = now + m.backoff.NextDelayMs(task.Attempts)
	task.DeadLetter = m.backoff.Exhausted(task.Attempts)
	task.UpdatedAt = now
	if err := m.store.UpdateDeleteTask(ctx, task); err != nil {
		return err
	}
	if res.Changed {
		if _, err := m.publish(ctx, task.ObjectID,
			pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DELETE_FAILED,
			"", 0); err != nil {
			return err
		}
	}
	return nil
}

// AbandonTask records an attempt that could not even be started.
//
// The collector needs it: when a task cannot be begun (the object cannot be
// moved into DELETING, the store is unreachable), the attempt must still be
// counted and the task must still back off. Otherwise a task that can never
// start would stay due forever and be retried on every pass.
//
// It never changes the object state, so a download stays exactly as refused as
// it already was.
func (m *Manager) AbandonTask(ctx context.Context, taskID string, cause error) error {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.State == e2eestore.AttachmentDeleteStateDone {
		return nil
	}
	now := m.now()
	task.State = e2eestore.AttachmentDeleteStateFailed
	task.Attempts++
	task.LastError = boundedError(cause)
	task.NextRunAt = now + m.backoff.NextDelayMs(task.Attempts)
	task.DeadLetter = m.backoff.Exhausted(task.Attempts)
	task.UpdatedAt = now
	return m.store.UpdateDeleteTask(ctx, task)
}

// DeadLetterTask parks a task that can never run, without touching the object.
//
// The collector needs it for a task whose object record is gone: the record is
// what names the object key, so nothing may be deleted, and no retry can ever
// succeed. Only an explicit replay revives it.
func (m *Manager) DeadLetterTask(ctx context.Context, taskID string, cause error) error {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.State == e2eestore.AttachmentDeleteStateDone {
		return nil
	}
	now := m.now()
	task.State = e2eestore.AttachmentDeleteStateFailed
	task.LastError = boundedError(cause)
	task.DeadLetter = true
	task.UpdatedAt = now
	return m.store.UpdateDeleteTask(ctx, task)
}

// BlockTask records that a deletion was stopped by a retention policy or by an
// object lock.
//
// The task becomes a dead letter: retrying on its own cannot succeed while the
// lock or the policy holds, so an operator replays it deliberately.
func (m *Manager) BlockTask(
	ctx context.Context,
	taskID string,
	origin e2eestore.AttachmentReclaimOrigin,
	cause error,
) error {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return err
	}
	if task.State == e2eestore.AttachmentDeleteStateDone {
		return nil
	}
	res, err := m.machine.BlockDeletion(ctx, task.ObjectID, origin)
	if err != nil {
		return err
	}
	now := m.now()
	task.State = e2eestore.AttachmentDeleteStateFailed
	task.LastError = boundedError(cause)
	task.DeadLetter = true
	task.UpdatedAt = now
	if err := m.store.UpdateDeleteTask(ctx, task); err != nil {
		return err
	}
	if res.Changed {
		if _, err := m.publish(ctx, task.ObjectID,
			pbattachment.AttachmentLifecycleEventKind_ATTACHMENT_LIFECYCLE_EVENT_KIND_DELETE_FAILED,
			"", 0); err != nil {
			return err
		}
	}
	return nil
}

// ReplayDeadLetter revives a dead-lettered task for another run.
//
// It resets the attempts and makes the task due now; the object stays in its
// revoked state, so a download stays refused while the replay is pending.
func (m *Manager) ReplayDeadLetter(ctx context.Context, taskID string) (*e2eestore.AttachmentDeleteTask, error) {
	task, err := m.getTask(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if !task.DeadLetter {
		return task, nil
	}
	now := m.now()
	task.DeadLetter = false
	task.State = e2eestore.AttachmentDeleteStatePending
	task.Attempts = 0
	task.LastError = ""
	task.NextRunAt = now
	task.UpdatedAt = now
	if err := m.store.UpdateDeleteTask(ctx, task); err != nil {
		return nil, err
	}
	return task, nil
}

// EventPage is one page of lifecycle events.
type EventPage struct {
	Events []*e2eestore.AttachmentLifecycleEvent
	// HasMore reports whether more events exist beyond this page.
	HasMore bool
	// NeedsFullSnapshot is true when the caller fell behind the retention window
	// of the event stream. The caller must take a full trusted snapshot and
	// re-check every attachment it holds; it must not replay an old cursor.
	NeedsFullSnapshot bool
	// OldestRetained is the lowest version still retained.
	OldestRetained int64
}

// ListEvents returns the events above sinceVersion, oldest first.
func (m *Manager) ListEvents(ctx context.Context, sinceVersion int64, limit int) (*EventPage, error) {
	if limit <= 0 {
		limit = defaultEventPageLimit
	}
	if limit > maxEventPageLimit {
		limit = maxEventPageLimit
	}
	oldest, err := m.store.OldestLifecycleVersion(ctx)
	if err != nil {
		return nil, err
	}
	events, hasMore, err := m.store.ListLifecycleEvents(ctx, sinceVersion, limit)
	if err != nil {
		return nil, err
	}
	page := &EventPage{Events: events, HasMore: hasMore, OldestRetained: oldest}
	// The next version the caller needs is sinceVersion+1. When that version is
	// already gone, replaying the cursor would silently skip events.
	if oldest > 0 && sinceVersion < oldest-1 {
		page.NeedsFullSnapshot = true
	}
	return page, nil
}
