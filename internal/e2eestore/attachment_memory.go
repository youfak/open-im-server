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
	"sort"
	"strconv"
	"sync"
)

// AttachmentMemory is an in-memory implementation of AttachmentStore.
//
// Like Memory, it exists so the rules of the interface can be exercised by
// tests without a database, and it must enforce exactly the same rules as the
// Mongo implementation. It is not a production store: nothing survives a
// restart.
type AttachmentMemory struct {
	mu sync.Mutex

	objects  map[string]*AttachmentObject
	sessions map[string]*AttachmentUploadSession
	// refs maps an objectID to its references. It is the authoritative set a
	// deletion must re-check; the counter below is only an accelerator.
	refs map[string][]*AttachmentReference
	// refCount is advisory. It can drift, which is exactly why a deletion must
	// never rely on it alone.
	refCount map[string]int64

	tasks    map[string]*AttachmentDeleteTask
	taskKeys map[string]string

	events       []*AttachmentLifecycleEvent
	lifecycleSeq int64

	usage map[string]*AttachmentUsage
}

// NewAttachmentMemory returns an empty in-memory attachment store.
func NewAttachmentMemory() *AttachmentMemory {
	return &AttachmentMemory{
		objects:  make(map[string]*AttachmentObject),
		sessions: make(map[string]*AttachmentUploadSession),
		refs:     make(map[string][]*AttachmentReference),
		refCount: make(map[string]int64),
		tasks:    make(map[string]*AttachmentDeleteTask),
		taskKeys: make(map[string]string),
		usage:    make(map[string]*AttachmentUsage),
	}
}

var _ AttachmentStore = (*AttachmentMemory)(nil)

func referenceKey(r *AttachmentReference) string {
	return r.ObjectID + keySep + strconv.Itoa(int(r.Kind)) + keySep +
		r.ConversationID + keySep + strconv.FormatInt(r.Seq, 10) + keySep +
		r.UserID + keySep + r.HolderID
}

func usageKey(scope, day string) string { return scope + keySep + day }

func cloneAttachmentObject(o *AttachmentObject) *AttachmentObject {
	if o == nil {
		return nil
	}
	c := *o
	return &c
}

func cloneUploadSession(s *AttachmentUploadSession) *AttachmentUploadSession {
	if s == nil {
		return nil
	}
	c := *s
	return &c
}

func cloneReference(r *AttachmentReference) *AttachmentReference {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

func cloneDeleteTask(t *AttachmentDeleteTask) *AttachmentDeleteTask {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneLifecycleEvent(e *AttachmentLifecycleEvent) *AttachmentLifecycleEvent {
	if e == nil {
		return nil
	}
	c := *e
	return &c
}

func cloneUsage(u *AttachmentUsage) *AttachmentUsage {
	if u == nil {
		return nil
	}
	c := *u
	return &c
}

// acceptsExpiryScan reports whether an object in this state may still be
// picked up by an expiry scan. States that already expired or that are being
// deleted must not be scanned again, and an unspecified state is never
// scanned: an object whose state is unknown must not be reclaimed blindly.
func acceptsExpiryScan(s AttachmentState) bool {
	switch s {
	case AttachmentStatePendingUpload, AttachmentStateUploading,
		AttachmentStateUploaded, AttachmentStateBound,
		AttachmentStateActive, AttachmentStateOrphaned:
		return true
	default:
		return false
	}
}

// acceptsDestructionScan reports whether an object in this state may still be
// picked up by a destruction-deadline scan.
//
// Every reviewed state is scanned, because the announcement has to survive a
// storage expiry that already reclaimed the remote copy. An unspecified state is
// never scanned: an object whose state is unknown must not be reclaimed blindly.
func acceptsDestructionScan(s AttachmentState) bool {
	switch s {
	case AttachmentStatePendingUpload, AttachmentStateUploading,
		AttachmentStateUploaded, AttachmentStateBound,
		AttachmentStateActive, AttachmentStateExpired,
		AttachmentStateDeletePending, AttachmentStateDeleting,
		AttachmentStateDeleted, AttachmentStateDeleteFailed,
		AttachmentStateOrphaned, AttachmentStateRetentionBlocked:
		return true
	default:
		return false
	}
}

func (m *AttachmentMemory) CreateObject(ctx context.Context, o *AttachmentObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.objects[o.ObjectID]; ok {
		if existing.OwnerUserID != o.OwnerUserID {
			return ErrObjectOwnedByAnotherAccount
		}
		return ErrDuplicate
	}
	if o.AttachmentID != "" {
		return ErrAttachmentIDNotServerGenerated
	}
	id, err := newAttachmentID()
	if err != nil {
		return err
	}
	next := cloneAttachmentObject(o)
	next.AttachmentID = id
	m.objects[o.ObjectID] = next
	return nil
}

func (m *AttachmentMemory) GetObject(ctx context.Context, objectID string) (*AttachmentObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[objectID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAttachmentObject(o), nil
}

func (m *AttachmentMemory) UpdateObjectState(ctx context.Context, o *AttachmentObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.objects[o.ObjectID]
	if !ok {
		return ErrNotFound
	}
	if o.LifecycleVersion <= existing.LifecycleVersion {
		return ErrConflict
	}
	next := cloneAttachmentObject(existing)
	next.State = o.State
	next.ReclaimOrigin = o.ReclaimOrigin
	next.StorageExpiresAt = o.StorageExpiresAt
	next.AttachmentDestroyAt = o.AttachmentDestroyAt
	next.UnreferencedExpiresAt = o.UnreferencedExpiresAt
	next.LifecycleVersion = o.LifecycleVersion
	next.UpdatedAt = o.UpdatedAt
	m.objects[o.ObjectID] = next
	return nil
}

func (m *AttachmentMemory) ListObjectsByState(ctx context.Context, state AttachmentState, limit int) ([]*AttachmentObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*AttachmentObject, 0, len(m.objects))
	for _, o := range m.objects {
		if o.State != state {
			continue
		}
		out = append(out, cloneAttachmentObject(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ObjectID < out[j].ObjectID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *AttachmentMemory) ListExpiredObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*AttachmentObject, 0)
	for _, o := range m.objects {
		if !acceptsExpiryScan(o.State) {
			continue
		}
		storageExpired := o.StorageExpiresAt > 0 && o.StorageExpiresAt <= nowMs
		unreferencedExpired := o.UnreferencedExpiresAt > 0 && o.UnreferencedExpiresAt <= nowMs
		if !storageExpired && !unreferencedExpired {
			continue
		}
		out = append(out, cloneAttachmentObject(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ObjectID < out[j].ObjectID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *AttachmentMemory) ListDestructionDueObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*AttachmentObject, 0)
	for _, o := range m.objects {
		if !acceptsDestructionScan(o.State) {
			continue
		}
		if o.AttachmentDestroyAt <= 0 || o.AttachmentDestroyAt > nowMs {
			continue
		}
		if o.ReclaimOrigin == AttachmentReclaimOriginDestruction {
			continue
		}
		out = append(out, cloneAttachmentObject(o))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ObjectID < out[j].ObjectID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *AttachmentMemory) CreateUploadSession(ctx context.Context, s *AttachmentUploadSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[s.UploadID]; ok {
		return ErrDuplicate
	}
	m.sessions[s.UploadID] = cloneUploadSession(s)
	return nil
}

func (m *AttachmentMemory) GetUploadSession(ctx context.Context, uploadID string) (*AttachmentUploadSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[uploadID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUploadSession(s), nil
}

func (m *AttachmentMemory) CompleteUploadSession(ctx context.Context, uploadID string, ciphertextLength, nowMs int64) (*AttachmentUploadSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[uploadID]
	if !ok {
		return nil, ErrNotFound
	}
	if s.State != AttachmentUploadStatePending {
		return nil, ErrUploadSessionClosed
	}
	next := cloneUploadSession(s)
	next.State = AttachmentUploadStateCompleted
	next.CiphertextLength = ciphertextLength
	next.UpdatedAt = nowMs
	m.sessions[uploadID] = next
	return cloneUploadSession(next), nil
}

func (m *AttachmentMemory) AbortUploadSession(ctx context.Context, uploadID string, nowMs int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[uploadID]
	if !ok {
		return ErrNotFound
	}
	if s.State == AttachmentUploadStateAborted {
		return nil
	}
	if s.State != AttachmentUploadStatePending {
		return ErrUploadSessionClosed
	}
	next := cloneUploadSession(s)
	next.State = AttachmentUploadStateAborted
	next.UpdatedAt = nowMs
	m.sessions[uploadID] = next
	return nil
}

func (m *AttachmentMemory) AddReference(ctx context.Context, r *AttachmentReference) (*AttachmentReference, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.ReferenceID != "" {
		return nil, ErrReferenceIDNotServerGenerated
	}
	if r.State != AttachmentReferenceStateUnspecified && r.State != AttachmentReferenceStateActive {
		return nil, ErrReferenceStateInvalid
	}
	o, ok := m.objects[r.ObjectID]
	if !ok {
		return nil, ErrNotFound
	}
	if !o.State.AcceptsReferences() {
		return nil, ErrReferenceRejected
	}
	if r.AttachmentID != "" && r.AttachmentID != o.AttachmentID {
		return nil, ErrReferenceIdentityMismatch
	}
	key := referenceKey(r)
	for _, existing := range m.refs[r.ObjectID] {
		if referenceKey(existing) == key {
			// A repeated submission returns the record that already exists. A
			// revoked or destroyed reference is never revived by a retry.
			return cloneReference(existing), nil
		}
	}
	id, err := newReferenceID()
	if err != nil {
		return nil, err
	}
	if m.referenceByIDLocked(id) != nil {
		return nil, ErrIdentifierCollision
	}
	stored := cloneReference(r)
	stored.ReferenceID = id
	stored.AttachmentID = o.AttachmentID
	stored.State = AttachmentReferenceStateActive
	if stored.UpdatedAt == 0 {
		stored.UpdatedAt = stored.CreatedAt
	}
	m.refs[r.ObjectID] = append(m.refs[r.ObjectID], stored)
	m.refCount[r.ObjectID]++
	return cloneReference(stored), nil
}

// referenceByIDLocked finds a reference by its server generated identifier.
// The caller holds the mutex.
func (m *AttachmentMemory) referenceByIDLocked(referenceID string) *AttachmentReference {
	if referenceID == "" {
		return nil
	}
	for _, list := range m.refs {
		for _, r := range list {
			if r.ReferenceID == referenceID {
				return r
			}
		}
	}
	return nil
}

func (m *AttachmentMemory) GetReference(ctx context.Context, referenceID string) (*AttachmentReference, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.referenceByIDLocked(referenceID)
	if r == nil {
		return nil, ErrNotFound
	}
	return cloneReference(r), nil
}

func (m *AttachmentMemory) RevokeReferenceAccess(
	ctx context.Context,
	referenceID, reason string,
	nowMs int64,
) (*AttachmentReference, error) {
	if !ValidReferenceReason(reason) {
		return nil, ErrReferenceStateInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.referenceByIDLocked(referenceID)
	if current == nil {
		return nil, ErrNotFound
	}
	// A destroyed reference stays destroyed, and an already revoked reference
	// keeps the reason it was revoked with: neither is rewritten by a retry.
	if current.State != AttachmentReferenceStateActive {
		return cloneReference(current), nil
	}
	next := cloneReference(current)
	next.State = AttachmentReferenceStateAccessRevoked
	next.RevokeReason = reason
	next.UpdatedAt = nowMs
	m.replaceReferenceLocked(next)
	return cloneReference(next), nil
}

func (m *AttachmentMemory) DestroyReference(
	ctx context.Context,
	referenceID string,
	nowMs int64,
) (*AttachmentReference, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.referenceByIDLocked(referenceID)
	if current == nil {
		return nil, ErrNotFound
	}
	// Destroying twice must not advance the version a second time: a device
	// that already applied the destruction must not be told to apply a newer
	// one.
	if current.State == AttachmentReferenceStateDestroyed {
		return cloneReference(current), nil
	}
	next := cloneReference(current)
	next.State = AttachmentReferenceStateDestroyed
	next.DestroyVersion = current.DestroyVersion + 1
	next.DestroyedAt = nowMs
	next.UpdatedAt = nowMs
	m.replaceReferenceLocked(next)
	return cloneReference(next), nil
}

// replaceReferenceLocked overwrites the stored record that carries the same
// server generated identifier. The caller holds the mutex.
func (m *AttachmentMemory) replaceReferenceLocked(next *AttachmentReference) {
	list := m.refs[next.ObjectID]
	for i, existing := range list {
		if existing.ReferenceID == next.ReferenceID {
			m.refs[next.ObjectID][i] = next
			return
		}
	}
}

func (m *AttachmentMemory) MigrateReferenceIdentity(ctx context.Context, limit int) (int, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	objects, references := 0, 0
	for _, o := range m.objects {
		if limit > 0 && objects >= limit {
			break
		}
		if o.AttachmentID != "" {
			continue
		}
		id, err := newAttachmentID()
		if err != nil {
			return objects, references, err
		}
		o.AttachmentID = id
		objects++
	}
	// A stable order keeps a bounded run reproducible.
	objectIDs := make([]string, 0, len(m.refs))
	for objectID := range m.refs {
		objectIDs = append(objectIDs, objectID)
	}
	sort.Strings(objectIDs)
	for _, objectID := range objectIDs {
		for _, r := range m.refs[objectID] {
			if limit > 0 && references >= limit {
				return objects, references, nil
			}
			if r.ReferenceID != "" {
				continue
			}
			o, ok := m.objects[r.ObjectID]
			if !ok {
				return objects, references, ErrNotFound
			}
			if o.AttachmentID == "" {
				return objects, references, ErrMigrationObjectNotMigrated
			}
			id, err := newReferenceID()
			if err != nil {
				return objects, references, err
			}
			if m.referenceByIDLocked(id) != nil {
				return objects, references, ErrIdentifierCollision
			}
			// The state is deliberately left untouched: a migrated row still
			// blocks a reclamation and still grants no access.
			r.ReferenceID = id
			r.AttachmentID = o.AttachmentID
			references++
		}
	}
	return objects, references, nil
}

func (m *AttachmentMemory) RemoveReference(ctx context.Context, r *AttachmentReference) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := referenceKey(r)
	list := m.refs[r.ObjectID]
	for i, existing := range list {
		if referenceKey(existing) != key {
			continue
		}
		m.refs[r.ObjectID] = append(list[:i:i], list[i+1:]...)
		m.refCount[r.ObjectID]--
		if m.refCount[r.ObjectID] < 0 {
			m.refCount[r.ObjectID] = 0
		}
		return nil
	}
	return nil
}

func (m *AttachmentMemory) ListReferences(ctx context.Context, objectID string) ([]*AttachmentReference, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.refs[objectID]
	out := make([]*AttachmentReference, 0, len(list))
	for _, r := range list {
		out = append(out, cloneReference(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return referenceKey(out[i]) < referenceKey(out[j])
	})
	return out, nil
}

func (m *AttachmentMemory) CountReferences(ctx context.Context, objectID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refCount[objectID], nil
}

// RecountReferences repairs the advisory counter from the authoritative set.
func (m *AttachmentMemory) RecountReferences(ctx context.Context, objectID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := int64(len(m.refs[objectID]))
	m.refCount[objectID] = n
	return n, nil
}

func (m *AttachmentMemory) CreateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) (*AttachmentDeleteTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existingID, ok := m.taskKeys[t.IdempotencyKey]; ok {
		return cloneDeleteTask(m.tasks[existingID]), nil
	}
	if _, ok := m.tasks[t.TaskID]; ok {
		return nil, ErrDuplicate
	}
	m.tasks[t.TaskID] = cloneDeleteTask(t)
	m.taskKeys[t.IdempotencyKey] = t.TaskID
	return cloneDeleteTask(t), nil
}

func (m *AttachmentMemory) GetDeleteTask(ctx context.Context, taskID string) (*AttachmentDeleteTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[taskID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneDeleteTask(t), nil
}

func (m *AttachmentMemory) ListDueDeleteTasks(ctx context.Context, nowMs int64, limit int) ([]*AttachmentDeleteTask, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*AttachmentDeleteTask, 0)
	for _, t := range m.tasks {
		if t.DeadLetter {
			continue
		}
		if t.State != AttachmentDeleteStatePending && t.State != AttachmentDeleteStateFailed {
			continue
		}
		if t.NextRunAt > nowMs {
			continue
		}
		out = append(out, cloneDeleteTask(t))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NextRunAt != out[j].NextRunAt {
			return out[i].NextRunAt < out[j].NextRunAt
		}
		return out[i].TaskID < out[j].TaskID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *AttachmentMemory) UpdateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[t.TaskID]; !ok {
		return ErrNotFound
	}
	m.tasks[t.TaskID] = cloneDeleteTask(t)
	return nil
}

func (m *AttachmentMemory) AppendLifecycleEvent(ctx context.Context, e *AttachmentLifecycleEvent) (*AttachmentLifecycleEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lifecycleSeq++
	next := cloneLifecycleEvent(e)
	next.LifecycleVersion = m.lifecycleSeq
	m.events = append(m.events, next)
	return cloneLifecycleEvent(next), nil
}

func (m *AttachmentMemory) ListLifecycleEvents(ctx context.Context, sinceVersion int64, limit int) ([]*AttachmentLifecycleEvent, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*AttachmentLifecycleEvent, 0)
	for _, e := range m.events {
		if e.LifecycleVersion <= sinceVersion {
			continue
		}
		out = append(out, cloneLifecycleEvent(e))
	}
	hasMore := false
	if limit > 0 && len(out) > limit {
		out = out[:limit]
		hasMore = true
	}
	return out, hasMore, nil
}

func (m *AttachmentMemory) OldestLifecycleVersion(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) == 0 {
		return 0, nil
	}
	return m.events[0].LifecycleVersion, nil
}

func (m *AttachmentMemory) AddUsage(ctx context.Context, u *AttachmentUsage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := usageKey(u.Scope, u.Day)
	existing, ok := m.usage[key]
	if !ok {
		m.usage[key] = cloneUsage(u)
		return nil
	}
	existing.AddedBytes += u.AddedBytes
	existing.ReleasedBytes += u.ReleasedBytes
	existing.ObjectCount += u.ObjectCount
	existing.OrphanedObjects += u.OrphanedObjects
	existing.OrphanedBytes += u.OrphanedBytes
	existing.PendingUploads += u.PendingUploads
	existing.HistoricalVersionBytes += u.HistoricalVersionBytes
	return nil
}

func (m *AttachmentMemory) GetUsage(ctx context.Context, scope, day string) (*AttachmentUsage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usage[usageKey(scope, day)]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUsage(u), nil
}

func (m *AttachmentMemory) Close(ctx context.Context) error { return nil }
