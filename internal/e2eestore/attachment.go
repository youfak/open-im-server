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
)

// Attachment-specific errors. They are deliberately distinct from the device
// errors of this package, because a caller must never confuse "this reference
// belongs to somebody else" with "this record does not exist".
var (
	// ErrObjectOwnedByAnotherAccount means the object reference already exists
	// and belongs to a different account. A client must never be able to
	// reference an object another user uploaded (AGENTS.md section 16.3).
	ErrObjectOwnedByAnotherAccount = errors.New("e2eestore: attachment object belongs to another account")
	// ErrReferenceRejected means a new reference was refused because the object
	// is already being deleted. Once access is revoked no new reference may be
	// created, otherwise a delete could be undone by a racing forward.
	ErrReferenceRejected = errors.New("e2eestore: attachment no longer accepts references")
	// ErrUploadSessionClosed means the upload session was already completed or
	// aborted. A closed session is never reopened.
	ErrUploadSessionClosed = errors.New("e2eestore: upload session is closed")
)

// AttachmentState is the server-side lifecycle state of one object.
//
// These values are server-internal. They are NOT the protocol enum
// openim.attachment.AttachmentRemoteAvailability: a client only ever sees the
// four-value projection, and the mapping belongs to the lifecycle manager
// (T10.3). Nothing here may be exposed to a client as-is.
type AttachmentState int32

const (
	AttachmentStateUnspecified      AttachmentState = 0
	AttachmentStatePendingUpload    AttachmentState = 1
	AttachmentStateUploading        AttachmentState = 2
	AttachmentStateUploaded         AttachmentState = 3
	AttachmentStateBound            AttachmentState = 4
	AttachmentStateActive           AttachmentState = 5
	AttachmentStateExpired          AttachmentState = 6
	AttachmentStateDeletePending    AttachmentState = 7
	AttachmentStateDeleting         AttachmentState = 8
	AttachmentStateDeleted          AttachmentState = 9
	AttachmentStateDeleteFailed     AttachmentState = 10
	AttachmentStateOrphaned         AttachmentState = 11
	AttachmentStateRetentionBlocked AttachmentState = 12
)

// AcceptsReferences reports whether a new reference may still be created for
// an object in this state. Every state from DELETE_PENDING onwards refuses,
// and so does an unspecified state: an object whose state is unknown must not
// silently gain references.
func (s AttachmentState) AcceptsReferences() bool {
	switch s {
	case AttachmentStatePendingUpload, AttachmentStateUploading,
		AttachmentStateUploaded, AttachmentStateBound,
		AttachmentStateActive, AttachmentStateExpired,
		AttachmentStateOrphaned:
		return true
	default:
		return false
	}
}

// AttachmentReclaimOrigin records WHY access to an object was revoked or why a
// deletion was blocked.
//
// It has to survive a restart, because the client projection depends on it
// (docs/protocol/attachment-lifecycle.md section 5):
//
//   - a storage expiry reclaims only the REMOTE copy: the chat message stays, an
//     already downloaded local copy stays, and no local destruction is
//     triggered. Every state of that reclamation must therefore still project to
//     EXPIRED, including DELETE_PENDING, DELETING, DELETE_FAILED and DELETED;
//   - a destruction request (a revoke, a both-side deletion, a message expiry, a
//     burn-after-reading, a consumed one-time media, an explicit attachment
//     destruction deadline) must project to PENDING_DELETION and finally to
//     DESTROYED, so a client destroys its controlled local copy.
//
// An unknown origin must never be read as "the remote copy may still be
// downloaded".
type AttachmentReclaimOrigin int32

const (
	AttachmentReclaimOriginUnspecified   AttachmentReclaimOrigin = 0
	AttachmentReclaimOriginStorageExpiry AttachmentReclaimOrigin = 1
	AttachmentReclaimOriginDestruction   AttachmentReclaimOrigin = 2
)

// AttachmentObject is one encrypted attachment object in object storage.
//
// It records what the server needs in order to authorize a download and to
// reclaim the object later, and nothing else. It deliberately has no field
// for an attachment key, an original file name, an original MIME type, a
// plaintext hash or any media property: those stay inside the end-to-end
// encrypted body (AGENTS.md section 16.2, ADR 0009 section 2.2).
type AttachmentObject struct {
	// ObjectID is random and unpredictable. It must never be derived from the
	// file name, the plaintext, a plaintext hash, the size, the MIME type or
	// any other property of the attachment.
	ObjectID string

	OwnerUserID   string
	OwnerDeviceID string

	// Storage location, recorded exactly as stored. A provider or bucket switch
	// must not make historical objects impossible to clean up, so the provider,
	// the bucket, the object key and the version are all kept.
	Provider  string
	Bucket    string
	ObjectKey string
	// VersionID is empty when the provider does not version objects. When the
	// provider does version them, a plain delete must not be mistaken for a
	// complete physical deletion.
	VersionID string

	ContainerVersion int32
	CiphertextLength int64
	ChunkSize        uint32
	Role             int32
	// DerivedFromObjectID links a thumbnail, a cover or a waveform to its
	// original, so garbage collection can reclaim them as a group.
	DerivedFromObjectID string

	State AttachmentState
	// ReclaimOrigin is meaningful in every state of a reclamation
	// (DELETE_PENDING, DELETING, DELETE_FAILED, DELETED) and in
	// RETENTION_BLOCKED. It is part of the mutable set, so the reason access
	// was revoked is still known after a restart.
	ReclaimOrigin AttachmentReclaimOrigin
	// StorageExpiresAt is the end of the SERVER STORAGE lifetime. After it the
	// remote object is reclaimed and no new download is granted, while the chat
	// message and an already downloaded local copy stay.
	StorageExpiresAt int64
	// AttachmentDestroyAt is the ALL-DEVICE DESTRUCTION deadline. Zero means
	// there is no attachment-level deadline.
	AttachmentDestroyAt int64
	// UnreferencedExpiresAt reclaims an uploaded object no message ever
	// referenced.
	UnreferencedExpiresAt int64

	// LifecycleVersion is monotonic per object. A write carrying a lower
	// version must be refused.
	LifecycleVersion int64
	CreatedAt        int64
	UpdatedAt        int64
}

// AttachmentUploadState is the state of one upload session.
type AttachmentUploadState int32

const (
	AttachmentUploadStateUnspecified AttachmentUploadState = 0
	AttachmentUploadStatePending     AttachmentUploadState = 1
	AttachmentUploadStateCompleted   AttachmentUploadState = 2
	AttachmentUploadStateAborted     AttachmentUploadState = 3
)

// AttachmentUploadSession is one multipart upload session.
//
// It carries no file name, no content type and no plaintext hash. The server
// clamps the requested lifetime and stores the authoritative value.
type AttachmentUploadSession struct {
	UploadID      string
	ObjectID      string
	OwnerUserID   string
	OwnerDeviceID string

	PartSize int64
	MaxParts int32

	// StoragePolicy mirrors openim.attachment.AttachmentStoragePolicy.
	StoragePolicy int32
	// RequestedStorageTTLSeconds is what the client asked for. It is kept for
	// audit only; StorageExpiresAt is the authoritative clamped value.
	RequestedStorageTTLSeconds int64
	StorageExpiresAt           int64
	ExpiresAt                  int64

	State AttachmentUploadState
	// CiphertextLength is only known once the upload completes.
	CiphertextLength int64

	// ProviderUploadID is the upload identifier of the object storage. An abort
	// has to name it, and it must survive a restart, so it is persisted here
	// instead of being encoded into an opaque identifier.
	ProviderUploadID string
	// ChecksumAlgorithm and CiphertextChecksum are the transport check the
	// client declared at initiation. They are compared at completion and are
	// NEVER used for deduplication: deduplicating on a hash would expose that
	// two users hold the same file.
	ChecksumAlgorithm  string
	CiphertextChecksum []byte

	CreatedAt int64
	UpdatedAt int64
}

// AttachmentReferenceKind separates the kinds of reference that must never be
// collapsed into a single counter (AGENTS.md section 16.3).
type AttachmentReferenceKind int32

const (
	AttachmentReferenceUnspecified    AttachmentReferenceKind = 0
	AttachmentReferenceMessage        AttachmentReferenceKind = 1
	AttachmentReferenceConversation   AttachmentReferenceKind = 2
	AttachmentReferenceUserVisibility AttachmentReferenceKind = 3
	AttachmentReferenceForward        AttachmentReferenceKind = 4
	AttachmentReferenceFavorite       AttachmentReferenceKind = 5
	AttachmentReferenceDerived        AttachmentReferenceKind = 6
	AttachmentReferenceArchive        AttachmentReferenceKind = 7
)

// AttachmentReference is one reference to an object.
//
// HolderID makes two references of the same kind distinguishable, so a
// forward, a favourite and an archive entry do not overwrite each other.
type AttachmentReference struct {
	ObjectID string
	Kind     AttachmentReferenceKind

	ConversationID string
	Seq            int64
	UserID         string
	HolderID       string

	CreatedAt int64
}

// AttachmentDeleteTarget says what a delete task must physically remove.
type AttachmentDeleteTarget int32

const (
	AttachmentDeleteTargetUnspecified AttachmentDeleteTarget = 0
	AttachmentDeleteTargetObject      AttachmentDeleteTarget = 1
	AttachmentDeleteTargetVersion     AttachmentDeleteTarget = 2
	AttachmentDeleteTargetMultipart   AttachmentDeleteTarget = 3
)

// AttachmentDeleteState is the state of one persisted delete task.
type AttachmentDeleteState int32

const (
	AttachmentDeleteStateUnspecified AttachmentDeleteState = 0
	AttachmentDeleteStatePending     AttachmentDeleteState = 1
	AttachmentDeleteStateRunning     AttachmentDeleteState = 2
	AttachmentDeleteStateDone        AttachmentDeleteState = 3
	AttachmentDeleteStateFailed      AttachmentDeleteState = 4
)

// AttachmentDeleteTask is one persisted physical deletion.
//
// It must survive a restart: recovery may not depend on an in-memory timer.
type AttachmentDeleteTask struct {
	TaskID   string
	ObjectID string
	// IdempotencyKey makes a repeated delete request return the task that
	// already exists instead of creating a second physical deletion.
	IdempotencyKey string

	Target          AttachmentDeleteTarget
	TargetVersionID string
	TargetUploadID  string

	State      AttachmentDeleteState
	Attempts   int32
	NextRunAt  int64
	LastError  string
	DeadLetter bool

	CreatedAt int64
	UpdatedAt int64
}

// AttachmentLifecycleEvent is one lifecycle event of an object.
//
// It mirrors openim.attachment.AttachmentLifecycleEvent. It carries no key,
// no file name and no media property.
type AttachmentLifecycleEvent struct {
	ObjectID string
	// Kind mirrors openim.attachment.AttachmentLifecycleEventKind.
	Kind int32
	// OccurredAt is server time in unix milliseconds.
	OccurredAt int64
	// LifecycleVersion is assigned by the store from a single monotonic
	// sequence, so a device can apply events in order and can never apply an
	// older version over a newer one.
	LifecycleVersion int64
	ConversationID   string
	Seq              int64
}

// AttachmentUsage is one capacity counter bucket.
//
// It has no file-type dimension on purpose: classifying E2EE attachments by
// their real type would leak that type to the server and to the operator
// (AGENTS.md section 16.8).
type AttachmentUsage struct {
	// Scope is "user:<id>", "group:<id>" or "total".
	Scope string
	// Day is "YYYY-MM-DD" in server time.
	Day string

	AddedBytes    int64
	ReleasedBytes int64
	ObjectCount   int64

	OrphanedObjects int64
	OrphanedBytes   int64

	PendingUploads int64

	HistoricalVersionBytes int64
}

// AttachmentStore is the persistence surface of the attachment lifecycle.
//
// Every rule below is a requirement on every implementation.
type AttachmentStore interface {
	// CreateObject stores a new object record.
	//
	// It must return ErrDuplicate when the objectID already exists for the
	// same owner, and ErrObjectOwnedByAnotherAccount when it belongs to a
	// different account. A client must never be able to reference an object
	// another user uploaded.
	CreateObject(ctx context.Context, o *AttachmentObject) error

	// GetObject returns one object, or ErrNotFound.
	GetObject(ctx context.Context, objectID string) (*AttachmentObject, error)

	// UpdateObjectState replaces the mutable part of an object record.
	//
	// It must refuse the write with ErrConflict when o.LifecycleVersion is not
	// strictly greater than the stored one, so a stale snapshot restored from a
	// backup can never roll an object back into a downloadable state. Whether a
	// particular state transition is legal is decided by the lifecycle manager,
	// not by the store. The reclaim origin is part of the mutable set, so the
	// reason access was revoked survives a restart.
	UpdateObjectState(ctx context.Context, o *AttachmentObject) error

	// ListObjectsByState returns objects in one state, oldest first.
	ListObjectsByState(ctx context.Context, state AttachmentState, limit int) ([]*AttachmentObject, error)

	// ListExpiredObjects returns objects whose SERVER STORAGE lifetime or whose
	// UNREFERENCED lifetime ended at or before nowMs and whose state still
	// accepts a scan. It exists so the collector never has to trust a database
	// TTL or an object-storage lifecycle rule.
	ListExpiredObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error)

	// ListDestructionDueObjects returns objects whose ALL-DEVICE DESTRUCTION
	// deadline ended at or before nowMs and whose destruction has not been
	// announced yet.
	//
	// It covers every reviewed state on purpose, including DELETED: a
	// destruction deadline that ends after a storage expiry already reclaimed
	// and verified the remote copy must still be announced, so a client
	// destroys the copy it already downloaded. An object whose origin is
	// already a destruction has been announced and is not returned again.
	ListDestructionDueObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error)

	// CreateUploadSession stores a new upload session. The upload ID must be
	// unique.
	CreateUploadSession(ctx context.Context, s *AttachmentUploadSession) error

	// GetUploadSession returns one session, or ErrNotFound.
	GetUploadSession(ctx context.Context, uploadID string) (*AttachmentUploadSession, error)

	// CompleteUploadSession marks a session completed and records the
	// ciphertext length that was actually stored.
	//
	// It must return ErrUploadSessionClosed when the session was already
	// completed or aborted, and ErrNotFound when it does not exist.
	CompleteUploadSession(ctx context.Context, uploadID string, ciphertextLength, nowMs int64) (*AttachmentUploadSession, error)

	// AbortUploadSession marks a session aborted. It is idempotent: aborting an
	// already aborted session succeeds.
	AbortUploadSession(ctx context.Context, uploadID string, nowMs int64) error

	// AddReference stores one reference.
	//
	// It must be idempotent for the same reference identity, and it must return
	// ErrReferenceRejected when the object no longer accepts references.
	AddReference(ctx context.Context, r *AttachmentReference) error

	// RemoveReference removes one reference. Removing a reference that does not
	// exist succeeds, so a retried delete is not an error.
	RemoveReference(ctx context.Context, r *AttachmentReference) error

	// ListReferences returns every reference of one object. This is the
	// AUTHORITATIVE query: a deletion must re-check it instead of trusting a
	// counter.
	ListReferences(ctx context.Context, objectID string) ([]*AttachmentReference, error)

	// CountReferences returns how many references exist. It is advisory only.
	// A counter can drift, so it must never be the sole basis for a deletion.
	CountReferences(ctx context.Context, objectID string) (int64, error)

	// RecountReferences recomputes the advisory counter from the authoritative
	// reference set of the object and returns the authoritative count.
	//
	// It exists so a drifted counter can be repaired without a caller ever
	// supplying a number: the store counts its own authoritative set. A
	// reconciliation still has to compare CountReferences with ListReferences
	// to detect the drift in the first place.
	RecountReferences(ctx context.Context, objectID string) (int64, error)

	// CreateDeleteTask persists a physical deletion.
	//
	// It must be idempotent on IdempotencyKey: a repeated request returns the
	// task that already exists and must never create a second deletion.
	CreateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) (*AttachmentDeleteTask, error)

	// GetDeleteTask returns one task, or ErrNotFound.
	GetDeleteTask(ctx context.Context, taskID string) (*AttachmentDeleteTask, error)

	// ListDueDeleteTasks returns tasks that may run at nowMs: pending or failed,
	// not dead-lettered, and due. It is what makes recovery after a restart
	// possible.
	ListDueDeleteTasks(ctx context.Context, nowMs int64, limit int) ([]*AttachmentDeleteTask, error)

	// UpdateDeleteTask replaces a task record, including the attempt count, the
	// next run time, the last error and the dead-letter flag.
	UpdateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) error

	// AppendLifecycleEvent stores one event and assigns its version from the
	// single monotonic sequence.
	//
	// The returned event carries the assigned LifecycleVersion. Two concurrent
	// callers must never receive the same version.
	AppendLifecycleEvent(ctx context.Context, e *AttachmentLifecycleEvent) (*AttachmentLifecycleEvent, error)

	// ListLifecycleEvents returns events above sinceVersion, oldest first.
	// hasMore reports whether more events exist beyond the returned page.
	ListLifecycleEvents(ctx context.Context, sinceVersion int64, limit int) ([]*AttachmentLifecycleEvent, bool, error)

	// OldestLifecycleVersion returns the lowest version still retained, or 0
	// when nothing is retained. A caller whose cursor is below it must take a
	// full snapshot instead of replaying an old cursor.
	OldestLifecycleVersion(ctx context.Context) (int64, error)

	// AddUsage accumulates one usage delta into its scope and day bucket.
	AddUsage(ctx context.Context, u *AttachmentUsage) error

	// GetUsage returns one bucket, or ErrNotFound.
	GetUsage(ctx context.Context, scope, day string) (*AttachmentUsage, error)

	// Close releases the resources of the store.
	Close(ctx context.Context) error
}
