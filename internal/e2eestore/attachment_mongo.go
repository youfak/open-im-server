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

	"github.com/openimsdk/tools/db/mongoutil"
	"github.com/openimsdk/tools/errs"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Collection names of the attachment lifecycle surface. These collections hold
// ciphertext object locations, references, delete tasks, lifecycle events and
// capacity counters only. No attachment key, original file name, original MIME
// type, plaintext hash or media property is stored here.
const (
	attachmentObjectCollectionName         = "e2ee_attachment_object"
	attachmentSessionCollectionName        = "e2ee_attachment_upload_session"
	attachmentReferenceCollectionName      = "e2ee_attachment_reference"
	attachmentDeleteTaskCollectionName     = "e2ee_attachment_delete_task"
	attachmentLifecycleEventCollectionName = "e2ee_attachment_lifecycle_event"
	attachmentUsageCollectionName          = "e2ee_attachment_usage"
	attachmentSequenceCollectionName       = "e2ee_attachment_sequence"

	attachmentLifecycleSequenceID = "lifecycle"
)

type attachmentObjectDoc struct {
	ObjectID string `bson:"object_id"`
	// AttachmentID is omitted while absent, so a record written before
	// identifiers existed does not pretend to carry one.
	AttachmentID          string                  `bson:"attachment_id,omitempty"`
	OwnerUserID           string                  `bson:"owner_user_id"`
	OwnerDeviceID         string                  `bson:"owner_device_id"`
	Provider              string                  `bson:"provider"`
	Bucket                string                  `bson:"bucket"`
	ObjectKey             string                  `bson:"object_key"`
	VersionID             string                  `bson:"version_id"`
	ContainerVersion      int32                   `bson:"container_version"`
	CiphertextLength      int64                   `bson:"ciphertext_length"`
	ChunkSize             uint32                  `bson:"chunk_size"`
	Role                  int32                   `bson:"role"`
	DerivedFromObjectID   string                  `bson:"derived_from_object_id"`
	State                 AttachmentState         `bson:"state"`
	ReclaimOrigin         AttachmentReclaimOrigin `bson:"reclaim_origin"`
	StorageExpiresAt      int64                   `bson:"storage_expires_at"`
	AttachmentDestroyAt   int64                   `bson:"attachment_destroy_at"`
	UnreferencedExpiresAt int64                   `bson:"unreferenced_expires_at"`
	LifecycleVersion      int64                   `bson:"lifecycle_version"`
	CreatedAt             int64                   `bson:"created_at"`
	UpdatedAt             int64                   `bson:"updated_at"`
}

type attachmentSessionDoc struct {
	UploadID                   string                `bson:"upload_id"`
	ObjectID                   string                `bson:"object_id"`
	OwnerUserID                string                `bson:"owner_user_id"`
	OwnerDeviceID              string                `bson:"owner_device_id"`
	PartSize                   int64                 `bson:"part_size"`
	MaxParts                   int32                 `bson:"max_parts"`
	StoragePolicy              int32                 `bson:"storage_policy"`
	RequestedStorageTTLSeconds int64                 `bson:"requested_storage_ttl_seconds"`
	StorageExpiresAt           int64                 `bson:"storage_expires_at"`
	ExpiresAt                  int64                 `bson:"expires_at"`
	State                      AttachmentUploadState `bson:"state"`
	CiphertextLength           int64                 `bson:"ciphertext_length"`
	// ProviderUploadID is the upload identifier of the object storage. It is
	// what an abort has to name, and it must survive a restart.
	ProviderUploadID string `bson:"provider_upload_id"`
	// ChecksumAlgorithm and CiphertextChecksum are the transport check the
	// client declared. They are never used for deduplication.
	ChecksumAlgorithm  string `bson:"checksum_algorithm"`
	CiphertextChecksum []byte `bson:"ciphertext_checksum"`
	CreatedAt          int64  `bson:"created_at"`
	UpdatedAt          int64  `bson:"updated_at"`
}

type attachmentReferenceDoc struct {
	ObjectID string                  `bson:"object_id"`
	Kind     AttachmentReferenceKind `bson:"kind"`
	// The server generated identifiers are omitted while absent, so the sparse
	// unique index on reference_id never sees an empty value and the rows
	// written before identifiers existed cannot collide with one another.
	ReferenceID    string                   `bson:"reference_id,omitempty"`
	AttachmentID   string                   `bson:"attachment_id,omitempty"`
	ClientMsgID    string                   `bson:"client_msg_id,omitempty"`
	ConversationID string                   `bson:"conversation_id"`
	Seq            int64                    `bson:"seq"`
	UserID         string                   `bson:"user_id"`
	HolderID       string                   `bson:"holder_id"`
	State          AttachmentReferenceState `bson:"state"`
	ExpiresAt      int64                    `bson:"expires_at"`
	DestroyVersion int64                    `bson:"destroy_version"`
	DestroyedAt    int64                    `bson:"destroyed_at"`
	RevokeReason   string                   `bson:"revoke_reason,omitempty"`
	CreatedAt      int64                    `bson:"created_at"`
	UpdatedAt      int64                    `bson:"updated_at"`
}

type attachmentDeleteTaskDoc struct {
	TaskID          string                 `bson:"task_id"`
	ObjectID        string                 `bson:"object_id"`
	IdempotencyKey  string                 `bson:"idempotency_key"`
	Target          AttachmentDeleteTarget `bson:"target"`
	TargetVersionID string                 `bson:"target_version_id"`
	TargetUploadID  string                 `bson:"target_upload_id"`
	State           AttachmentDeleteState  `bson:"state"`
	Attempts        int32                  `bson:"attempts"`
	NextRunAt       int64                  `bson:"next_run_at"`
	LastError       string                 `bson:"last_error"`
	DeadLetter      bool                   `bson:"dead_letter"`
	CreatedAt       int64                  `bson:"created_at"`
	UpdatedAt       int64                  `bson:"updated_at"`
}

type attachmentLifecycleEventDoc struct {
	ObjectID         string `bson:"object_id"`
	Kind             int32  `bson:"kind"`
	OccurredAt       int64  `bson:"occurred_at"`
	LifecycleVersion int64  `bson:"lifecycle_version"`
	ConversationID   string `bson:"conversation_id"`
	Seq              int64  `bson:"seq"`
	// The reference level fields are omitted while absent: an absent field and
	// a zero value must never be confused.
	ReferenceID      string `bson:"reference_id,omitempty"`
	AttachmentID     string `bson:"attachment_id,omitempty"`
	ClientMsgID      string `bson:"client_msg_id,omitempty"`
	StorageExpiresAt uint64 `bson:"storage_expires_at,omitempty"`
	DestroyVersion   uint64 `bson:"destroy_version,omitempty"`
	Reason           string `bson:"reason,omitempty"`
	RequestID        string `bson:"request_id,omitempty"`
}

type attachmentUsageDoc struct {
	Scope                  string `bson:"scope"`
	Day                    string `bson:"day"`
	AddedBytes             int64  `bson:"added_bytes"`
	ReleasedBytes          int64  `bson:"released_bytes"`
	ObjectCount            int64  `bson:"object_count"`
	OrphanedObjects        int64  `bson:"orphaned_objects"`
	OrphanedBytes          int64  `bson:"orphaned_bytes"`
	PendingUploads         int64  `bson:"pending_uploads"`
	HistoricalVersionBytes int64  `bson:"historical_version_bytes"`
}

type attachmentSequenceDoc struct {
	ID  string `bson:"_id"`
	Seq int64  `bson:"seq"`
}

// AttachmentMongo is the MongoDB implementation of AttachmentStore.
//
// Single-document guarantees are enforced by database primitives (unique
// index or conditional atomic update) rather than by a read followed by a
// write, so concurrent server instances cannot both win a one-shot decision.
//
// The store deliberately does NOT promise atomicity across collections. In
// particular AddReference checks the object state and then inserts, so a
// reference can be created concurrently with a transition into
// DELETE_PENDING. That is acceptable only because a deletion must re-check
// ListReferences authoritatively before it deletes anything (ADR 0009 section
// 2.15): the authoritative query, not a counter and not this check, is what
// makes a deletion safe.
type AttachmentMongo struct {
	objects    *mongo.Collection
	sessions   *mongo.Collection
	references *mongo.Collection
	tasks      *mongo.Collection
	events     *mongo.Collection
	usage      *mongo.Collection
	sequences  *mongo.Collection
}

var _ AttachmentStore = (*AttachmentMongo)(nil)

// NewAttachmentMongo returns a Mongo attachment store and creates the indexes
// the atomic guarantees depend on.
func NewAttachmentMongo(db *mongo.Database) (*AttachmentMongo, error) {
	if db == nil {
		return nil, errs.New("e2eestore: nil mongo database")
	}
	m := &AttachmentMongo{
		objects:    db.Collection(attachmentObjectCollectionName),
		sessions:   db.Collection(attachmentSessionCollectionName),
		references: db.Collection(attachmentReferenceCollectionName),
		tasks:      db.Collection(attachmentDeleteTaskCollectionName),
		events:     db.Collection(attachmentLifecycleEventCollectionName),
		usage:      db.Collection(attachmentUsageCollectionName),
		sequences:  db.Collection(attachmentSequenceCollectionName),
	}
	ctx := context.Background()
	if err := createIndexes(ctx, m.objects,
		// An object reference is unique across the whole deployment, so a
		// client can never bind a reference another account already owns.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "object_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		// Serves the per-state listing.
		mongo.IndexModel{
			Keys: bson.D{{Key: "state", Value: 1}, {Key: "created_at", Value: 1}, {Key: "object_id", Value: 1}},
		},
		// Serves the expiry scan. Both lifetimes are indexed so the collector
		// never depends on a database TTL.
		mongo.IndexModel{
			Keys: bson.D{{Key: "state", Value: 1}, {Key: "storage_expires_at", Value: 1}},
		},
		mongo.IndexModel{
			Keys: bson.D{{Key: "state", Value: 1}, {Key: "unreferenced_expires_at", Value: 1}},
		},
		// Serves the destruction-deadline scan, so an all-device destruction
		// never depends on a database TTL either.
		mongo.IndexModel{
			Keys: bson.D{{Key: "state", Value: 1}, {Key: "attachment_destroy_at", Value: 1}},
		},
		// Serves the attachment_id lookup and the migration pass. It must NOT
		// be unique: once a derived object has an upload path of its own
		// (KI-94), an original and its derived objects share one attachmentID.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "attachment_id", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.sessions, mongo.IndexModel{
		Keys:    bson.D{{Key: "upload_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.references,
		// One reference identity exists at most once, which makes AddReference
		// idempotent without a read-then-write race.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "object_id", Value: 1},
				{Key: "kind", Value: 1},
				{Key: "conversation_id", Value: 1},
				{Key: "seq", Value: 1},
				{Key: "user_id", Value: 1},
				{Key: "holder_id", Value: 1},
			},
			Options: options.Index().SetUnique(true),
		},
		// One server generated reference identifier exists at most once. It is
		// sparse on purpose: the rows written before identifiers existed carry
		// no value and must not collide with one another.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "reference_id", Value: 1}},
			Options: options.Index().SetUnique(true).SetSparse(true),
		},
		// Serves the reference level state queries of one object.
		mongo.IndexModel{
			Keys: bson.D{{Key: "object_id", Value: 1}, {Key: "state", Value: 1}},
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.tasks,
		mongo.IndexModel{
			Keys:    bson.D{{Key: "task_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		// A repeated delete request must return the task that already exists
		// instead of creating a second physical deletion.
		mongo.IndexModel{
			Keys:    bson.D{{Key: "idempotency_key", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		// Serves the due-task listing, which is what makes recovery after a
		// restart possible.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "state", Value: 1},
				{Key: "dead_letter", Value: 1},
				{Key: "next_run_at", Value: 1},
				{Key: "task_id", Value: 1},
			},
		},
	); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.events, mongo.IndexModel{
		// The version comes from a single monotonic sequence, so a device can
		// apply events in order and can never apply an older one over a newer.
		Keys:    bson.D{{Key: "lifecycle_version", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	if err := createIndexes(ctx, m.usage, mongo.IndexModel{
		Keys:    bson.D{{Key: "scope", Value: 1}, {Key: "day", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	return m, nil
}

func attachmentObjectToDoc(o *AttachmentObject) attachmentObjectDoc {
	return attachmentObjectDoc{
		ObjectID:              o.ObjectID,
		AttachmentID:          o.AttachmentID,
		OwnerUserID:           o.OwnerUserID,
		OwnerDeviceID:         o.OwnerDeviceID,
		Provider:              o.Provider,
		Bucket:                o.Bucket,
		ObjectKey:             o.ObjectKey,
		VersionID:             o.VersionID,
		ContainerVersion:      o.ContainerVersion,
		CiphertextLength:      o.CiphertextLength,
		ChunkSize:             o.ChunkSize,
		Role:                  o.Role,
		DerivedFromObjectID:   o.DerivedFromObjectID,
		State:                 o.State,
		ReclaimOrigin:         o.ReclaimOrigin,
		StorageExpiresAt:      o.StorageExpiresAt,
		AttachmentDestroyAt:   o.AttachmentDestroyAt,
		UnreferencedExpiresAt: o.UnreferencedExpiresAt,
		LifecycleVersion:      o.LifecycleVersion,
		CreatedAt:             o.CreatedAt,
		UpdatedAt:             o.UpdatedAt,
	}
}

func docToAttachmentObject(d *attachmentObjectDoc) *AttachmentObject {
	return &AttachmentObject{
		ObjectID:              d.ObjectID,
		AttachmentID:          d.AttachmentID,
		OwnerUserID:           d.OwnerUserID,
		OwnerDeviceID:         d.OwnerDeviceID,
		Provider:              d.Provider,
		Bucket:                d.Bucket,
		ObjectKey:             d.ObjectKey,
		VersionID:             d.VersionID,
		ContainerVersion:      d.ContainerVersion,
		CiphertextLength:      d.CiphertextLength,
		ChunkSize:             d.ChunkSize,
		Role:                  d.Role,
		DerivedFromObjectID:   d.DerivedFromObjectID,
		State:                 d.State,
		ReclaimOrigin:         d.ReclaimOrigin,
		StorageExpiresAt:      d.StorageExpiresAt,
		AttachmentDestroyAt:   d.AttachmentDestroyAt,
		UnreferencedExpiresAt: d.UnreferencedExpiresAt,
		LifecycleVersion:      d.LifecycleVersion,
		CreatedAt:             d.CreatedAt,
		UpdatedAt:             d.UpdatedAt,
	}
}

func attachmentSessionToDoc(s *AttachmentUploadSession) attachmentSessionDoc {
	return attachmentSessionDoc{
		UploadID:                   s.UploadID,
		ObjectID:                   s.ObjectID,
		OwnerUserID:                s.OwnerUserID,
		OwnerDeviceID:              s.OwnerDeviceID,
		PartSize:                   s.PartSize,
		MaxParts:                   s.MaxParts,
		StoragePolicy:              s.StoragePolicy,
		RequestedStorageTTLSeconds: s.RequestedStorageTTLSeconds,
		StorageExpiresAt:           s.StorageExpiresAt,
		ExpiresAt:                  s.ExpiresAt,
		State:                      s.State,
		CiphertextLength:           s.CiphertextLength,
		ProviderUploadID:           s.ProviderUploadID,
		ChecksumAlgorithm:          s.ChecksumAlgorithm,
		CiphertextChecksum:         s.CiphertextChecksum,
		CreatedAt:                  s.CreatedAt,
		UpdatedAt:                  s.UpdatedAt,
	}
}

func docToAttachmentSession(d *attachmentSessionDoc) *AttachmentUploadSession {
	return &AttachmentUploadSession{
		UploadID:                   d.UploadID,
		ObjectID:                   d.ObjectID,
		OwnerUserID:                d.OwnerUserID,
		OwnerDeviceID:              d.OwnerDeviceID,
		PartSize:                   d.PartSize,
		MaxParts:                   d.MaxParts,
		StoragePolicy:              d.StoragePolicy,
		RequestedStorageTTLSeconds: d.RequestedStorageTTLSeconds,
		StorageExpiresAt:           d.StorageExpiresAt,
		ExpiresAt:                  d.ExpiresAt,
		State:                      d.State,
		CiphertextLength:           d.CiphertextLength,
		ProviderUploadID:           d.ProviderUploadID,
		ChecksumAlgorithm:          d.ChecksumAlgorithm,
		CiphertextChecksum:         d.CiphertextChecksum,
		CreatedAt:                  d.CreatedAt,
		UpdatedAt:                  d.UpdatedAt,
	}
}

func attachmentReferenceToDoc(r *AttachmentReference) attachmentReferenceDoc {
	return attachmentReferenceDoc{
		ObjectID:       r.ObjectID,
		Kind:           r.Kind,
		ReferenceID:    r.ReferenceID,
		AttachmentID:   r.AttachmentID,
		ClientMsgID:    r.ClientMsgID,
		ConversationID: r.ConversationID,
		Seq:            r.Seq,
		UserID:         r.UserID,
		HolderID:       r.HolderID,
		State:          r.State,
		ExpiresAt:      r.ExpiresAt,
		DestroyVersion: r.DestroyVersion,
		DestroyedAt:    r.DestroyedAt,
		RevokeReason:   r.RevokeReason,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
	}
}

func docToAttachmentReference(d *attachmentReferenceDoc) *AttachmentReference {
	return &AttachmentReference{
		ObjectID:       d.ObjectID,
		Kind:           d.Kind,
		ReferenceID:    d.ReferenceID,
		AttachmentID:   d.AttachmentID,
		ClientMsgID:    d.ClientMsgID,
		ConversationID: d.ConversationID,
		Seq:            d.Seq,
		UserID:         d.UserID,
		HolderID:       d.HolderID,
		State:          d.State,
		ExpiresAt:      d.ExpiresAt,
		DestroyVersion: d.DestroyVersion,
		DestroyedAt:    d.DestroyedAt,
		RevokeReason:   d.RevokeReason,
		CreatedAt:      d.CreatedAt,
		UpdatedAt:      d.UpdatedAt,
	}
}

func attachmentDeleteTaskToDoc(t *AttachmentDeleteTask) attachmentDeleteTaskDoc {
	return attachmentDeleteTaskDoc{
		TaskID:          t.TaskID,
		ObjectID:        t.ObjectID,
		IdempotencyKey:  t.IdempotencyKey,
		Target:          t.Target,
		TargetVersionID: t.TargetVersionID,
		TargetUploadID:  t.TargetUploadID,
		State:           t.State,
		Attempts:        t.Attempts,
		NextRunAt:       t.NextRunAt,
		LastError:       t.LastError,
		DeadLetter:      t.DeadLetter,
		CreatedAt:       t.CreatedAt,
		UpdatedAt:       t.UpdatedAt,
	}
}

func docToAttachmentDeleteTask(d *attachmentDeleteTaskDoc) *AttachmentDeleteTask {
	return &AttachmentDeleteTask{
		TaskID:          d.TaskID,
		ObjectID:        d.ObjectID,
		IdempotencyKey:  d.IdempotencyKey,
		Target:          d.Target,
		TargetVersionID: d.TargetVersionID,
		TargetUploadID:  d.TargetUploadID,
		State:           d.State,
		Attempts:        d.Attempts,
		NextRunAt:       d.NextRunAt,
		LastError:       d.LastError,
		DeadLetter:      d.DeadLetter,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
	}
}

func docToAttachmentLifecycleEvent(d *attachmentLifecycleEventDoc) *AttachmentLifecycleEvent {
	return &AttachmentLifecycleEvent{
		ObjectID:         d.ObjectID,
		Kind:             d.Kind,
		OccurredAt:       d.OccurredAt,
		LifecycleVersion: d.LifecycleVersion,
		ConversationID:   d.ConversationID,
		Seq:              d.Seq,
		ReferenceID:      d.ReferenceID,
		AttachmentID:     d.AttachmentID,
		ClientMsgID:      d.ClientMsgID,
		StorageExpiresAt: d.StorageExpiresAt,
		DestroyVersion:   d.DestroyVersion,
		Reason:           d.Reason,
		RequestID:        d.RequestID,
	}
}

func docToAttachmentUsage(d *attachmentUsageDoc) *AttachmentUsage {
	return &AttachmentUsage{
		Scope:                  d.Scope,
		Day:                    d.Day,
		AddedBytes:             d.AddedBytes,
		ReleasedBytes:          d.ReleasedBytes,
		ObjectCount:            d.ObjectCount,
		OrphanedObjects:        d.OrphanedObjects,
		OrphanedBytes:          d.OrphanedBytes,
		PendingUploads:         d.PendingUploads,
		HistoricalVersionBytes: d.HistoricalVersionBytes,
	}
}

// CreateObject relies on the unique object_id index. A duplicate key is
// resolved by reading the stored winner, so a client can never bind a
// reference another account already owns.
func (m *AttachmentMongo) CreateObject(ctx context.Context, o *AttachmentObject) error {
	if o.AttachmentID != "" {
		return ErrAttachmentIDNotServerGenerated
	}
	id, err := newAttachmentID()
	if err != nil {
		return err
	}
	next := *o
	next.AttachmentID = id
	if err := mongoutil.InsertOne(ctx, m.objects, attachmentObjectToDoc(&next)); err != nil {
		if !isDuplicateKeyError(err) {
			return wrapStoreError("create attachment object", err)
		}
		existing, findErr := m.GetObject(ctx, o.ObjectID)
		if findErr != nil {
			return findErr
		}
		if existing.OwnerUserID != o.OwnerUserID {
			return ErrObjectOwnedByAnotherAccount
		}
		return ErrDuplicate
	}
	return nil
}

func (m *AttachmentMongo) GetObject(ctx context.Context, objectID string) (*AttachmentObject, error) {
	doc, err := mongoutil.FindOne[*attachmentObjectDoc](ctx, m.objects, bson.M{"object_id": objectID})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get attachment object", err)
	}
	return docToAttachmentObject(doc), nil
}

// UpdateObjectState refuses a rolled-back write with a version guard in the
// update filter, so a stale snapshot restored from a backup can never put an
// object back into a downloadable state.
//
// The conditional update is the compare-and-swap itself: the stored
// lifecycle_version must be strictly lower (or absent) for the filter to
// match. Only a matched update proves this write won the CAS and persisted;
// counting documents whose lifecycle_version equals the requested one cannot
// tell "this write just stored it" from "the object was already at that
// version", which would turn an equal-version write into a false success and
// let every concurrent writer of the same next version report success. When
// the update does not match, the object is still read once so a missing
// object keeps reporting ErrNotFound instead of ErrConflict.
func (m *AttachmentMongo) UpdateObjectState(ctx context.Context, o *AttachmentObject) error {
	filter := bson.M{
		"object_id": o.ObjectID,
		"$or": []bson.M{
			{"lifecycle_version": bson.M{"$lt": o.LifecycleVersion}},
			{"lifecycle_version": bson.M{"$exists": false}},
		},
	}
	update := bson.M{"$set": bson.M{
		"state":                   o.State,
		"reclaim_origin":          o.ReclaimOrigin,
		"storage_expires_at":      o.StorageExpiresAt,
		"attachment_destroy_at":   o.AttachmentDestroyAt,
		"unreferenced_expires_at": o.UnreferencedExpiresAt,
		"lifecycle_version":       o.LifecycleVersion,
		"updated_at":              o.UpdatedAt,
	}}
	result, err := mongoutil.UpdateOneResult(ctx, m.objects, filter, update)
	if err != nil {
		return wrapStoreError("update attachment object", err)
	}
	if result.MatchedCount > 0 {
		return nil
	}
	if _, getErr := m.GetObject(ctx, o.ObjectID); getErr != nil {
		return getErr
	}
	return ErrConflict
}

func (m *AttachmentMongo) ListObjectsByState(ctx context.Context, state AttachmentState, limit int) ([]*AttachmentObject, error) {
	opt := options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "object_id", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit))
	}
	docs, err := mongoutil.Find[*attachmentObjectDoc](ctx, m.objects, bson.M{"state": state}, opt)
	if err != nil {
		return nil, wrapStoreError("list attachment objects by state", err)
	}
	out := make([]*AttachmentObject, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentObject(doc))
	}
	return out, nil
}

func (m *AttachmentMongo) ListExpiredObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error) {
	filter := bson.M{
		"state": bson.M{"$in": []AttachmentState{
			AttachmentStatePendingUpload,
			AttachmentStateUploading,
			AttachmentStateUploaded,
			AttachmentStateBound,
			AttachmentStateActive,
			AttachmentStateOrphaned,
		}},
		"$or": []bson.M{
			{"storage_expires_at": bson.M{"$gt": int64(0), "$lte": nowMs}},
			{"unreferenced_expires_at": bson.M{"$gt": int64(0), "$lte": nowMs}},
		},
	}
	opt := options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "object_id", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit))
	}
	docs, err := mongoutil.Find[*attachmentObjectDoc](ctx, m.objects, filter, opt)
	if err != nil {
		return nil, wrapStoreError("list expired attachment objects", err)
	}
	out := make([]*AttachmentObject, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentObject(doc))
	}
	return out, nil
}

func (m *AttachmentMongo) ListDestructionDueObjects(ctx context.Context, nowMs int64, limit int) ([]*AttachmentObject, error) {
	filter := bson.M{
		"state": bson.M{"$in": []AttachmentState{
			AttachmentStatePendingUpload,
			AttachmentStateUploading,
			AttachmentStateUploaded,
			AttachmentStateBound,
			AttachmentStateActive,
			AttachmentStateExpired,
			AttachmentStateDeletePending,
			AttachmentStateDeleting,
			AttachmentStateDeleted,
			AttachmentStateDeleteFailed,
			AttachmentStateOrphaned,
			AttachmentStateRetentionBlocked,
		}},
		"attachment_destroy_at": bson.M{"$gt": int64(0), "$lte": nowMs},
		"reclaim_origin":        bson.M{"$ne": AttachmentReclaimOriginDestruction},
	}
	opt := options.Find().SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "object_id", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit))
	}
	docs, err := mongoutil.Find[*attachmentObjectDoc](ctx, m.objects, filter, opt)
	if err != nil {
		return nil, wrapStoreError("list destruction-due attachment objects", err)
	}
	out := make([]*AttachmentObject, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentObject(doc))
	}
	return out, nil
}

func (m *AttachmentMongo) CreateUploadSession(ctx context.Context, s *AttachmentUploadSession) error {
	if err := mongoutil.InsertOne(ctx, m.sessions, attachmentSessionToDoc(s)); err != nil {
		if isDuplicateKeyError(err) {
			return ErrDuplicate
		}
		return wrapStoreError("create upload session", err)
	}
	return nil
}

func (m *AttachmentMongo) GetUploadSession(ctx context.Context, uploadID string) (*AttachmentUploadSession, error) {
	doc, err := mongoutil.FindOne[*attachmentSessionDoc](ctx, m.sessions, bson.M{"upload_id": uploadID})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get upload session", err)
	}
	return docToAttachmentSession(doc), nil
}

// CompleteUploadSession performs the transition with one conditional
// find-and-update, so a session can never be completed twice and an aborted
// session can never be completed.
func (m *AttachmentMongo) CompleteUploadSession(ctx context.Context, uploadID string, ciphertextLength, nowMs int64) (*AttachmentUploadSession, error) {
	filter := bson.M{
		"upload_id": uploadID,
		"state":     AttachmentUploadStatePending,
	}
	update := bson.M{"$set": bson.M{
		"state":             AttachmentUploadStateCompleted,
		"ciphertext_length": ciphertextLength,
		"updated_at":        nowMs,
	}}
	doc, err := mongoutil.FindOneAndUpdate[*attachmentSessionDoc](ctx, m.sessions, filter, update,
		options.FindOneAndUpdate().SetReturnDocument(options.After))
	if err == nil {
		return docToAttachmentSession(doc), nil
	}
	if !isNotFoundError(err) {
		return nil, wrapStoreError("complete upload session", err)
	}
	if _, getErr := m.GetUploadSession(ctx, uploadID); getErr != nil {
		return nil, getErr
	}
	return nil, ErrUploadSessionClosed
}

func (m *AttachmentMongo) AbortUploadSession(ctx context.Context, uploadID string, nowMs int64) error {
	filter := bson.M{
		"upload_id": uploadID,
		"state": bson.M{"$in": []AttachmentUploadState{
			AttachmentUploadStatePending,
			AttachmentUploadStateAborted,
		}},
	}
	update := bson.M{"$set": bson.M{
		"state":      AttachmentUploadStateAborted,
		"updated_at": nowMs,
	}}
	if err := mongoutil.UpdateOne(ctx, m.sessions, filter, update, false); err != nil {
		return wrapStoreError("abort upload session", err)
	}
	if _, getErr := m.GetUploadSession(ctx, uploadID); getErr != nil {
		return getErr
	}
	return nil
}

// AddReference checks the object state and then inserts. The unique index
// makes a repeated reference idempotent.
//
// The state check and the insert are two operations, so a reference can be
// created concurrently with a transition into DELETE_PENDING. That is why a
// deletion must re-check ListReferences authoritatively before it deletes
// anything; this store does not promise cross-collection atomicity.
func (m *AttachmentMongo) AddReference(ctx context.Context, r *AttachmentReference) (*AttachmentReference, error) {
	if r.ReferenceID != "" {
		return nil, ErrReferenceIDNotServerGenerated
	}
	if r.State != AttachmentReferenceStateUnspecified && r.State != AttachmentReferenceStateActive {
		return nil, ErrReferenceStateInvalid
	}
	o, err := m.GetObject(ctx, r.ObjectID)
	if err != nil {
		return nil, err
	}
	if !o.State.AcceptsReferences() {
		return nil, ErrReferenceRejected
	}
	if r.AttachmentID != "" && r.AttachmentID != o.AttachmentID {
		return nil, ErrReferenceIdentityMismatch
	}
	id, err := newReferenceID()
	if err != nil {
		return nil, err
	}
	stored := *r
	stored.ReferenceID = id
	stored.AttachmentID = o.AttachmentID
	stored.State = AttachmentReferenceStateActive
	if stored.UpdatedAt == 0 {
		stored.UpdatedAt = stored.CreatedAt
	}
	if err := mongoutil.InsertOne(ctx, m.references, attachmentReferenceToDoc(&stored)); err != nil {
		if !isDuplicateKeyError(err) {
			return nil, wrapStoreError("add attachment reference", err)
		}
		// The unique index on the reference identity makes a repeated
		// submission idempotent without a read-then-write race. A duplicate may
		// also come from the unique reference_id index, which can only be a
		// collision and must never be resolved by reusing the existing record.
		existing, findErr := m.findReferenceByIdentity(ctx, &stored)
		if findErr != nil {
			if errors.Is(findErr, ErrNotFound) {
				return nil, ErrIdentifierCollision
			}
			return nil, findErr
		}
		// A revoked or destroyed reference is never revived by a retry.
		return existing, nil
	}
	return &stored, nil
}

// findReferenceByIdentity returns the stored record of one reference identity.
func (m *AttachmentMongo) findReferenceByIdentity(ctx context.Context, r *AttachmentReference) (*AttachmentReference, error) {
	doc, err := mongoutil.FindOne[*attachmentReferenceDoc](ctx, m.references, bson.M{
		"object_id":       r.ObjectID,
		"kind":            r.Kind,
		"conversation_id": r.ConversationID,
		"seq":             r.Seq,
		"user_id":         r.UserID,
		"holder_id":       r.HolderID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("find attachment reference", err)
	}
	return docToAttachmentReference(doc), nil
}

func (m *AttachmentMongo) GetReference(ctx context.Context, referenceID string) (*AttachmentReference, error) {
	if referenceID == "" {
		return nil, ErrNotFound
	}
	doc, err := mongoutil.FindOne[*attachmentReferenceDoc](ctx, m.references, bson.M{
		"reference_id": referenceID,
	})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get attachment reference", err)
	}
	return docToAttachmentReference(doc), nil
}

// RevokeReferenceAccess performs the transition with one conditional
// find-and-update, so two concurrent callers can never both revoke the same
// reference and a destroyed reference is never rewritten.
func (m *AttachmentMongo) RevokeReferenceAccess(
	ctx context.Context,
	referenceID, reason string,
	nowMs int64,
) (*AttachmentReference, error) {
	if !ValidReferenceReason(reason) {
		return nil, ErrReferenceStateInvalid
	}
	filter := bson.M{
		"reference_id": referenceID,
		"state":        AttachmentReferenceStateActive,
	}
	update := bson.M{"$set": bson.M{
		"state":         AttachmentReferenceStateAccessRevoked,
		"revoke_reason": reason,
		"updated_at":    nowMs,
	}}
	doc, err := mongoutil.FindOneAndUpdate[*attachmentReferenceDoc](ctx, m.references, filter, update,
		options.FindOneAndUpdate().SetReturnDocument(options.After))
	if err == nil {
		return docToAttachmentReference(doc), nil
	}
	if !isNotFoundError(err) {
		return nil, wrapStoreError("revoke attachment reference access", err)
	}
	// Either the reference does not exist, or it is not active any more. The
	// authoritative record decides, and an already revoked or destroyed
	// reference is returned unchanged.
	return m.GetReference(ctx, referenceID)
}

// DestroyReference advances the destroy version with one conditional
// find-and-update. A reference that is already destroyed is not matched, so a
// retry never advances the version a second time.
func (m *AttachmentMongo) DestroyReference(
	ctx context.Context,
	referenceID string,
	nowMs int64,
) (*AttachmentReference, error) {
	filter := bson.M{
		"reference_id": referenceID,
		"state":        bson.M{"$ne": AttachmentReferenceStateDestroyed},
	}
	update := bson.M{
		"$set": bson.M{
			"state":        AttachmentReferenceStateDestroyed,
			"destroyed_at": nowMs,
			"updated_at":   nowMs,
		},
		"$inc": bson.M{"destroy_version": 1},
	}
	doc, err := mongoutil.FindOneAndUpdate[*attachmentReferenceDoc](ctx, m.references, filter, update,
		options.FindOneAndUpdate().SetReturnDocument(options.After))
	if err == nil {
		return docToAttachmentReference(doc), nil
	}
	if !isNotFoundError(err) {
		return nil, wrapStoreError("destroy attachment reference", err)
	}
	return m.GetReference(ctx, referenceID)
}

// MigrateReferenceIdentity backfills the identifiers of the rows that predate
// them. Every write is conditional on the identifier still being absent, so a
// concurrent run and live traffic can never produce a second identifier.
func (m *AttachmentMongo) MigrateReferenceIdentity(ctx context.Context, limit int) (int, int, error) {
	objects, references := 0, 0

	missingAttachmentID := []bson.M{
		{"attachment_id": bson.M{"$exists": false}},
		{"attachment_id": ""},
	}
	objectOpt := options.Find()
	if limit > 0 {
		objectOpt.SetLimit(int64(limit))
	}
	objectDocs, err := mongoutil.Find[*attachmentObjectDoc](ctx, m.objects,
		bson.M{"$or": missingAttachmentID}, objectOpt)
	if err != nil {
		return objects, references, wrapStoreError("list unmigrated attachment objects", err)
	}
	for _, doc := range objectDocs {
		id, err := newAttachmentID()
		if err != nil {
			return objects, references, err
		}
		res, err := mongoutil.UpdateOneResult(ctx, m.objects, bson.M{
			"object_id": doc.ObjectID,
			"$or":       missingAttachmentID,
		}, bson.M{"$set": bson.M{"attachment_id": id}})
		if err != nil {
			return objects, references, wrapStoreError("migrate attachment object", err)
		}
		if res != nil && res.ModifiedCount > 0 {
			objects++
		}
	}

	missingReferenceID := []bson.M{
		{"reference_id": bson.M{"$exists": false}},
		{"reference_id": ""},
	}
	refOpt := options.Find()
	if limit > 0 {
		refOpt.SetLimit(int64(limit))
	}
	refDocs, err := mongoutil.Find[*attachmentReferenceDoc](ctx, m.references,
		bson.M{"$or": missingReferenceID}, refOpt)
	if err != nil {
		return objects, references, wrapStoreError("list unmigrated attachment references", err)
	}
	for _, doc := range refDocs {
		o, err := m.GetObject(ctx, doc.ObjectID)
		if err != nil {
			return objects, references, err
		}
		if o.AttachmentID == "" {
			// The object pass has to complete first. The migration is
			// idempotent, so the caller runs it again.
			return objects, references, ErrMigrationObjectNotMigrated
		}
		id, err := newReferenceID()
		if err != nil {
			return objects, references, err
		}
		res, err := mongoutil.UpdateOneResult(ctx, m.references, bson.M{
			"object_id":       doc.ObjectID,
			"kind":            doc.Kind,
			"conversation_id": doc.ConversationID,
			"seq":             doc.Seq,
			"user_id":         doc.UserID,
			"holder_id":       doc.HolderID,
			"$or":             missingReferenceID,
		}, bson.M{"$set": bson.M{
			"reference_id":  id,
			"attachment_id": o.AttachmentID,
		}})
		if err != nil {
			if isDuplicateKeyError(err) {
				return objects, references, ErrIdentifierCollision
			}
			return objects, references, wrapStoreError("migrate attachment reference", err)
		}
		if res != nil && res.ModifiedCount > 0 {
			references++
		}
	}
	return objects, references, nil
}

func (m *AttachmentMongo) RemoveReference(ctx context.Context, r *AttachmentReference) error {
	filter := bson.M{
		"object_id":       r.ObjectID,
		"kind":            r.Kind,
		"conversation_id": r.ConversationID,
		"seq":             r.Seq,
		"user_id":         r.UserID,
		"holder_id":       r.HolderID,
	}
	if err := mongoutil.DeleteMany(ctx, m.references, filter); err != nil {
		return wrapStoreError("remove attachment reference", err)
	}
	return nil
}

func (m *AttachmentMongo) ListReferences(ctx context.Context, objectID string) ([]*AttachmentReference, error) {
	opt := options.Find().SetSort(bson.D{
		{Key: "kind", Value: 1},
		{Key: "conversation_id", Value: 1},
		{Key: "seq", Value: 1},
		{Key: "user_id", Value: 1},
		{Key: "holder_id", Value: 1},
	})
	docs, err := mongoutil.Find[*attachmentReferenceDoc](ctx, m.references, bson.M{"object_id": objectID}, opt)
	if err != nil {
		return nil, wrapStoreError("list attachment references", err)
	}
	out := make([]*AttachmentReference, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentReference(doc))
	}
	return out, nil
}

func (m *AttachmentMongo) CountReferences(ctx context.Context, objectID string) (int64, error) {
	count, err := mongoutil.Count(ctx, m.references, bson.M{"object_id": objectID})
	if err != nil {
		return 0, wrapStoreError("count attachment references", err)
	}
	return count, nil
}

// RecountReferences returns the authoritative count. This implementation keeps
// no separate counter, so there is nothing to repair; an implementation that
// caches a counter must recompute it from the authoritative collection here.
func (m *AttachmentMongo) RecountReferences(ctx context.Context, objectID string) (int64, error) {
	return m.CountReferences(ctx, objectID)
}

// CreateDeleteTask is idempotent on the idempotency key: a repeated delete
// request returns the task that already exists instead of creating a second
// physical deletion.
func (m *AttachmentMongo) CreateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) (*AttachmentDeleteTask, error) {
	existing, err := mongoutil.FindOne[*attachmentDeleteTaskDoc](ctx, m.tasks, bson.M{
		"idempotency_key": t.IdempotencyKey,
	})
	if err == nil {
		return docToAttachmentDeleteTask(existing), nil
	}
	if !isNotFoundError(err) {
		return nil, wrapStoreError("find delete task by idempotency key", err)
	}
	if err := mongoutil.InsertOne(ctx, m.tasks, attachmentDeleteTaskToDoc(t)); err != nil {
		if !isDuplicateKeyError(err) {
			return nil, wrapStoreError("create delete task", err)
		}
		existing, findErr := mongoutil.FindOne[*attachmentDeleteTaskDoc](ctx, m.tasks, bson.M{
			"idempotency_key": t.IdempotencyKey,
		})
		if findErr != nil {
			if isNotFoundError(findErr) {
				return nil, ErrDuplicate
			}
			return nil, wrapStoreError("re-read delete task", findErr)
		}
		return docToAttachmentDeleteTask(existing), nil
	}
	return cloneDeleteTask(t), nil
}

func (m *AttachmentMongo) GetDeleteTask(ctx context.Context, taskID string) (*AttachmentDeleteTask, error) {
	doc, err := mongoutil.FindOne[*attachmentDeleteTaskDoc](ctx, m.tasks, bson.M{"task_id": taskID})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get delete task", err)
	}
	return docToAttachmentDeleteTask(doc), nil
}

func (m *AttachmentMongo) ListDueDeleteTasks(ctx context.Context, nowMs int64, limit int) ([]*AttachmentDeleteTask, error) {
	filter := bson.M{
		"dead_letter": false,
		"state": bson.M{"$in": []AttachmentDeleteState{
			AttachmentDeleteStatePending,
			AttachmentDeleteStateFailed,
		}},
		"next_run_at": bson.M{"$lte": nowMs},
	}
	opt := options.Find().SetSort(bson.D{{Key: "next_run_at", Value: 1}, {Key: "task_id", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit))
	}
	docs, err := mongoutil.Find[*attachmentDeleteTaskDoc](ctx, m.tasks, filter, opt)
	if err != nil {
		return nil, wrapStoreError("list due delete tasks", err)
	}
	out := make([]*AttachmentDeleteTask, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentDeleteTask(doc))
	}
	return out, nil
}

func (m *AttachmentMongo) UpdateDeleteTask(ctx context.Context, t *AttachmentDeleteTask) error {
	res, err := m.tasks.ReplaceOne(ctx, bson.M{"task_id": t.TaskID}, attachmentDeleteTaskToDoc(t))
	if err != nil {
		return wrapStoreError("update delete task", err)
	}
	if res.MatchedCount == 0 {
		return ErrNotFound
	}
	return nil
}

// AppendLifecycleEvent assigns the version from a single atomic increment, so
// every server instance observes a strictly increasing value and two
// concurrent callers can never receive the same version.
func (m *AttachmentMongo) AppendLifecycleEvent(ctx context.Context, e *AttachmentLifecycleEvent) (*AttachmentLifecycleEvent, error) {
	seq, err := mongoutil.FindOneAndUpdate[*attachmentSequenceDoc](ctx, m.sequences,
		bson.M{"_id": attachmentLifecycleSequenceID},
		bson.M{"$inc": bson.M{"seq": 1}},
		options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After),
	)
	if err != nil {
		return nil, wrapStoreError("next attachment lifecycle version", err)
	}
	next := *e
	next.LifecycleVersion = seq.Seq
	doc := attachmentLifecycleEventDoc{
		ObjectID:         next.ObjectID,
		Kind:             next.Kind,
		OccurredAt:       next.OccurredAt,
		LifecycleVersion: next.LifecycleVersion,
		ConversationID:   next.ConversationID,
		Seq:              next.Seq,
		ReferenceID:      next.ReferenceID,
		AttachmentID:     next.AttachmentID,
		ClientMsgID:      next.ClientMsgID,
		StorageExpiresAt: next.StorageExpiresAt,
		DestroyVersion:   next.DestroyVersion,
		Reason:           next.Reason,
		RequestID:        next.RequestID,
	}
	if err := mongoutil.InsertOne(ctx, m.events, doc); err != nil {
		return nil, wrapStoreError("append attachment lifecycle event", err)
	}
	return &next, nil
}

func (m *AttachmentMongo) ListLifecycleEvents(ctx context.Context, sinceVersion int64, limit int) ([]*AttachmentLifecycleEvent, bool, error) {
	opt := options.Find().SetSort(bson.D{{Key: "lifecycle_version", Value: 1}})
	if limit > 0 {
		opt.SetLimit(int64(limit) + 1)
	}
	docs, err := mongoutil.Find[*attachmentLifecycleEventDoc](ctx, m.events, bson.M{
		"lifecycle_version": bson.M{"$gt": sinceVersion},
	}, opt)
	if err != nil {
		return nil, false, wrapStoreError("list attachment lifecycle events", err)
	}
	hasMore := false
	if limit > 0 && len(docs) > limit {
		docs = docs[:limit]
		hasMore = true
	}
	out := make([]*AttachmentLifecycleEvent, 0, len(docs))
	for _, doc := range docs {
		out = append(out, docToAttachmentLifecycleEvent(doc))
	}
	return out, hasMore, nil
}

func (m *AttachmentMongo) OldestLifecycleVersion(ctx context.Context) (int64, error) {
	doc, err := mongoutil.FindOne[*attachmentLifecycleEventDoc](ctx, m.events, bson.M{},
		options.FindOne().
			SetSort(bson.D{{Key: "lifecycle_version", Value: 1}}).
			SetProjection(bson.M{"_id": 0, "lifecycle_version": 1}),
	)
	if err != nil {
		if isNotFoundError(err) {
			return 0, nil
		}
		return 0, wrapStoreError("oldest attachment lifecycle version", err)
	}
	return doc.LifecycleVersion, nil
}

// AddUsage accumulates into one bucket with atomic increments, so concurrent
// writers cannot lose a delta.
func (m *AttachmentMongo) AddUsage(ctx context.Context, u *AttachmentUsage) error {
	filter := bson.M{"scope": u.Scope, "day": u.Day}
	update := bson.M{
		"$inc": bson.M{
			"added_bytes":              u.AddedBytes,
			"released_bytes":           u.ReleasedBytes,
			"object_count":             u.ObjectCount,
			"orphaned_objects":         u.OrphanedObjects,
			"orphaned_bytes":           u.OrphanedBytes,
			"pending_uploads":          u.PendingUploads,
			"historical_version_bytes": u.HistoricalVersionBytes,
		},
		"$setOnInsert": bson.M{"scope": u.Scope, "day": u.Day},
	}
	if err := mongoutil.UpdateOne(ctx, m.usage, filter, update, false, options.Update().SetUpsert(true)); err != nil {
		return wrapStoreError("add attachment usage", err)
	}
	return nil
}

func (m *AttachmentMongo) GetUsage(ctx context.Context, scope, day string) (*AttachmentUsage, error) {
	doc, err := mongoutil.FindOne[*attachmentUsageDoc](ctx, m.usage, bson.M{"scope": scope, "day": day})
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrNotFound
		}
		return nil, wrapStoreError("get attachment usage", err)
	}
	return docToAttachmentUsage(doc), nil
}

// Close is a no-op: the store borrows a database handle owned by the server
// process and must not disconnect the shared client.
func (m *AttachmentMongo) Close(ctx context.Context) error {
	return nil
}
