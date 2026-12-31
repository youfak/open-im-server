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

package outbox

import (
	"context"
	"errors"
	"fmt"

	"github.com/openimsdk/tools/db/mongoutil"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readpref"
)

// taskCollectionName is the collection the delivery tasks live in. It holds
// the versioned, whitelist-only envelope of a pending delivery and the
// metadata of the task, and nothing else: no plaintext, no key material, no
// acceptance time and no server message ID (ADR 0032 section 10.1, DEC-39).
const taskCollectionName = "e2ee_delivery_outbox"

// envelopeDoc is the stored form of the whitelist-only Envelope. Its fields
// are the complete whitelist: there is no field for a plaintext body, ex,
// attachedInfo, offline push text, atUserIDList, an attachment key, a session
// key, a private key, acceptedTime, serverMsgID or seq, so none of them can
// reach the collection. The whitelist shape is enforced by a storage test on
// the raw documents.
type envelopeDoc struct {
	Version     uint32          `bson:"version"`
	SendID      string          `bson:"send_id"`
	ClientMsgID string          `bson:"client_msg_id"`
	RecvID      string          `bson:"recv_id,omitempty"`
	GroupID     string          `bson:"group_id,omitempty"`
	SessionType int32           `bson:"session_type"`
	ContentType int32           `bson:"content_type"`
	Options     map[string]bool `bson:"options,omitempty"`
	SendTime    int64           `bson:"send_time"`
	Ciphertext  []byte          `bson:"ciphertext"`
}

// taskDoc is the stored form of a task.
//
// The four key components are always written, including an empty tenant, so a
// lookup by business key never depends on whether a field was omitted.
type taskDoc struct {
	ID               primitive.ObjectID `bson:"_id,omitempty"`
	TenantID         string             `bson:"tenant_id"`
	SendID           string             `bson:"send_id"`
	ConversationID   string             `bson:"conversation_id"`
	ClientMsgID      string             `bson:"client_msg_id"`
	Envelope         *envelopeDoc       `bson:"envelope,omitempty"`
	EnvelopeDigest   string             `bson:"envelope_digest"`
	State            string             `bson:"state"`
	Attempts         int                `bson:"attempts"`
	NextAttemptAt    int64              `bson:"next_attempt_at"`
	PublishStartedAt int64              `bson:"publish_started_at,omitempty"`
	LeaseOwner       string             `bson:"lease_owner,omitempty"`
	LeaseUntil       int64              `bson:"lease_until,omitempty"`
	LastError        string             `bson:"last_error,omitempty"`
	CancelReason     string             `bson:"cancel_reason,omitempty"`
	CreatedAt        int64              `bson:"created_at"`
	UpdatedAt        int64              `bson:"updated_at"`
	PublishedAt      int64              `bson:"published_at,omitempty"`
	CancelledAt      int64              `bson:"cancelled_at,omitempty"`
}

// Mongo is the MongoDB implementation of Outbox.
type Mongo struct {
	tasks *mongo.Collection
}

// NewMongo returns an outbox backed by db and creates the indexes the rules
// depend on.
//
// One task per business key is enforced by the database, not by a read
// followed by a write: two server instances enqueuing the same message at the
// same moment produce one insert and one duplicate key error.
func NewMongo(db *mongo.Database) (*Mongo, error) {
	if db == nil {
		return nil, ErrInvalidRequest
	}
	// The outbox must read from the primary: a stale read could miss a task
	// another instance already created, or see a lease that was already taken.
	primary := options.Collection().SetReadPreference(readpref.Primary())
	m := &Mongo{tasks: db.Collection(taskCollectionName, primary)}
	if err := createIndexes(context.Background(), m.tasks,
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "tenant_id", Value: 1},
				{Key: "send_id", Value: 1},
				{Key: "conversation_id", Value: 1},
				{Key: "client_msg_id", Value: 1},
			},
			Options: options.Index().SetName("uniq_task_key").SetUnique(true),
		},
		// Serves the claim scan: pending tasks, oldest first, ties broken by the
		// digest so the result does not depend on storage order.
		mongo.IndexModel{
			Keys: bson.D{
				{Key: "state", Value: 1},
				{Key: "next_attempt_at", Value: 1},
				{Key: "created_at", Value: 1},
				{Key: "envelope_digest", Value: 1},
			},
			Options: options.Index().SetName("claim_scan"),
		},
	); err != nil {
		return nil, err
	}
	return m, nil
}

func createIndexes(ctx context.Context, coll *mongo.Collection, models ...mongo.IndexModel) error {
	if len(models) == 0 {
		return nil
	}
	if _, err := coll.Indexes().CreateMany(ctx, models); err != nil {
		return wrapStoreError("create indexes", err)
	}
	return nil
}

func (m *Mongo) Enqueue(ctx context.Context, req EnqueueRequest) (*EnqueueResult, error) {
	digest, err := normalizeEnqueue(req)
	if err != nil {
		return nil, err
	}
	doc := &taskDoc{
		TenantID:       req.Key.TenantID,
		SendID:         req.Key.SendID,
		ConversationID: req.Key.ConversationID,
		ClientMsgID:    req.Key.ClientMsgID,
		Envelope:       envelopeToDoc(req.Envelope),
		EnvelopeDigest: digest,
		State:          string(StatePending),
		NextAttemptAt:  req.NowMs,
		CreatedAt:      req.NowMs,
		UpdatedAt:      req.NowMs,
	}
	if err := mongoutil.InsertOne(ctx, m.tasks, doc); err != nil {
		if !isDuplicateKeyError(err) {
			return nil, wrapStoreError("enqueue", err)
		}
		// Another instance created the task of this key first.
		existing, findErr := m.find(ctx, req.Key)
		if findErr != nil {
			return nil, findErr
		}
		if existing == nil {
			return nil, wrapStoreError("enqueue: the unique index rejected the task but the task cannot be read", err)
		}
		if existing.EnvelopeDigest != digest {
			return nil, ErrConflict
		}
		return &EnqueueResult{Task: docToTask(existing), Created: false}, nil
	}
	return &EnqueueResult{Task: docToTask(doc), Created: true}, nil
}

func (m *Mongo) Get(ctx context.Context, key Key) (*Task, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	doc, err := m.find(ctx, key)
	if err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, ErrNotFound
	}
	return docToTask(doc), nil
}

func (m *Mongo) Acquire(ctx context.Context, key Key, owner string, nowMs, leaseMs int64) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}
	if leaseMs < 0 {
		return false, ErrInvalidRequest
	}
	filter := pendingFilter(key)
	filter["$or"] = freeLease(nowMs, owner)
	result, err := m.tasks.UpdateOne(ctx, filter, bson.M{"$set": bson.M{
		"lease_owner": owner,
		"lease_until": nowMs + leaseMs,
	}})
	if err != nil {
		return false, wrapStoreError("acquire the delivery lease", err)
	}
	if result.MatchedCount == 1 {
		return true, nil
	}
	return false, m.classifyUnmatched(ctx, key)
}

func (m *Mongo) MarkPublishStarted(ctx context.Context, key Key, owner string, nowMs int64) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateNow(nowMs); err != nil {
		return err
	}
	// The lease token is part of the filter, so the write is fenced. The start
	// time is written only when none was recorded yet: the first attempt wins
	// and a repeat never overwrites it.
	filter := pendingFilter(key)
	filter["lease_owner"] = owner
	filter["$or"] = []bson.M{
		{"publish_started_at": bson.M{"$exists": false}},
		{"publish_started_at": int64(0)},
	}
	result, err := m.tasks.UpdateOne(ctx, filter, bson.M{"$set": bson.M{
		"publish_started_at": nowMs,
	}})
	if err != nil {
		return wrapStoreError("mark publish started", err)
	}
	if result.MatchedCount == 1 {
		return nil
	}
	doc, err := m.find(ctx, key)
	if err != nil {
		return err
	}
	if doc == nil {
		return ErrNotFound
	}
	if doc.State != string(StatePending) {
		return ErrNotPending
	}
	if doc.LeaseOwner != owner {
		return ErrLeaseLost
	}
	// The lease is still held by owner and a start time is already recorded: a
	// repeat is a no-op that keeps the first value.
	return nil
}

func (m *Mongo) ClaimDue(ctx context.Context, nowMs, leaseMs int64, owner string, limit int) ([]*Task, error) {
	if err := validateNow(nowMs); err != nil {
		return nil, err
	}
	if err := validateOwner(owner); err != nil {
		return nil, err
	}
	if leaseMs < 0 || limit <= 0 {
		return nil, ErrInvalidRequest
	}
	filter := bson.M{
		"state":           string(StatePending),
		"next_attempt_at": bson.M{"$lte": nowMs},
		"$or":             freeLease(nowMs, owner),
	}
	docs, err := mongoutil.Find[*taskDoc](ctx, m.tasks, filter,
		options.Find().
			SetSort(bson.D{{Key: "created_at", Value: 1}, {Key: "envelope_digest", Value: 1}}).
			SetLimit(int64(limit)))
	if err != nil {
		return nil, wrapStoreError("scan the due tasks", err)
	}
	claimed := make([]*Task, 0, len(docs))
	for _, doc := range docs {
		// The lease is taken conditionally, so two workers scanning the same
		// task cannot both publish it.
		leaseFilter := bson.M{
			"_id":             doc.ID,
			"state":           string(StatePending),
			"next_attempt_at": bson.M{"$lte": nowMs},
			"$or":             freeLease(nowMs, owner),
		}
		result, err := m.tasks.UpdateOne(ctx, leaseFilter, bson.M{"$set": bson.M{
			"lease_owner": owner,
			"lease_until": nowMs + leaseMs,
		}})
		if err != nil {
			return claimed, wrapStoreError("claim a due task", err)
		}
		if result.MatchedCount != 1 {
			continue
		}
		doc.LeaseOwner = owner
		doc.LeaseUntil = nowMs + leaseMs
		claimed = append(claimed, docToTask(doc))
	}
	return claimed, nil
}

func (m *Mongo) MarkPublished(ctx context.Context, key Key, owner string, nowMs int64) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}
	// The lease token is part of the filter, so the write is fenced: an attempt
	// whose lease expired and was taken over matches nothing.
	filter := pendingFilter(key)
	filter["lease_owner"] = owner
	result, err := m.tasks.UpdateOne(ctx, filter, bson.M{
		"$set": bson.M{
			"state":        string(StatePublished),
			"published_at": nowMs,
			"updated_at":   nowMs,
		},
		"$unset": bson.M{
			"envelope":    "",
			"lease_owner": "",
			"lease_until": "",
		},
	})
	if err != nil {
		return false, wrapStoreError("mark published", err)
	}
	if result.MatchedCount == 1 {
		return true, nil
	}
	if err := m.classifyLeaseUnmatched(ctx, key, StatePublished); err != nil {
		return false, err
	}
	return false, nil
}

func (m *Mongo) MarkCancelled(ctx context.Context, key Key, owner string, nowMs int64, reason string) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}
	if len(reason) > MaxCancelReasonBytes {
		return false, ErrInvalidRequest
	}
	// The lease token is part of the filter, so the write is fenced: an attempt
	// whose lease expired and was taken over matches nothing.
	filter := pendingFilter(key)
	filter["lease_owner"] = owner
	result, err := m.tasks.UpdateOne(ctx, filter, bson.M{
		"$set": bson.M{
			"state":         string(StateCancelled),
			"cancelled_at":  nowMs,
			"cancel_reason": reason,
			"updated_at":    nowMs,
		},
		"$unset": bson.M{
			"envelope":    "",
			"lease_owner": "",
			"lease_until": "",
		},
	})
	if err != nil {
		return false, wrapStoreError("mark cancelled", err)
	}
	if result.MatchedCount == 1 {
		return true, nil
	}
	if err := m.classifyLeaseUnmatched(ctx, key, StateCancelled); err != nil {
		return false, err
	}
	return false, nil
}

func (m *Mongo) RetryLater(ctx context.Context, key Key, owner string, nowMs, nextAttemptAt int64, lastError string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateNow(nowMs); err != nil {
		return err
	}
	if nextAttemptAt < nowMs || len(lastError) > MaxLastErrorBytes {
		return ErrInvalidRequest
	}
	// The lease token is part of the filter, so the write is fenced: an attempt
	// whose lease expired and was taken over matches nothing.
	filter := pendingFilter(key)
	filter["lease_owner"] = owner
	result, err := m.tasks.UpdateOne(ctx, filter, bson.M{
		"$inc": bson.M{"attempts": 1},
		"$set": bson.M{
			"next_attempt_at": nextAttemptAt,
			"last_error":      lastError,
			"updated_at":      nowMs,
		},
		"$unset": bson.M{
			"lease_owner": "",
			"lease_until": "",
		},
	})
	if err != nil {
		return wrapStoreError("schedule a retry", err)
	}
	if result.MatchedCount == 1 {
		return nil
	}
	return m.classifyLeaseUnmatched(ctx, key, "")
}

func (m *Mongo) CountPending(ctx context.Context) (int64, error) {
	count, err := m.tasks.CountDocuments(ctx, bson.M{"state": string(StatePending)})
	if err != nil {
		return 0, wrapStoreError("count the pending tasks", err)
	}
	return count, nil
}

// Close is a no-op: the Mongo outbox borrows a database handle owned by the
// server process and must not disconnect the shared client.
func (m *Mongo) Close(ctx context.Context) error { return nil }

// classifyLeaseUnmatched explains why a lease-fenced update matched nothing.
// target is the terminal state the update sets, or the empty state when the
// update leaves the task pending. A task already in target is an idempotent
// repeat that reports no error, whatever the lease is; a task that is still
// pending failed the lease fence.
func (m *Mongo) classifyLeaseUnmatched(ctx context.Context, key Key, target State) error {
	doc, err := m.find(ctx, key)
	if err != nil {
		return err
	}
	if doc == nil {
		return ErrNotFound
	}
	if target != "" && doc.State == string(target) {
		// A repeat is a no-op that keeps the first time and the first reason.
		return nil
	}
	if doc.State != string(StatePending) {
		return ErrNotPending
	}
	return ErrLeaseLost
}

// classifyUnmatched explains why a conditional update matched nothing: the
// task may not exist, or it may have left the pending state.
func (m *Mongo) classifyUnmatched(ctx context.Context, key Key) error {
	doc, err := m.find(ctx, key)
	if err != nil {
		return err
	}
	if doc == nil {
		return ErrNotFound
	}
	if doc.State != string(StatePending) {
		return ErrNotPending
	}
	// The task is still pending: another worker holds its lease.
	return nil
}

func (m *Mongo) find(ctx context.Context, key Key) (*taskDoc, error) {
	doc, err := mongoutil.FindOne[*taskDoc](ctx, m.tasks, keyFilter(key))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, wrapStoreError("find the task", err)
	}
	return doc, nil
}

func keyFilter(key Key) bson.M {
	return bson.M{
		"tenant_id":       key.TenantID,
		"send_id":         key.SendID,
		"conversation_id": key.ConversationID,
		"client_msg_id":   key.ClientMsgID,
	}
}

func pendingFilter(key Key) bson.M {
	filter := keyFilter(key)
	filter["state"] = string(StatePending)
	return filter
}

// freeLease matches the tasks whose lease may be taken by owner at nowMs: no
// lease at all, the lease of owner itself, or a lease that already expired.
func freeLease(nowMs int64, owner string) []bson.M {
	return []bson.M{
		{"lease_owner": bson.M{"$exists": false}},
		{"lease_owner": ""},
		{"lease_owner": owner},
		{"lease_until": bson.M{"$lte": nowMs}},
	}
}

func docToTask(doc *taskDoc) *Task {
	return &Task{
		Key: Key{
			TenantID:       doc.TenantID,
			SendID:         doc.SendID,
			ConversationID: doc.ConversationID,
			ClientMsgID:    doc.ClientMsgID,
		},
		Envelope:         envelopeFromDoc(doc.Envelope),
		EnvelopeDigest:   doc.EnvelopeDigest,
		State:            State(doc.State),
		Attempts:         doc.Attempts,
		NextAttemptAt:    doc.NextAttemptAt,
		PublishStartedAt: doc.PublishStartedAt,
		LeaseOwner:       doc.LeaseOwner,
		LeaseUntil:       doc.LeaseUntil,
		LastError:        doc.LastError,
		CancelReason:     doc.CancelReason,
		CreatedAt:        doc.CreatedAt,
		UpdatedAt:        doc.UpdatedAt,
		PublishedAt:      doc.PublishedAt,
		CancelledAt:      doc.CancelledAt,
	}
}

func envelopeToDoc(envelope Envelope) *envelopeDoc {
	return &envelopeDoc{
		Version:     envelope.Version,
		SendID:      envelope.SendID,
		ClientMsgID: envelope.ClientMsgID,
		RecvID:      envelope.RecvID,
		GroupID:     envelope.GroupID,
		SessionType: envelope.SessionType,
		ContentType: envelope.ContentType,
		Options:     envelope.Clone().Options,
		SendTime:    envelope.SendTime,
		Ciphertext:  append([]byte(nil), envelope.Ciphertext...),
	}
}

func envelopeFromDoc(doc *envelopeDoc) Envelope {
	if doc == nil {
		return Envelope{}
	}
	envelope := Envelope{
		Version:     doc.Version,
		SendID:      doc.SendID,
		ClientMsgID: doc.ClientMsgID,
		RecvID:      doc.RecvID,
		GroupID:     doc.GroupID,
		SessionType: doc.SessionType,
		ContentType: doc.ContentType,
		SendTime:    doc.SendTime,
		Ciphertext:  append([]byte(nil), doc.Ciphertext...),
	}
	if len(doc.Options) > 0 {
		envelope.Options = make(map[string]bool, len(doc.Options))
		for name, enabled := range doc.Options {
			envelope.Options[name] = enabled
		}
	}
	return envelope
}

func isDuplicateKeyError(err error) bool {
	return mongo.IsDuplicateKeyError(err)
}

func isNotFoundError(err error) bool {
	return errors.Is(err, mongo.ErrNoDocuments)
}

func wrapStoreError(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("outbox: %s: %w", op, err)
}
