// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package retention

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// policyCollection holds every stored version of every conversation policy.
// A version is never updated: a change inserts a new document, so the content
// of an already stored version can never change.
const policyCollection = "retention_policy"

// indexCreateTimeout bounds the index creation of a constructor, so a
// MongoDB that cannot be reached stops the start up instead of blocking it
// forever.
const indexCreateTimeout = 30 * time.Second

type policyDoc struct {
	ConversationID   string `bson:"conversation_id"`
	ConversationKind int32  `bson:"conversation_kind"`
	Enabled          bool   `bson:"enabled"`
	Mode             int32  `bson:"mode"`
	TTLSeconds       int64  `bson:"ttl_seconds"`
	PolicyVersion    int64  `bson:"policy_version"`
	EffectiveFromSeq int64  `bson:"effective_from_seq"`
	ActorUserID      string `bson:"actor_user_id"`
	UpdatedAtMs      int64  `bson:"updated_at_ms"`
}

func toPolicyDoc(p Policy) policyDoc {
	return policyDoc{
		ConversationID:   p.ConversationID,
		ConversationKind: int32(p.ConversationKind),
		Enabled:          p.Enabled,
		Mode:             int32(p.Mode),
		TTLSeconds:       p.TTLSeconds,
		PolicyVersion:    p.PolicyVersion,
		EffectiveFromSeq: p.EffectiveFromSeq,
		ActorUserID:      p.ActorUserID,
		UpdatedAtMs:      p.UpdatedAtMs,
	}
}

func fromPolicyDoc(d policyDoc) Policy {
	return Policy{
		ConversationID:   d.ConversationID,
		ConversationKind: lifecycle.ConversationKind(d.ConversationKind),
		Enabled:          d.Enabled,
		Mode:             Mode(d.Mode),
		TTLSeconds:       d.TTLSeconds,
		PolicyVersion:    d.PolicyVersion,
		EffectiveFromSeq: d.EffectiveFromSeq,
		ActorUserID:      d.ActorUserID,
		UpdatedAtMs:      d.UpdatedAtMs,
	}
}

// MongoStore is the production policy store of the conversation domain. It
// is required to behave exactly like MemoryStore, and the rules are asserted
// against the in-memory implementation. This implementation itself is only
// exercised when a real MongoDB instance is configured
// (RETENTION_MONGO_URI): the equivalence is a requirement, not a proven
// fact, until a shared conformance run covers both.
//
// It stores the whole version history, because the version that governs a
// sequence is decided by the effective boundary and a message is persisted
// after it was accepted.
type MongoStore struct {
	policies *mongo.Collection
}

var (
	_ Store           = (*MongoStore)(nil)
	_ GoverningReader = (*MongoStore)(nil)
)

// NewMongoStore prepares the collection and its indexes.
func NewMongoStore(db *mongo.Database) (*MongoStore, error) {
	if db == nil {
		return nil, ErrInvalidArgument
	}
	s := &MongoStore{policies: db.Collection(policyCollection)}
	ctx, cancel := context.WithTimeout(context.Background(), indexCreateTimeout)
	defer cancel()
	if _, err := s.policies.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			// A version is never reused, and the unique key is what makes two
			// concurrent changes unable to both win the same version.
			Keys:    bson.D{{Key: "conversation_id", Value: 1}, {Key: "policy_version", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{Keys: bson.D{{Key: "conversation_id", Value: 1}, {Key: "effective_from_seq", Value: 1}}},
	}); err != nil {
		return nil, wrapStoreFailure(err)
	}
	return s, nil
}

// current returns the newest stored version of one conversation.
func (s *MongoStore) current(ctx context.Context, conversationID string) (Policy, bool, error) {
	res := s.policies.FindOne(ctx,
		bson.M{"conversation_id": conversationID},
		options.FindOne().SetSort(bson.D{{Key: "policy_version", Value: -1}}),
	)
	if err := res.Err(); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return Policy{}, false, nil
		}
		// The store could not be queried: UNKNOWN / database failure.
		return Policy{}, false, wrapStoreFailure(err)
	}
	var d policyDoc
	if err := res.Decode(&d); err != nil {
		// The query succeeded but the stored document cannot be decoded:
		// UNKNOWN / data corruption.
		return Policy{}, false, wrapUnreadableRecord(err)
	}
	// A stored record that cannot be interpreted, or that belongs to another
	// conversation, must never be answered: Get, Version and Apply all fail
	// closed instead of computing on a record nobody can read.
	p, err := readable(conversationID, fromPolicyDoc(d))
	if err != nil {
		return Policy{}, false, err
	}
	return p, true, nil
}

// Get implements Reader.
func (s *MongoStore) Get(ctx context.Context, conversationID string) (Policy, error) {
	if conversationID == "" {
		return Policy{}, ErrInvalidArgument
	}
	p, ok, err := s.current(ctx, conversationID)
	if err != nil {
		return Policy{}, err
	}
	if !ok {
		return Policy{}, ErrNotFound
	}
	return p, nil
}

// Version implements Reader. It returns ErrNotFound when the conversation has
// no policy; under DEC-23 a missing record is UNKNOWN, never DISABLED, so a
// zero version is never returned as a successful answer.
func (s *MongoStore) Version(ctx context.Context, conversationID string) (int64, error) {
	if conversationID == "" {
		return 0, ErrInvalidArgument
	}
	p, ok, err := s.current(ctx, conversationID)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrNotFound
	}
	return p.PolicyVersion, nil
}

// Governing implements GoverningReader.
func (s *MongoStore) Governing(ctx context.Context, conversationID string, seq int64) (Policy, error) {
	if conversationID == "" || seq <= 0 {
		return Policy{}, ErrInvalidArgument
	}
	res := s.policies.FindOne(ctx,
		bson.M{
			"conversation_id":    conversationID,
			"effective_from_seq": bson.M{"$lte": seq},
		},
		options.FindOne().SetSort(bson.D{{Key: "policy_version", Value: -1}}),
	)
	if err := res.Err(); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			// No policy at all or no version at or below seq: UNKNOWN (missing),
			// never DISABLED.
			return Policy{}, ErrNotFound
		}
		// The store could not be queried: UNKNOWN / database failure.
		return Policy{}, wrapStoreFailure(err)
	}
	var d policyDoc
	if err := res.Decode(&d); err != nil {
		// The query succeeded but the stored document cannot be decoded:
		// UNKNOWN / data corruption.
		return Policy{}, wrapUnreadableRecord(err)
	}
	return resolveGoverning(conversationID, seq, fromPolicyDoc(d), true)
}

// Apply implements Store.
//
// The new version is inserted, never updated, so the content of an already
// stored version can never change. The unique key on (conversation,
// version) is what refuses two concurrent changes that both read the same
// version: the loser receives ErrVersionConflict and writes nothing.
//
// The effective boundary comes from the caller, exactly like MemoryStore: the
// conversation domain owns the sequence counter. A store that can read the
// authoritative maximum sequence itself must resolve it instead of trusting
// the caller.
func (s *MongoStore) Apply(ctx context.Context, c Change) (Policy, error) {
	if err := c.validate(); err != nil {
		return Policy{}, err
	}
	current, exists, err := s.current(ctx, c.ConversationID)
	if err != nil {
		return Policy{}, err
	}
	nextVersion := int64(1)
	previousBoundary := int64(0)
	if exists {
		if c.ExpectedVersion != current.PolicyVersion {
			return Policy{}, ErrVersionConflict
		}
		nextVersion = current.PolicyVersion + 1
		previousBoundary = current.EffectiveFromSeq
	} else if c.ExpectedVersion != 0 {
		return Policy{}, ErrVersionConflict
	}
	boundary := c.AuthoritativeMaxSeq + 1
	if boundary < previousBoundary {
		return Policy{}, ErrBoundaryMovedBackwards
	}
	p := Policy{
		ConversationID:   c.ConversationID,
		ConversationKind: c.ConversationKind,
		Enabled:          c.Enabled,
		Mode:             c.Mode,
		TTLSeconds:       c.TTLSeconds,
		PolicyVersion:    nextVersion,
		EffectiveFromSeq: boundary,
		ActorUserID:      c.ActorUserID,
		UpdatedAtMs:      c.NowMs,
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	if _, err := s.policies.InsertOne(ctx, toPolicyDoc(p)); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			// Another writer already created this version, so this change did
			// not read the current one.
			return Policy{}, ErrVersionConflict
		}
		return Policy{}, wrapStoreFailure(err)
	}
	return p, nil
}

// mongoReadOnly is the restricted view handed to the message service. It has
// no write method, so holding it cannot modify a conversation policy.
type mongoReadOnly struct {
	inner *MongoStore
}

// ReadOnly returns the restricted read-only view of this store.
func (s *MongoStore) ReadOnly() GoverningReader {
	return mongoReadOnly{inner: s}
}

// Get implements Reader.
func (r mongoReadOnly) Get(ctx context.Context, conversationID string) (Policy, error) {
	return r.inner.Get(ctx, conversationID)
}

// Version implements Reader.
func (r mongoReadOnly) Version(ctx context.Context, conversationID string) (int64, error) {
	return r.inner.Version(ctx, conversationID)
}

// Governing implements GoverningReader.
func (r mongoReadOnly) Governing(ctx context.Context, conversationID string, seq int64) (Policy, error) {
	return r.inner.Governing(ctx, conversationID, seq)
}
