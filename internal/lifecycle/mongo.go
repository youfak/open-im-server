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

package lifecycle

import (
	"context"
	"errors"
	"sort"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// Collection names of the deletion ledger. They are deliberately separate
// from the message collections: a tombstone never carries the original body
// or an attachment secret.
const (
	tombstoneCollection = "lifecycle_tombstone"
	rangeCollection     = "lifecycle_range_tombstone"
	operationCollection = "lifecycle_operation"
	metaCollection      = "lifecycle_meta"
	metaLedgerID        = "ledger"
)

type tombstoneDoc struct {
	ConversationID string   `bson:"conversation_id"`
	Seq            int64    `bson:"seq"`
	ServerMsgID    string   `bson:"server_msg_id"`
	Scope          int32    `bson:"scope"`
	VisibleTo      []string `bson:"visible_to,omitempty"`
	Reason         int32    `bson:"reason"`
	DeleteVersion  int64    `bson:"delete_version"`
	DeletedAt      int64    `bson:"deleted_at"`
}

type rangeDoc struct {
	ConversationID string   `bson:"conversation_id"`
	FromSeq        int64    `bson:"from_seq"`
	ThroughSeq     int64    `bson:"through_seq"`
	Scope          int32    `bson:"scope"`
	VisibleTo      []string `bson:"visible_to,omitempty"`
	Reason         int32    `bson:"reason"`
	DeleteVersion  int64    `bson:"delete_version"`
	DeletedAt      int64    `bson:"deleted_at"`
}

type operationDoc struct {
	OperationID   string `bson:"operation_id"`
	Fingerprint   string `bson:"fingerprint"`
	DeleteVersion int64  `bson:"delete_version"`
	CreatedAt     int64  `bson:"created_at"`
}

type metaDoc struct {
	ID             string `bson:"_id"`
	Version        int64  `bson:"version"`
	OldestRetained int64  `bson:"oldest_retained"`
}

// MongoStore is the production Store. It must behave exactly like
// MemoryStore: the rules are asserted against the in-memory implementation
// and deployments run this one.
type MongoStore struct {
	tombstones *mongo.Collection
	ranges     *mongo.Collection
	operations *mongo.Collection
	meta       *mongo.Collection
}

var _ Store = (*MongoStore)(nil)

// NewMongoStore prepares the collections and their indexes.
func NewMongoStore(db *mongo.Database) (*MongoStore, error) {
	if db == nil {
		return nil, ErrInvalidArgument
	}
	s := &MongoStore{
		tombstones: db.Collection(tombstoneCollection),
		ranges:     db.Collection(rangeCollection),
		operations: db.Collection(operationCollection),
		meta:       db.Collection(metaCollection),
	}
	ctx := context.Background()
	if _, err := s.tombstones.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "conversation_id", Value: 1}, {Key: "seq", Value: 1}}},
		{Keys: bson.D{{Key: "conversation_id", Value: 1}, {Key: "delete_version", Value: 1}}},
		{Keys: bson.D{{Key: "delete_version", Value: 1}}},
	}); err != nil {
		return nil, err
	}
	if _, err := s.ranges.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "conversation_id", Value: 1}, {Key: "from_seq", Value: 1}}},
		{Keys: bson.D{{Key: "conversation_id", Value: 1}, {Key: "delete_version", Value: 1}}},
		{Keys: bson.D{{Key: "delete_version", Value: 1}}},
	}); err != nil {
		return nil, err
	}
	// The operation identifier is the idempotency key, so it must be unique.
	if _, err := s.operations.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "operation_id", Value: 1}},
		Options: options.Index().SetUnique(true),
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func toDoc(t Tombstone) tombstoneDoc {
	return tombstoneDoc{
		ConversationID: t.ConversationID,
		Seq:            t.Seq,
		ServerMsgID:    t.ServerMsgID,
		Scope:          int32(t.Scope),
		VisibleTo:      t.VisibleTo,
		Reason:         int32(t.Reason),
		DeleteVersion:  t.DeleteVersion,
		DeletedAt:      t.DeletedAt,
	}
}

func toRangeDoc(r RangeTombstone) rangeDoc {
	return rangeDoc{
		ConversationID: r.ConversationID,
		FromSeq:        r.From,
		ThroughSeq:     r.Through,
		Scope:          int32(r.Scope),
		VisibleTo:      r.VisibleTo,
		Reason:         int32(r.Reason),
		DeleteVersion:  r.DeleteVersion,
		DeletedAt:      r.DeletedAt,
	}
}

func fromRangeDoc(d rangeDoc) RangeTombstone {
	return RangeTombstone{
		ConversationID: d.ConversationID,
		From:           d.FromSeq,
		Through:        d.ThroughSeq,
		Scope:          Scope(d.Scope),
		VisibleTo:      d.VisibleTo,
		Reason:         Reason(d.Reason),
		DeleteVersion:  d.DeleteVersion,
		DeletedAt:      d.DeletedAt,
	}
}

func fromDoc(d tombstoneDoc) Tombstone {
	return Tombstone{
		ConversationID: d.ConversationID,
		Seq:            d.Seq,
		ServerMsgID:    d.ServerMsgID,
		Scope:          Scope(d.Scope),
		VisibleTo:      d.VisibleTo,
		Reason:         Reason(d.Reason),
		DeleteVersion:  d.DeleteVersion,
		DeletedAt:      d.DeletedAt,
	}
}

// readMeta returns the ledger counters. A missing ledger means nothing was
// ever recorded, and the retention window starts at one.
func (s *MongoStore) readMeta(ctx context.Context) (metaDoc, error) {
	var doc metaDoc
	err := s.meta.FindOne(ctx, bson.M{"_id": metaLedgerID}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return metaDoc{ID: metaLedgerID, OldestRetained: 1}, nil
	}
	if err != nil {
		return metaDoc{}, err
	}
	if doc.OldestRetained <= 0 {
		doc.OldestRetained = 1
	}
	return doc, nil
}

// nextVersion allocates the next delete version. A version is never reused
// and never decreases; a gap is possible when an operation is rolled back.
func (s *MongoStore) nextVersion(ctx context.Context) (int64, error) {
	opts := options.FindOneAndUpdate().SetUpsert(true).SetReturnDocument(options.After)
	var doc metaDoc
	err := s.meta.FindOneAndUpdate(ctx,
		bson.M{"_id": metaLedgerID},
		bson.M{"$inc": bson.M{"version": 1}, "$setOnInsert": bson.M{"oldest_retained": 1}},
		opts).Decode(&doc)
	if err != nil {
		return 0, err
	}
	return doc.Version, nil
}

// replay returns the recorded result of an operation identifier.
func (s *MongoStore) replay(ctx context.Context, op Operation, fingerprint string) (Result, bool, error) {
	var rec operationDoc
	err := s.operations.FindOne(ctx, bson.M{"operation_id": op.OperationID}).Decode(&rec)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, err
	}
	if rec.Fingerprint != fingerprint {
		return Result{}, false, ErrOperationConflict
	}
	return Result{
		DeleteVersion: rec.DeleteVersion,
		Tombstones:    copyTombstones(op.tombstonesFor(rec.DeleteVersion)),
		Ranges:        copyRanges(op.rangesFor(rec.DeleteVersion)),
		Duplicate:     true,
	}, true, nil
}

// Append implements Store.
//
// The operation record is written before the tombstones, because an
// operation record without its tombstones would make a replay report
// success for a deletion that never happened. If the tombstones cannot be
// written, both are removed again, so a failed operation writes nothing
// that a later replay could mistake for a completed deletion.
func (s *MongoStore) Append(ctx context.Context, op Operation) (Result, error) {
	if err := op.Validate(); err != nil {
		return Result{}, err
	}
	fingerprint := op.fingerprint()
	if res, ok, err := s.replay(ctx, op, fingerprint); err != nil {
		return Result{}, err
	} else if ok {
		return res, nil
	}

	version, err := s.nextVersion(ctx)
	if err != nil {
		return Result{}, err
	}
	rec := operationDoc{
		OperationID:   op.OperationID,
		Fingerprint:   fingerprint,
		DeleteVersion: version,
		CreatedAt:     op.NowMs,
	}
	if _, err := s.operations.InsertOne(ctx, rec); err != nil {
		if mongo.IsDuplicateKeyError(err) {
			// A concurrent request already recorded this operation identifier.
			res, ok, replayErr := s.replay(ctx, op, fingerprint)
			if replayErr != nil {
				return Result{}, replayErr
			}
			if ok {
				return res, nil
			}
		}
		return Result{}, err
	}

	tombstones := op.tombstonesFor(version)
	ranges := op.rangesFor(version)
	docs := make([]interface{}, 0, len(tombstones))
	for _, t := range tombstones {
		docs = append(docs, toDoc(t))
	}
	rangeDocs := make([]interface{}, 0, len(ranges))
	for _, r := range ranges {
		rangeDocs = append(rangeDocs, toRangeDoc(r))
	}
	rollback := func() {
		_, _ = s.tombstones.DeleteMany(ctx, bson.M{"delete_version": version})
		_, _ = s.ranges.DeleteMany(ctx, bson.M{"delete_version": version})
		_, _ = s.operations.DeleteOne(ctx, bson.M{"operation_id": op.OperationID})
	}
	if len(docs) > 0 {
		if _, err := s.tombstones.InsertMany(ctx, docs); err != nil {
			rollback()
			return Result{}, err
		}
	}
	if len(rangeDocs) > 0 {
		if _, err := s.ranges.InsertMany(ctx, rangeDocs); err != nil {
			rollback()
			return Result{}, err
		}
	}
	return Result{DeleteVersion: version, Tombstones: copyTombstones(tombstones), Ranges: copyRanges(ranges)}, nil
}

// Hidden implements Store. On any error the caller must not treat a message
// as visible.
func (s *MongoStore) Hidden(ctx context.Context, conversationID string, userID string, seqs []int64) (map[int64]bool, error) {
	if conversationID == "" || userID == "" {
		return nil, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return nil, ErrInvalidArgument
		}
	}
	hidden := make(map[int64]bool, len(seqs))
	if len(seqs) == 0 {
		return hidden, nil
	}
	cur, err := s.tombstones.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"seq":             bson.M{"$in": seqs},
	})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d tombstoneDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		if fromDoc(d).Hides(userID) {
			hidden[d.Seq] = true
		}
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	// A cleared history is one range record, so it is evaluated here instead
	// of being expanded into one record per message. Every record of the
	// conversation is read and checked, exactly like MemoryStore: filtering
	// in the database would skip a corrupt record that happens not to
	// overlap the requested sequences, and the two implementations must
	// behave identically.
	rcur, err := s.ranges.Find(ctx, bson.M{"conversation_id": conversationID})
	if err != nil {
		return nil, err
	}
	defer rcur.Close(ctx)
	for rcur.Next(ctx) {
		var d rangeDoc
		if err := rcur.Decode(&d); err != nil {
			return nil, err
		}
		r := fromRangeDoc(d)
		if !r.Valid() {
			return nil, ErrUnreadableRecord
		}
		for _, seq := range seqs {
			if r.Hides(seq, userID) {
				hidden[seq] = true
			}
		}
	}
	if err := rcur.Err(); err != nil {
		return nil, err
	}
	return hidden, nil
}

// HiddenForEveryone implements Store. It answers for a caller that has no
// user view of its own, so it never applies another account private
// deletion. On any error the caller must not treat the message as visible.
func (s *MongoStore) HiddenForEveryone(ctx context.Context, conversationID string, seqs []int64) (map[int64]bool, error) {
	if conversationID == "" {
		return nil, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return nil, ErrInvalidArgument
		}
	}
	hidden := make(map[int64]bool, len(seqs))
	if len(seqs) == 0 {
		return hidden, nil
	}
	cur, err := s.tombstones.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"seq":             bson.M{"$in": seqs},
	})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d tombstoneDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		if fromDoc(d).HidesEveryone() {
			hidden[d.Seq] = true
		}
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	// Every range of the conversation is read and checked, exactly like
	// MemoryStore, so a corrupt record cannot pass as visible.
	rcur, err := s.ranges.Find(ctx, bson.M{"conversation_id": conversationID})
	if err != nil {
		return nil, err
	}
	defer rcur.Close(ctx)
	for rcur.Next(ctx) {
		var d rangeDoc
		if err := rcur.Decode(&d); err != nil {
			return nil, err
		}
		r := fromRangeDoc(d)
		if !r.Valid() {
			return nil, ErrUnreadableRecord
		}
		if !r.HidesEveryone() {
			continue
		}
		for _, seq := range seqs {
			if seq >= r.From && seq <= r.Through {
				hidden[seq] = true
			}
		}
	}
	if err := rcur.Err(); err != nil {
		return nil, err
	}
	return hidden, nil
}

// HiddenCount implements Store. It counts the distinct sequences of the
// closed interval [from, through] hidden from userID, bounded by the
// conversation records rather than by the interval width, and it never
// modifies the ledger.
func (s *MongoStore) HiddenCount(ctx context.Context, conversationID string, userID string, from, through int64) (int64, error) {
	if conversationID == "" || userID == "" || from <= 0 {
		return 0, ErrInvalidArgument
	}
	if from > through {
		return 0, nil
	}

	intervals := make([]seqInterval, 0)
	// Every range record of the conversation is read and checked, exactly
	// like MemoryStore and Hidden: a corrupt record cannot pass as visible.
	rcur, err := s.ranges.Find(ctx, bson.M{"conversation_id": conversationID})
	if err != nil {
		return 0, err
	}
	defer rcur.Close(ctx)
	for rcur.Next(ctx) {
		var d rangeDoc
		if err := rcur.Decode(&d); err != nil {
			return 0, err
		}
		r := fromRangeDoc(d)
		if !r.Valid() {
			return 0, ErrUnreadableRecord
		}
		if !r.HidesUser(userID) {
			continue
		}
		lo := r.From
		if lo < from {
			lo = from
		}
		hi := r.Through
		if hi > through {
			hi = through
		}
		if lo <= hi {
			intervals = append(intervals, seqInterval{from: lo, through: hi})
		}
	}
	if err := rcur.Err(); err != nil {
		return 0, err
	}

	cur, err := s.tombstones.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"seq":             bson.M{"$gte": from, "$lte": through},
	})
	if err != nil {
		return 0, err
	}
	defer cur.Close(ctx)
	singles := make([]int64, 0)
	for cur.Next(ctx) {
		var d tombstoneDoc
		if err := cur.Decode(&d); err != nil {
			return 0, err
		}
		if fromDoc(d).Hides(userID) {
			singles = append(singles, d.Seq)
		}
	}
	if err := cur.Err(); err != nil {
		return 0, err
	}
	return countHiddenUnion(intervals, singles), nil
}

// List implements Store. A page never splits one version.
func (s *MongoStore) List(ctx context.Context, conversationID string, userID string, sinceDeleteVersion int64, limit int) (Page, error) {
	if conversationID == "" || userID == "" {
		return Page{}, ErrInvalidArgument
	}
	if sinceDeleteVersion < 0 {
		return Page{}, ErrInvalidArgument
	}
	if limit <= 0 || limit > MaxPageLimit {
		return Page{}, ErrInvalidArgument
	}
	meta, err := s.readMeta(ctx)
	if err != nil {
		return Page{}, err
	}
	page := Page{
		DeleteVersion:     sinceDeleteVersion,
		NextSince:         sinceDeleteVersion,
		NeedsFullSnapshot: sinceDeleteVersion+1 < meta.OldestRetained,
	}
	opts := options.Find().SetSort(bson.D{{Key: "delete_version", Value: 1}, {Key: "seq", Value: 1}})
	cur, err := s.tombstones.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"delete_version":  bson.M{"$gt": sinceDeleteVersion},
	}, opts)
	if err != nil {
		return Page{}, err
	}
	defer cur.Close(ctx)

	var versions []int64
	grouped := make(map[int64][]Tombstone)
	groupedRanges := make(map[int64][]RangeTombstone)
	seenVersion := make(map[int64]bool)
	addVersion := func(version int64) {
		if !seenVersion[version] {
			seenVersion[version] = true
			versions = append(versions, version)
		}
	}
	for cur.Next(ctx) {
		var d tombstoneDoc
		if err := cur.Decode(&d); err != nil {
			return Page{}, err
		}
		t := fromDoc(d)
		if !t.Hides(userID) {
			continue
		}
		addVersion(t.DeleteVersion)
		grouped[t.DeleteVersion] = append(grouped[t.DeleteVersion], t)
	}
	if err := cur.Err(); err != nil {
		return Page{}, err
	}

	// Every record of the conversation is read and checked before the cursor
	// is applied, exactly like MemoryStore.
	rcur, err := s.ranges.Find(ctx, bson.M{"conversation_id": conversationID},
		options.Find().SetSort(bson.D{{Key: "delete_version", Value: 1}, {Key: "from_seq", Value: 1}}))
	if err != nil {
		return Page{}, err
	}
	defer rcur.Close(ctx)
	for rcur.Next(ctx) {
		var d rangeDoc
		if err := rcur.Decode(&d); err != nil {
			return Page{}, err
		}
		r := fromRangeDoc(d)
		if !r.Valid() {
			return Page{}, ErrUnreadableRecord
		}
		if r.DeleteVersion <= sinceDeleteVersion {
			continue
		}
		if !r.HidesUser(userID) {
			continue
		}
		addVersion(r.DeleteVersion)
		groupedRanges[r.DeleteVersion] = append(groupedRanges[r.DeleteVersion], r)
	}
	if err := rcur.Err(); err != nil {
		return Page{}, err
	}
	// The two record kinds live in two collections, so the versions are
	// sorted instead of trusting the order the cursors returned.
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })

	for i, version := range versions {
		group := grouped[version]
		groupRanges := groupedRanges[version]
		size := len(page.Tombstones) + len(page.Ranges)
		// A version larger than the limit is still returned whole.
		if size > 0 && size+len(group)+len(groupRanges) > limit {
			page.HasMore = true
			break
		}
		page.Tombstones = append(page.Tombstones, group...)
		page.Ranges = append(page.Ranges, groupRanges...)
		page.DeleteVersion = version
		page.NextSince = version
		if i == len(versions)-1 {
			page.HasMore = false
		}
	}
	return page, nil
}

// CurrentVersion implements Store.
func (s *MongoStore) CurrentVersion(ctx context.Context) (int64, error) {
	meta, err := s.readMeta(ctx)
	if err != nil {
		return 0, err
	}
	return meta.Version, nil
}

// Compact implements Store. The window only moves forward and an operation
// record is never removed, because removing one would let a replayed
// operation write a second tombstone for the same deletion.
func (s *MongoStore) Compact(ctx context.Context, keepFromVersion int64) (int, error) {
	if keepFromVersion < 0 {
		return 0, ErrInvalidArgument
	}
	meta, err := s.readMeta(ctx)
	if err != nil {
		return 0, err
	}
	if keepFromVersion > meta.Version+1 {
		return 0, ErrInvalidArgument
	}
	if keepFromVersion <= meta.OldestRetained {
		return 0, nil
	}
	res, err := s.tombstones.DeleteMany(ctx, bson.M{"delete_version": bson.M{"$lt": keepFromVersion}})
	if err != nil {
		return 0, err
	}
	rangeRes, err := s.ranges.DeleteMany(ctx, bson.M{"delete_version": bson.M{"$lt": keepFromVersion}})
	if err != nil {
		return 0, err
	}
	if _, err := s.meta.UpdateOne(ctx,
		bson.M{"_id": metaLedgerID},
		bson.M{"$max": bson.M{"oldest_retained": keepFromVersion}},
	); err != nil {
		return 0, err
	}
	return int(res.DeletedCount) + int(rangeRes.DeletedCount), nil
}
