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
	// CommittedVersion is the continuous committed watermark: every version
	// up to it is either committed or authoritatively void. A ledger written
	// before the watermark existed carries no value, which is not the same as
	// zero, because continuity cannot be proven for it and the write paths
	// must freeze instead of guessing.
	CommittedVersion *int64 `bson:"committed_version,omitempty"`
	// VoidVersions are the versions an operator authoritatively abandoned.
	// A voided version is never reported as a completed operation.
	VoidVersions []int64 `bson:"void_versions,omitempty"`
}

// MongoStore is the production Store. It follows the same rules as
// MemoryStore, and the rules are asserted against the in-memory
// implementation, but the two are not equivalent in every respect: this store
// writes one collection at a time and reads the retention window and the
// records in separate round trips, so the concurrency guarantees documented on
// Append, List and Compact hold only for MemoryStore.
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
		// Nothing was ever recorded, so the watermark is known and empty.
		zero := int64(0)
		return metaDoc{ID: metaLedgerID, OldestRetained: 1, CommittedVersion: &zero}, nil
	}
	if err != nil {
		return metaDoc{}, err
	}
	if doc.OldestRetained <= 0 {
		doc.OldestRetained = 1
	}
	return doc, nil
}

// ensureMeta creates the ledger document with a known watermark. It never
// changes an existing ledger.
func (s *MongoStore) ensureMeta(ctx context.Context) error {
	_, err := s.meta.UpdateOne(ctx,
		bson.M{"_id": metaLedgerID},
		bson.M{"$setOnInsert": bson.M{
			"version":           int64(0),
			"committed_version": int64(0),
			"oldest_retained":   int64(1),
			"void_versions":     bson.A{},
		}},
		options.Update().SetUpsert(true),
	)
	return err
}

// allocateVersion allocates the next delete version, and only when no earlier
// version is undecided: the condition is evaluated on the ledger document
// itself, so it is authoritative against a concurrent allocation.
//
// A version is never reused and never decreases.
func (s *MongoStore) allocateVersion(ctx context.Context) (int64, error) {
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var doc metaDoc
	err := s.meta.FindOneAndUpdate(ctx,
		bson.M{
			"_id":   metaLedgerID,
			"$expr": bson.M{"$eq": bson.A{"$version", "$committed_version"}},
		},
		bson.M{"$inc": bson.M{"version": 1}},
		opts).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return 0, ErrVersionUndecided
	}
	if err != nil {
		return 0, err
	}
	return doc.Version, nil
}

// commitVersion advances the committed watermark to version. The condition is
// the authoritative mutex between committing a version and moving the
// retention window: a version that the window already passed, or that was
// voided, can never be committed.
func (s *MongoStore) commitVersion(ctx context.Context, version int64) error {
	res, err := s.meta.UpdateOne(ctx,
		bson.M{
			"_id":               metaLedgerID,
			"version":           version,
			"committed_version": version - 1,
			"oldest_retained":   bson.M{"$lte": version},
			"void_versions":     bson.M{"$ne": version},
		},
		bson.M{"$set": bson.M{"committed_version": version}},
	)
	if err != nil {
		return err
	}
	if res.ModifiedCount != 1 {
		return ErrOperationPending
	}
	return nil
}

// recordsWhole reports whether every record the operation must have written
// for version is stored, and nothing else is stored for it.
func (s *MongoStore) recordsWhole(ctx context.Context, op Operation, version int64) (bool, error) {
	wantTombstones := op.tombstonesFor(version)
	wantRanges := op.rangesFor(version)

	cur, err := s.tombstones.Find(ctx, bson.M{"delete_version": version})
	if err != nil {
		return false, err
	}
	defer cur.Close(ctx)
	storedTombstones := make([]Tombstone, 0, len(wantTombstones))
	for cur.Next(ctx) {
		var d tombstoneDoc
		if err := cur.Decode(&d); err != nil {
			return false, err
		}
		storedTombstones = append(storedTombstones, fromDoc(d))
	}
	if err := cur.Err(); err != nil {
		return false, err
	}

	rcur, err := s.ranges.Find(ctx, bson.M{"delete_version": version})
	if err != nil {
		return false, err
	}
	defer rcur.Close(ctx)
	storedRanges := make([]RangeTombstone, 0, len(wantRanges))
	for rcur.Next(ctx) {
		var d rangeDoc
		if err := rcur.Decode(&d); err != nil {
			return false, err
		}
		storedRanges = append(storedRanges, fromRangeDoc(d))
	}
	if err := rcur.Err(); err != nil {
		return false, err
	}

	if len(storedTombstones) != len(wantTombstones) || len(storedRanges) != len(wantRanges) {
		return false, nil
	}
	for _, want := range wantTombstones {
		if !containsTombstone(storedTombstones, want) {
			return false, nil
		}
	}
	for _, want := range wantRanges {
		if !containsRange(storedRanges, want) {
			return false, nil
		}
	}
	return true, nil
}

// replay returns the recorded result of an operation identifier.
//
// The operation record alone is not evidence that the deletion happened. The
// version must be committed; a version that is not committed yet may only be
// completed when every record of it is stored, and a voided version is never
// reported as a completed operation.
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
	meta, err := s.readMeta(ctx)
	if err != nil {
		return Result{}, false, err
	}
	if meta.CommittedVersion == nil {
		return Result{}, false, ErrWatermarkUnknown
	}
	version := rec.DeleteVersion
	if containsVersion(meta.VoidVersions, version) {
		return Result{}, false, ErrOperationPending
	}
	if version > *meta.CommittedVersion {
		whole, err := s.recordsWhole(ctx, op, version)
		if err != nil {
			return Result{}, false, err
		}
		if !whole {
			return Result{}, false, ErrOperationPending
		}
		if err := s.commitVersion(ctx, version); err != nil {
			return Result{}, false, err
		}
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
// The records are written first and the version is committed afterwards. An
// operation that cannot be committed is never rolled back into nothing: the
// operation record and whatever was written stay as a pending intent, the
// version stays undecided, and no later operation is added above it. A retry
// whose records turn out to be whole still completes the commit. A version that
// was allocated and never written can be voided with evidence; a version whose
// records were written only in part can neither be committed nor voided, so the
// ledger stays frozen until a recovery that does not exist yet is designed and
// authorised. A deletion is therefore never reported as completed unless the
// committed watermark proves it.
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

	if err := s.ensureMeta(ctx); err != nil {
		return Result{}, err
	}
	meta, err := s.readMeta(ctx)
	if err != nil {
		return Result{}, err
	}
	if meta.CommittedVersion == nil {
		// Continuity cannot be proven for a ledger written before the
		// watermark existed, so nothing may be added to it.
		return Result{}, ErrWatermarkUnknown
	}

	version, err := s.allocateVersion(ctx)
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
			// A concurrent request already recorded this operation identifier, so
			// nothing was written for the version this call allocated. That is
			// authoritative evidence that the version is empty, and it may be
			// voided instead of freezing the ledger. VoidUndecidedVersion
			// re-checks that emptiness itself, with a zero record count for the
			// version and one conditional update, so a version that has records
			// is never voided here.
			if voidErr := s.VoidUndecidedVersion(ctx, version); voidErr != nil {
				return Result{}, voidErr
			}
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
	if len(docs) > 0 {
		if _, err := s.tombstones.InsertMany(ctx, docs); err != nil {
			return Result{}, err
		}
	}
	if len(rangeDocs) > 0 {
		if _, err := s.ranges.InsertMany(ctx, rangeDocs); err != nil {
			return Result{}, err
		}
	}
	if err := s.commitVersion(ctx, version); err != nil {
		return Result{}, err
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

// List implements Store. A page never splits one version, and only versions
// at or below the committed watermark are listed.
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
	if meta.CommittedVersion == nil {
		// Continuity cannot be proven for this ledger, so no record may be
		// listed as complete.
		return Page{}, ErrWatermarkUnknown
	}
	watermark := *meta.CommittedVersion
	page := Page{
		DeleteVersion:     sinceDeleteVersion,
		NextSince:         sinceDeleteVersion,
		NeedsFullSnapshot: sinceDeleteVersion+1 < meta.OldestRetained,
	}
	opts := options.Find().SetSort(bson.D{{Key: "delete_version", Value: 1}, {Key: "seq", Value: 1}})
	cur, err := s.tombstones.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"delete_version":  bson.M{"$gt": sinceDeleteVersion, "$lte": watermark},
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
		if r.DeleteVersion > watermark {
			// A version whose records were written but not committed yet is
			// skipped, so the caller can never advance its cursor past it.
			continue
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
	if meta.CommittedVersion == nil {
		return 0, ErrWatermarkUnknown
	}
	// The window may never move past the committed watermark plus one:
	// deleting the records of a version that is not committed yet would
	// destroy evidence whose outcome is still unknown.
	if keepFromVersion > *meta.CommittedVersion+1 {
		return 0, ErrInvalidArgument
	}
	if keepFromVersion <= meta.OldestRetained {
		return 0, nil
	}
	// The window moves before the records are reclaimed, and only against the
	// state it was checked against, so a reader that reads the window after
	// this update is told to take a full snapshot. This does not close the race
	// for a reader that read the window before it: List reads the window and
	// the records in separate round trips, so such a reader can still see the
	// old window and then find the records gone. Closing that needs a single
	// atomic read, which this store does not have.
	//
	// This implements only the window-before-reclaim ordering of ADR 0133
	// section 4.5. The independent deletion evidence and the authoritative
	// full snapshot its first two steps require do not exist in this
	// repository, so the protection gap is not closed here.
	windowRes, err := s.meta.UpdateOne(ctx,
		bson.M{
			"_id":               metaLedgerID,
			"committed_version": *meta.CommittedVersion,
			"oldest_retained":   meta.OldestRetained,
		},
		bson.M{"$max": bson.M{"oldest_retained": keepFromVersion}},
	)
	if err != nil {
		return 0, err
	}
	if windowRes.ModifiedCount != 1 {
		return 0, ErrWindowChanged
	}
	res, err := s.tombstones.DeleteMany(ctx, bson.M{"delete_version": bson.M{"$lt": keepFromVersion}})
	if err != nil {
		return 0, err
	}
	rangeRes, err := s.ranges.DeleteMany(ctx, bson.M{"delete_version": bson.M{"$lt": keepFromVersion}})
	if err != nil {
		return 0, err
	}
	return int(res.DeletedCount) + int(rangeRes.DeletedCount), nil
}
