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

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// The authoritative message expiry records and the rebuildable expiry task
// index are separate collections: the index can be lost and rebuilt from the
// records, and a record is never removed by the index.
const (
	expiryCollection     = "retention_expiry"
	expiryTaskCollection = "retention_expiry_task"
)

type expiryDoc struct {
	ConversationID string `bson:"conversation_id"`
	Seq            int64  `bson:"seq"`
	ExpiresAtMs    int64  `bson:"expires_at_ms"`
	PolicyID       string `bson:"policy_id"`
	PolicyVersion  int64  `bson:"policy_version"`
	Mode           int32  `bson:"mode"`
}

func toExpiryDoc(e Expiry) expiryDoc {
	return expiryDoc{
		ConversationID: e.conversationID,
		Seq:            e.seq,
		ExpiresAtMs:    e.expiresAtMs,
		PolicyID:       e.policyID,
		PolicyVersion:  e.policyVersion,
		Mode:           int32(e.mode),
	}
}

func fromExpiryDoc(d expiryDoc) (Expiry, error) {
	return storedExpiry(d.ConversationID, d.Seq, d.ExpiresAtMs, d.PolicyID, d.PolicyVersion, Mode(d.Mode))
}

type taskDoc struct {
	TaskID         string `bson:"task_id"`
	ConversationID string `bson:"conversation_id"`
	Seq            int64  `bson:"seq"`
	DueAtMs        int64  `bson:"due_at_ms"`
	PolicyVersion  int64  `bson:"policy_version"`
}

func toTaskDoc(t Task) taskDoc {
	return taskDoc{
		TaskID:         t.TaskID,
		ConversationID: t.ConversationID,
		Seq:            t.Seq,
		DueAtMs:        t.DueAtMs,
		PolicyVersion:  t.PolicyVersion,
	}
}

func fromTaskDoc(d taskDoc) Task {
	return Task{
		TaskID:         d.TaskID,
		ConversationID: d.ConversationID,
		Seq:            d.Seq,
		DueAtMs:        d.DueAtMs,
		PolicyVersion:  d.PolicyVersion,
	}
}

// MongoRecordStore is the production RecordStore of the message service.
type MongoRecordStore struct {
	records *mongo.Collection
}

var _ RecordStore = (*MongoRecordStore)(nil)

// NewMongoRecordStore prepares the collection and its indexes.
func NewMongoRecordStore(db *mongo.Database) (*MongoRecordStore, error) {
	if db == nil {
		return nil, ErrInvalidArgument
	}
	s := &MongoRecordStore{records: db.Collection(expiryCollection)}
	ctx, cancel := context.WithTimeout(context.Background(), indexCreateTimeout)
	defer cancel()
	if _, err := s.records.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			// One record per message: the identifier of a record is the
			// conversation and the sequence.
			Keys:    bson.D{{Key: "conversation_id", Value: 1}, {Key: "seq", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// load returns the records that already exist.
func (s *MongoRecordStore) load(ctx context.Context, docs []expiryDoc) (map[string]expiryDoc, error) {
	out := make(map[string]expiryDoc, len(docs))
	byConversation := make(map[string][]int64)
	for _, d := range docs {
		byConversation[d.ConversationID] = append(byConversation[d.ConversationID], d.Seq)
	}
	for conversationID, seqs := range byConversation {
		cur, err := s.records.Find(ctx, bson.M{
			"conversation_id": conversationID,
			"seq":             bson.M{"$in": seqs},
		})
		if err != nil {
			return nil, err
		}
		for cur.Next(ctx) {
			var d expiryDoc
			if err := cur.Decode(&d); err != nil {
				cur.Close(ctx)
				return nil, err
			}
			out[formatCursor(d.ConversationID, d.Seq)] = d
		}
		if err := cur.Err(); err != nil {
			cur.Close(ctx)
			return nil, err
		}
		cur.Close(ctx)
	}
	return out, nil
}

// Put implements RecordStore.
//
// Every conflict this call can detect is detected before anything is
// written, so a refused batch normally leaves the store exactly as it was.
//
// A concurrent writer can still insert a record between the check and the
// insert. The insert is then rejected by the unique key, the batch is
// re-read, and only an exact replay is accepted. In that window the records
// inserted before the conflicting one stay stored: the batch is refused but
// not undone. Those records were computed by this caller from an
// authoritative policy, they are never overwritten, and a record is only
// ever a deadline, so the window can neither create a wrong authority nor
// delete a message. It can leave a record behind that the caller believes
// was refused, which is why a refused batch must not be retried blindly.
func (s *MongoRecordStore) Put(ctx context.Context, records []Expiry) error {
	if len(records) == 0 {
		return nil
	}
	docs := make([]expiryDoc, 0, len(records))
	seen := make(map[string]expiryDoc, len(records))
	for _, e := range records {
		// The write side applies the same rules as the read side, so a record
		// that is stored can always be read back: an uninterpretable record, a
		// reserved mode and an identifier that does not match its own
		// conversation and version are all refused here.
		if !e.Valid() || !e.mode.Enabled() || !e.consistent() {
			return ErrInvalidArgument
		}
		d := toExpiryDoc(e)
		key := formatCursor(d.ConversationID, d.Seq)
		if prior, ok := seen[key]; ok && prior != d {
			return ErrRecordConflict
		}
		seen[key] = d
		docs = append(docs, d)
	}
	existing, err := s.load(ctx, docs)
	if err != nil {
		return err
	}
	pending := make([]any, 0, len(docs))
	for _, d := range docs {
		if prior, ok := existing[formatCursor(d.ConversationID, d.Seq)]; ok {
			if prior != d {
				return ErrRecordConflict
			}
			continue
		}
		pending = append(pending, d)
	}
	if len(pending) == 0 {
		return nil
	}
	if _, err := s.records.InsertMany(ctx, pending); err != nil {
		if !mongo.IsDuplicateKeyError(err) {
			return err
		}
		after, loadErr := s.load(ctx, docs)
		if loadErr != nil {
			return loadErr
		}
		for _, d := range docs {
			stored, ok := after[formatCursor(d.ConversationID, d.Seq)]
			if !ok || stored != d {
				return ErrRecordConflict
			}
		}
		return nil
	}
	return nil
}

// GetBySeqs implements RecordStore. It returns only the records that exist;
// a stored record that cannot be interpreted fails the whole call instead of
// being skipped.
func (s *MongoRecordStore) GetBySeqs(ctx context.Context, conversationID string, seqs []int64) ([]Expiry, error) {
	if conversationID == "" {
		return nil, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return nil, ErrInvalidArgument
		}
	}
	out := make([]Expiry, 0, len(seqs))
	if len(seqs) == 0 {
		return out, nil
	}
	cur, err := s.records.Find(ctx, bson.M{
		"conversation_id": conversationID,
		"seq":             bson.M{"$in": seqs},
	})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d expiryDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		e, err := fromExpiryDoc(d)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ScanExpiries implements ExpirySource. The scan is ordered by conversation
// then sequence, so a cursor is a position in that order and a rebuild is
// reproducible.
func (s *MongoRecordStore) ScanExpiries(ctx context.Context, cursor string, limit int) ([]Expiry, string, error) {
	if limit <= 0 {
		return nil, "", ErrInvalidArgument
	}
	filter := bson.M{}
	if cursor != "" {
		conversationID, seq, err := parseCursor(cursor)
		if err != nil {
			return nil, "", err
		}
		filter["$or"] = []bson.M{
			{"conversation_id": bson.M{"$gt": conversationID}},
			{"conversation_id": conversationID, "seq": bson.M{"$gt": seq}},
		}
	}
	cur, err := s.records.Find(ctx, filter,
		options.Find().
			SetSort(bson.D{{Key: "conversation_id", Value: 1}, {Key: "seq", Value: 1}}).
			SetLimit(int64(limit)),
	)
	if err != nil {
		return nil, "", err
	}
	defer cur.Close(ctx)
	out := make([]Expiry, 0, limit)
	var last expiryDoc
	for cur.Next(ctx) {
		var d expiryDoc
		if err := cur.Decode(&d); err != nil {
			return nil, "", err
		}
		e, err := fromExpiryDoc(d)
		if err != nil {
			return nil, "", err
		}
		out = append(out, e)
		last = d
	}
	if err := cur.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) == limit {
		// A full page may still be followed by more records.
		next = formatCursor(last.ConversationID, last.Seq)
	}
	return out, next, nil
}

// MongoTaskIndex is the production TaskIndex of the message service.
type MongoTaskIndex struct {
	tasks *mongo.Collection
}

var _ TaskIndex = (*MongoTaskIndex)(nil)

// NewMongoTaskIndex prepares the collection and its indexes.
func NewMongoTaskIndex(db *mongo.Database) (*MongoTaskIndex, error) {
	if db == nil {
		return nil, ErrInvalidArgument
	}
	i := &MongoTaskIndex{tasks: db.Collection(expiryTaskCollection)}
	ctx, cancel := context.WithTimeout(context.Background(), indexCreateTimeout)
	defer cancel()
	if _, err := i.tasks.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "task_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{Keys: bson.D{{Key: "due_at_ms", Value: 1}, {Key: "task_id", Value: 1}}},
	}); err != nil {
		return nil, err
	}
	return i, nil
}

func (i *MongoTaskIndex) load(ctx context.Context, docs []taskDoc) (map[string]taskDoc, error) {
	out := make(map[string]taskDoc, len(docs))
	if len(docs) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(docs))
	for _, d := range docs {
		ids = append(ids, d.TaskID)
	}
	cur, err := i.tasks.Find(ctx, bson.M{"task_id": bson.M{"$in": ids}})
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	for cur.Next(ctx) {
		var d taskDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		out[d.TaskID] = d
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Add implements TaskIndex. Every conflict this call can detect is detected
// before anything is written, so a refused batch normally writes nothing. A
// concurrent writer can still insert a task between the check and the
// insert; that case is re-read and only accepted when every task of the
// batch now matches. As in Put, the tasks inserted before a conflicting one
// stay stored in that window: a task only schedules work, and the deletion
// path re-reads the authoritative message, so a leftover task can never turn
// into a deletion.
func (i *MongoTaskIndex) Add(ctx context.Context, tasks []Task) error {
	_, err := i.add(ctx, tasks)
	return err
}

// add implements Add and reports how many tasks were actually inserted.
func (i *MongoTaskIndex) add(ctx context.Context, tasks []Task) (int, error) {
	docs := make([]taskDoc, 0, len(tasks))
	seen := make(map[string]taskDoc, len(tasks))
	for _, t := range tasks {
		if err := t.validate(); err != nil {
			return 0, err
		}
		d := toTaskDoc(t)
		if prior, ok := seen[d.TaskID]; ok && prior != d {
			return 0, ErrTaskConflict
		}
		seen[d.TaskID] = d
		docs = append(docs, d)
	}
	if len(docs) == 0 {
		return 0, nil
	}
	existing, err := i.load(ctx, docs)
	if err != nil {
		return 0, err
	}
	pending := make([]any, 0, len(docs))
	for _, d := range docs {
		if prior, ok := existing[d.TaskID]; ok {
			if prior != d {
				return 0, ErrTaskConflict
			}
			continue
		}
		pending = append(pending, d)
	}
	if len(pending) == 0 {
		return 0, nil
	}
	res, err := i.tasks.InsertMany(ctx, pending)
	if err != nil {
		if !mongo.IsDuplicateKeyError(err) {
			return 0, err
		}
		after, loadErr := i.load(ctx, docs)
		if loadErr != nil {
			return 0, loadErr
		}
		for _, d := range docs {
			stored, ok := after[d.TaskID]
			if !ok || stored != d {
				return 0, ErrTaskConflict
			}
		}
		// The batch was already stored by a concurrent writer, so nothing of
		// this call is new. A partially inserted batch also reports zero: the
		// count is the number of tasks this call created, and the tasks a
		// concurrent writer created are not counted twice.
		return 0, nil
	}
	return len(res.InsertedIDs), nil
}

// Due implements TaskIndex.
func (i *MongoTaskIndex) Due(ctx context.Context, nowMs int64, limit int) ([]Task, error) {
	if nowMs <= 0 || limit <= 0 {
		return nil, ErrInvalidArgument
	}
	cur, err := i.tasks.Find(ctx,
		bson.M{"due_at_ms": bson.M{"$lte": nowMs}},
		options.Find().
			SetSort(bson.D{{Key: "due_at_ms", Value: 1}, {Key: "task_id", Value: 1}}).
			SetLimit(int64(limit)),
	)
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)
	out := make([]Task, 0, limit)
	for cur.Next(ctx) {
		var d taskDoc
		if err := cur.Decode(&d); err != nil {
			return nil, err
		}
		t := fromTaskDoc(d)
		if err := t.validate(); err != nil {
			return nil, ErrUnreadableRecord
		}
		out = append(out, t)
	}
	if err := cur.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Complete implements TaskIndex. An unknown identifier is a no-op, so a
// retried completion never fails.
func (i *MongoTaskIndex) Complete(ctx context.Context, taskIDs []string) error {
	for _, id := range taskIDs {
		if id == "" {
			return ErrInvalidArgument
		}
	}
	if len(taskIDs) == 0 {
		return nil
	}
	_, err := i.tasks.DeleteMany(ctx, bson.M{"task_id": bson.M{"$in": taskIDs}})
	return err
}

// Rebuild implements TaskIndex. The paging rules are shared with every other
// index implementation.
func (i *MongoTaskIndex) Rebuild(ctx context.Context, src ExpirySource) (int, error) {
	return rebuildFrom(ctx, src, i.add)
}
