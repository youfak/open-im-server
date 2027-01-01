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
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// The committed watermark rules asserted against the real storage. They are
// the same rules watermark_test.go asserts against MemoryStore; the suite is
// skipped unless OPENIM_LIFECYCLE_MONGO_URI is set.

// leakMongoAllocation simulates a process that allocated a version and wrote
// nothing at all.
func leakMongoAllocation(t *testing.T, s *MongoStore) int64 {
	t.Helper()
	ctx := context.Background()
	var doc metaDoc
	// The driver returns the document as it was before the update unless it is
	// told otherwise, so the allocated version must be read from the updated
	// document.
	err := s.meta.FindOneAndUpdate(ctx,
		bson.M{"_id": metaLedgerID},
		bson.M{"$inc": bson.M{"version": 1}},
		options.FindOneAndUpdate().SetReturnDocument(options.After),
	).Decode(&doc)
	if err != nil {
		t.Fatalf("leak an allocation: %v", err)
	}
	return doc.Version
}

func TestMongoCommittedVersionFollowsAppends(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	res, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != res.DeleteVersion {
		t.Fatalf("committed version = %d, want %d", committed, res.DeleteVersion)
	}
}

func TestMongoAppendFreezesWhileAVersionIsUndecided(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leaked := leakMongoAllocation(t, s)

	if _, err := s.Append(ctx, forEveryone("op2", 2)); !errors.Is(err, ErrVersionUndecided) {
		t.Fatalf("an undecided version must freeze new appends, got %v", err)
	}
	allocated, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if allocated != leaked {
		t.Fatalf("a refused append must not allocate a version: %d vs %d", allocated, leaked)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != leaked-1 {
		t.Fatalf("the watermark must stay below the undecided version: %d vs %d", committed, leaked-1)
	}
	// The window may not cross the undecided version either.
	if _, err := s.Compact(ctx, leaked+1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("compacting past the committed watermark must be refused, got %v", err)
	}
}

func TestMongoReplayOfAnUndecidedOperationNeedsWholeRecords(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}

	op := forEveryone("op2", 2, 3)
	version := leakMongoAllocation(t, s)
	// The operation record and only one of the two tombstones reached the
	// storage before the process stopped.
	if _, err := s.operations.InsertOne(ctx, operationDoc{
		OperationID:   op.OperationID,
		Fingerprint:   op.fingerprint(),
		DeleteVersion: version,
		CreatedAt:     op.NowMs,
	}); err != nil {
		t.Fatalf("insert the operation record: %v", err)
	}
	partial := op.tombstonesFor(version)[:1]
	docs := make([]interface{}, 0, len(partial))
	for _, tb := range partial {
		docs = append(docs, toDoc(tb))
	}
	if _, err := s.tombstones.InsertMany(ctx, docs); err != nil {
		t.Fatalf("insert the partial records: %v", err)
	}

	if _, err := s.Append(ctx, op); !errors.Is(err, ErrOperationPending) {
		t.Fatalf("an operation record without whole records must never report success, got %v", err)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != version-1 {
		t.Fatalf("a pending retry must not advance the watermark, got %d", committed)
	}

	// The missing record arrives, so the retry may complete the commit.
	if _, err := s.tombstones.InsertOne(ctx, toDoc(op.tombstonesFor(version)[1])); err != nil {
		t.Fatalf("insert the missing record: %v", err)
	}
	res, err := s.Append(ctx, op)
	if err != nil {
		t.Fatalf("a retry whose records are whole must complete the commit: %v", err)
	}
	if !res.Duplicate || res.DeleteVersion != version {
		t.Fatalf("a completed retry must return the original version, got %+v", res)
	}
	committed, err = s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != version {
		t.Fatalf("the completed retry must advance the watermark to %d, got %d", version, committed)
	}
}

func TestMongoVoidUndecidedVersionNeedsAbsentRecords(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2)
	version := leakMongoAllocation(t, s)
	// The process recorded the operation before it stopped, so a retry of it
	// finds the voided version instead of allocating a new one.
	if _, err := s.operations.InsertOne(ctx, operationDoc{
		OperationID:   op.OperationID,
		Fingerprint:   op.fingerprint(),
		DeleteVersion: version,
		CreatedAt:     op.NowMs,
	}); err != nil {
		t.Fatalf("insert the operation record: %v", err)
	}
	docs := make([]interface{}, 0, 1)
	for _, tb := range op.tombstonesFor(version) {
		docs = append(docs, toDoc(tb))
	}
	if _, err := s.tombstones.InsertMany(ctx, docs); err != nil {
		t.Fatalf("insert the records: %v", err)
	}

	if err := s.VoidUndecidedVersion(ctx, version); !errors.Is(err, ErrVoidRefused) {
		t.Fatalf("voiding a version whose records still exist must be refused, got %v", err)
	}

	if _, err := s.tombstones.DeleteMany(ctx, bson.M{"delete_version": version}); err != nil {
		t.Fatalf("remove the records: %v", err)
	}
	if err := s.VoidUndecidedVersion(ctx, version); err != nil {
		t.Fatalf("void: %v", err)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != version {
		t.Fatalf("a void must advance the watermark to %d, got %d", version, committed)
	}
	// A voided version is never reported as a completed operation.
	if _, err := s.Append(ctx, op); !errors.Is(err, ErrOperationPending) && !errors.Is(err, ErrVersionUndecided) {
		t.Fatalf("a voided version must never be reported as a completed operation, got %v", err)
	}
}

func TestMongoLedgerWithoutWatermarkFreezes(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	// A ledger written before the watermark existed cannot prove continuity.
	if _, err := s.meta.InsertOne(ctx, bson.M{
		"_id":             metaLedgerID,
		"version":         int64(4),
		"oldest_retained": int64(1),
	}); err != nil {
		t.Fatalf("insert a legacy ledger: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op1", 1)); !errors.Is(err, ErrWatermarkUnknown) {
		t.Fatalf("a ledger without a watermark must freeze, got %v", err)
	}
	if _, err := s.Compact(ctx, 2); !errors.Is(err, ErrWatermarkUnknown) {
		t.Fatalf("compaction must freeze as well, got %v", err)
	}
}
