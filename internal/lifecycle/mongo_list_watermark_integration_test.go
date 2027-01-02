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
)

// The List watermark rules asserted against the real storage. They are the
// same rules list_watermark_test.go asserts against MemoryStore; the suite is
// skipped unless OPENIM_LIFECYCLE_MONGO_URI is set.

func TestMongoListSkipsUncommittedVersion(t *testing.T) {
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

	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Tombstones) != 1 || page.Tombstones[0].Seq != 1 {
		t.Fatalf("an uncommitted version must not be listed, got %+v", page.Tombstones)
	}
	if page.DeleteVersion != 1 || page.NextSince != 1 || page.HasMore {
		t.Fatalf("the cursor must stay at the committed watermark 1, got %+v", page)
	}
	empty, err := s.List(ctx, "c1", "u1", 1, 10)
	if err != nil {
		t.Fatalf("list from cursor: %v", err)
	}
	if len(empty.Tombstones) != 0 || empty.DeleteVersion != 1 || empty.NextSince != 1 || empty.HasMore {
		t.Fatalf("an uncommitted version must stay invisible, got %+v", empty)
	}

	// The missing record arrives, so the retry commits the version and the next
	// pull returns it whole.
	if _, err := s.tombstones.InsertOne(ctx, toDoc(op.tombstonesFor(version)[1])); err != nil {
		t.Fatalf("insert the missing record: %v", err)
	}
	if _, err := s.Append(ctx, op); err != nil {
		t.Fatalf("complete the commit: %v", err)
	}
	after, err := s.List(ctx, "c1", "u1", 1, 10)
	if err != nil {
		t.Fatalf("list after commit: %v", err)
	}
	if len(after.Tombstones) != 2 || after.DeleteVersion != version || after.NextSince != version || after.HasMore {
		t.Fatalf("a committed version must be listed whole, got %+v", after)
	}
}

func TestMongoListWithoutWatermarkFreezes(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.tombstones.InsertOne(ctx, tombstoneDoc{
		ConversationID: "c1",
		Seq:            1,
		Scope:          int32(ScopeForEveryone),
		Reason:         int32(ReasonUserDeleted),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	// A ledger written before the watermark existed cannot prove continuity.
	if _, err := s.meta.InsertOne(ctx, bson.M{
		"_id":             metaLedgerID,
		"version":         int64(1),
		"oldest_retained": int64(1),
	}); err != nil {
		t.Fatalf("insert a legacy ledger: %v", err)
	}
	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if !errors.Is(err, ErrWatermarkUnknown) {
		t.Fatalf("a ledger without a watermark must refuse List, got %v", err)
	}
	if len(page.Tombstones) != 0 || len(page.Ranges) != 0 {
		t.Fatalf("no record may be listed when continuity cannot be proven, got %+v", page)
	}
}
