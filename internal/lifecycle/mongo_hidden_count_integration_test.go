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

func TestMongoHiddenCountCountsSingleAndRangeRecordsOnce(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	memory := NewMemoryStore()

	operationList := []Operation{
		clearForEveryone("op1", 1, 10),
		forEveryone("op2", 5, 12),
		forMe("op3", 20),
	}
	for _, op := range operationList {
		if _, err := s.Append(ctx, op); err != nil {
			t.Fatalf("append %s: %v", op.OperationID, err)
		}
		if _, err := memory.Append(ctx, op); err != nil {
			t.Fatalf("memory append %s: %v", op.OperationID, err)
		}
	}

	// The actor sees the union of 1..10, seq 12 and seq 20 in 1..30: 11 + 1 = 12.
	got, err := s.HiddenCount(ctx, "c1", "u1", 1, 30)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 12 {
		t.Fatalf("a sequence covered by both a range and a single record must be counted once, got %d", got)
	}
	// The other party keeps the private deletion at seq 20.
	got, err = s.HiddenCount(ctx, "c1", "u2", 1, 30)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 11 {
		t.Fatalf("a private deletion must not be counted for another account, got %d", got)
	}
	// Clipping to 8..12 hides 8, 9 and 10 from the range and 12 from the
	// single record. Seq 11 is not covered by any record and stays visible,
	// so the union is 4 distinct sequences, not the width of the interval.
	got, err = s.HiddenCount(ctx, "c1", "u1", 8, 12)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 4 {
		t.Fatalf("8..12 must count the 4 hidden sequences 8, 9, 10 and 12 once each with seq 11 visible, got %d", got)
	}
	hidden, err := s.Hidden(ctx, "c1", "u1", []int64{8, 9, 10, 11, 12})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range []int64{8, 9, 10, 12} {
		if !hidden[seq] {
			t.Fatalf("seq %d must be hidden for u1, got %v", seq, hidden)
		}
	}
	if hidden[11] {
		t.Fatalf("seq 11 is not covered by any record and must remain visible, got %v", hidden)
	}
	// Every interval must agree with the in-memory reference and with the
	// per-sequence view, so a Mongo path that double counts an overlap or
	// mis-clips a range cannot pass.
	intervals := []struct {
		from    int64
		through int64
	}{
		{from: 1, through: 30},
		{from: 1, through: 10},
		{from: 1, through: 11},
		{from: 5, through: 5},
		{from: 8, through: 12},
		{from: 11, through: 11},
		{from: 12, through: 12},
		{from: 13, through: 19},
		{from: 20, through: 20},
		{from: 21, through: 30},
	}
	for _, userID := range []string{"u1", "u2"} {
		for _, iv := range intervals {
			mongoCount, err := s.HiddenCount(ctx, "c1", userID, iv.from, iv.through)
			if err != nil {
				t.Fatalf("mongo count %s %d..%d: %v", userID, iv.from, iv.through, err)
			}
			memoryCount, err := memory.HiddenCount(ctx, "c1", userID, iv.from, iv.through)
			if err != nil {
				t.Fatalf("memory count %s %d..%d: %v", userID, iv.from, iv.through, err)
			}
			if mongoCount != memoryCount {
				t.Fatalf("Mongo and memory must agree for %s %d..%d: mongo=%d memory=%d", userID, iv.from, iv.through, mongoCount, memoryCount)
			}
			seqs := make([]int64, 0, iv.through-iv.from+1)
			for seq := iv.from; seq <= iv.through; seq++ {
				seqs = append(seqs, seq)
			}
			view, err := s.Hidden(ctx, "c1", userID, seqs)
			if err != nil {
				t.Fatalf("hidden %s %d..%d: %v", userID, iv.from, iv.through, err)
			}
			if int64(len(view)) != mongoCount {
				t.Fatalf("HiddenCount must equal the hidden set size for %s %d..%d: count=%d hidden=%v", userID, iv.from, iv.through, mongoCount, view)
			}
		}
	}
}

func TestMongoHiddenCountPrivateRangeIsIsolated(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, clearForMe("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := s.HiddenCount(ctx, "c1", "u1", 1, 50)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 50 {
		t.Fatalf("a private clear must be counted for its actor, got %d", got)
	}
	got, err = s.HiddenCount(ctx, "c1", "u2", 1, 50)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 0 {
		t.Fatalf("a private clear must not be counted for the other party, got %d", got)
	}
}

func TestMongoHiddenCountUnknownScopeHidesForEverybody(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.tombstones.InsertOne(ctx, tombstoneDoc{
		ConversationID: "c1",
		Seq:            3,
		Scope:          int32(ScopeUnspecified),
		Reason:         int32(ReasonUserDeleted),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := s.ranges.InsertOne(ctx, rangeDoc{
		ConversationID: "c1",
		FromSeq:        4,
		ThroughSeq:     4,
		Scope:          int32(ScopeUnspecified),
		Reason:         int32(ReasonCleared),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	for _, user := range []string{"u1", "u2"} {
		got, err := s.HiddenCount(ctx, "c1", user, 1, 5)
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		if got != 2 {
			t.Fatalf("an unknown scope must hide for everybody, user %s got %d", user, got)
		}
	}
}

func TestMongoHiddenCountEmptyIntervalAndInvalidArguments(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := s.HiddenCount(ctx, "c1", "u1", 5, 4)
	if err != nil {
		t.Fatalf("an empty interval must not fail: %v", err)
	}
	if got != 0 {
		t.Fatalf("an empty interval must count zero, got %d", got)
	}
	if _, err := s.HiddenCount(ctx, "", "u1", 1, 5); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a missing conversation must be refused, got %v", err)
	}
	if _, err := s.HiddenCount(ctx, "c1", "", 1, 5); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a missing user must be refused, got %v", err)
	}
	if _, err := s.HiddenCount(ctx, "c1", "u1", 0, 5); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a non positive start must be refused, got %v", err)
	}
}

func TestMongoHiddenCountRefusesAnUnreadableRange(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.ranges.InsertOne(ctx, rangeDoc{
		ConversationID: "c1",
		FromSeq:        0,
		ThroughSeq:     0,
		Scope:          int32(ScopeForEveryone),
		Reason:         int32(ReasonCleared),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := s.HiddenCount(ctx, "c1", "u1", 7, 9); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make the ledger refuse, got %v", err)
	}
}

func TestMongoHiddenCountIsReadOnly(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, forMe("op1", 2)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, clearForEveryone("op2", 5, 10)); err != nil {
		t.Fatalf("append: %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	tombstones, err := s.tombstones.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	ranges, err := s.ranges.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if _, err := s.HiddenCount(ctx, "c1", "u1", 1, 100); err != nil {
		t.Fatalf("count: %v", err)
	}
	after, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if after != version {
		t.Fatalf("counting must not allocate a version: %d then %d", version, after)
	}
	afterTombstones, err := s.tombstones.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	afterRanges, err := s.ranges.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if afterTombstones != tombstones || afterRanges != ranges {
		t.Fatalf("counting must not write or remove ledger records")
	}
}
