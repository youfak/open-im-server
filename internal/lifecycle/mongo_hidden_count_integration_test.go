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

	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 10)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 5, 12)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forMe("op3", 20)); err != nil {
		t.Fatalf("append: %v", err)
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
	// Clipping to a narrower interval must match the range.
	got, err = s.HiddenCount(ctx, "c1", "u1", 8, 12)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 5 {
		t.Fatalf("8..12 must count 5 hidden sequences, got %d", got)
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
