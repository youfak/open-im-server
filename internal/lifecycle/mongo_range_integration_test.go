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

// A cleared history must be one record in the production store too.
func TestMongoRangeRecordsOneRecordForAWholeHistory(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	res, err := s.Append(ctx, clearForMe("op1", 1, 1000000))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(res.Tombstones) != 0 || len(res.Ranges) != 1 {
		t.Fatalf("a cleared history must be exactly one range record, got %d ranges and %d tombstones", len(res.Ranges), len(res.Tombstones))
	}
	stored, err := s.tombstones.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if stored != 0 {
		t.Fatalf("a range operation must not write enumerated tombstones, found %d", stored)
	}
}

func TestMongoRangeHidesTheClearedHistoryForTheActorOnly(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, clearForMe("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	mine, err := s.Hidden(ctx, "c1", "u1", []int64{1, 50, 100, 101})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range []int64{1, 50, 100} {
		if !mine[seq] {
			t.Fatalf("seq %d of a cleared history must be hidden from the actor", seq)
		}
	}
	if mine[101] {
		t.Fatalf("a message sent after the clear must stay visible")
	}
	theirs, err := s.Hidden(ctx, "c1", "u2", []int64{1, 50, 100})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range []int64{1, 50, 100} {
		if theirs[seq] {
			t.Fatalf("a private clear must never remove the other party view, seq %d", seq)
		}
	}
}

func TestMongoRangeForEveryoneHidesForEveryUser(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 9)); err != nil {
		t.Fatalf("append: %v", err)
	}
	for _, user := range []string{"u1", "u2", "u3"} {
		hidden, err := s.Hidden(ctx, "c1", user, []int64{4, 10})
		if err != nil {
			t.Fatalf("hidden: %v", err)
		}
		if !hidden[4] {
			t.Fatalf("user %s must not see a message cleared for everybody", user)
		}
		if hidden[10] {
			t.Fatalf("a message after the range must stay visible for %s", user)
		}
	}
}

func TestMongoRangeReplaysAndConflicts(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	first, err := s.Append(ctx, clearForMe("op1", 1, 100))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	replay, err := s.Append(ctx, clearForMe("op1", 1, 100))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("an identical replay must return the original result, got %+v", replay)
	}
	if len(replay.Ranges) != 1 || replay.Ranges[0].Through != 100 {
		t.Fatalf("a replay must return the original range, got %+v", replay.Ranges)
	}
	if _, err := s.Append(ctx, clearForMe("op1", 1, 200)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a reused identifier with a different range must be refused, got %v", err)
	}
	if _, err := s.Append(ctx, forMe("op1", 1)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a reused identifier with different targets must be refused, got %v", err)
	}
}

func TestMongoRangeListAndCompact(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	first, err := s.Append(ctx, clearForEveryone("op1", 1, 100))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 101))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	page, err := s.List(ctx, "c1", "u1", 0, 1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Ranges) != 1 || len(page.Tombstones) != 0 {
		t.Fatalf("the first version must carry its range whole, got %d ranges and %d tombstones", len(page.Ranges), len(page.Tombstones))
	}
	if !page.HasMore {
		t.Fatalf("the second version must still be pending")
	}
	next, err := s.List(ctx, "c1", "u1", page.NextSince, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(next.Ranges) != 0 || len(next.Tombstones) != 1 || next.Tombstones[0].Seq != 101 {
		t.Fatalf("continuing must not replay the range, got %+v", next)
	}
	removed, err := s.Compact(ctx, second.DeleteVersion)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if removed != 1 {
		t.Fatalf("compaction must remove the older range, removed %d", removed)
	}
	stale, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !stale.NeedsFullSnapshot {
		t.Fatalf("a cursor behind the retention window must require a full snapshot")
	}
	replay, err := s.Append(ctx, clearForEveryone("op1", 1, 100))
	if err != nil {
		t.Fatalf("replay after compact: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("compaction must not drop an operation record, got %+v", replay)
	}
}

// A stored range that cannot be interpreted must make the ledger refuse, even
// when the requested sequences do not overlap it: filtering in the database
// would let a corrupt record pass as "nothing is hidden".
func TestMongoUnreadableRangeMakesTheLedgerRefuse(t *testing.T) {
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
	if _, err := s.Hidden(ctx, "c1", "u1", []int64{7}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make Hidden refuse, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", 0, 10); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make List refuse, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", 5, 10); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("a cursor past the corrupt record must still refuse, got %v", err)
	}
}

func TestMongoInvalidRangeWritesNothing(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, clearForMe("op1", 0, 9)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a non positive range must be refused, got %v", err)
	}
	if _, err := s.Append(ctx, clearForMe("op2", 9, 3)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a range whose end is below its start must be refused, got %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if version != 0 {
		t.Fatalf("a refused operation must not allocate a version, got %d", version)
	}
	count, err := s.ranges.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("a refused operation must write nothing, found %d ranges", count)
	}
}
