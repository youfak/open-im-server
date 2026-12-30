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
)

func clearForMe(opID string, from int64, through int64) Operation {
	return Operation{
		OperationID:    opID,
		ConversationID: "c1",
		ActorUserID:    "u1",
		Range:          &SeqRange{From: from, Through: through},
		Scope:          ScopeForMe,
		Reason:         ReasonCleared,
		NowMs:          1700000000000,
	}
}

func clearForEveryone(opID string, from int64, through int64) Operation {
	op := clearForMe(opID, from, through)
	op.Scope = ScopeForEveryone
	return op
}

// A cleared history must be one record. A conversation with a million
// messages must not write a million tombstones (maintainer decision
// 2026-12-31, ADR 0021).
func TestRangeRecordsOneRecordForAWholeHistory(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	res, err := s.Append(ctx, clearForMe("op1", 1, 1000000))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(res.Tombstones) != 0 {
		t.Fatalf("a range operation must not enumerate tombstones, got %d", len(res.Tombstones))
	}
	if len(res.Ranges) != 1 {
		t.Fatalf("a cleared history must be exactly one range record, got %d", len(res.Ranges))
	}
	if res.Ranges[0].From != 1 || res.Ranges[0].Through != 1000000 {
		t.Fatalf("the range must cover the cleared history, got %+v", res.Ranges[0])
	}
}

func TestRangeHidesTheClearedHistoryForTheActorOnly(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForMe("op1", 1, 50)); err != nil {
		t.Fatalf("append: %v", err)
	}
	seqs := []int64{1, 25, 50}
	mine, err := s.Hidden(ctx, "c1", "u1", seqs)
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range seqs {
		if !mine[seq] {
			t.Fatalf("seq %d of a cleared history must be hidden from the actor", seq)
		}
	}
	theirs, err := s.Hidden(ctx, "c1", "u2", seqs)
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range seqs {
		if theirs[seq] {
			t.Fatalf("a private clear must never remove the other party view, seq %d", seq)
		}
	}
}

func TestRangeForEveryoneHidesForEveryUser(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 9)); err != nil {
		t.Fatalf("append: %v", err)
	}
	for _, user := range []string{"u1", "u2", "u3"} {
		hidden, err := s.Hidden(ctx, "c1", user, []int64{4})
		if err != nil {
			t.Fatalf("hidden: %v", err)
		}
		if !hidden[4] {
			t.Fatalf("user %s must not see a message cleared for everybody", user)
		}
	}
}

// A message sent while the clear is running must survive it: the range ends
// at the authoritative through sequence, not at "now".
func TestRangeDoesNotHideMessagesSentAfterTheClear(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	hidden, err := s.Hidden(ctx, "c1", "u1", []int64{100, 101, 200})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if !hidden[100] {
		t.Fatalf("the last cleared sequence must stay hidden")
	}
	if hidden[101] || hidden[200] {
		t.Fatalf("a message sent after the clear must stay visible, got %v", hidden)
	}
}

func TestRangeOutsideItsBoundsIsNeverHidden(t *testing.T) {
	r := RangeTombstone{ConversationID: "c1", From: 5, Through: 9, Scope: ScopeForEveryone}
	if r.Hides(4, "u1") || r.Hides(10, "u1") {
		t.Fatalf("a sequence outside the range must never be hidden by it")
	}
	if !r.Hides(5, "u1") || !r.Hides(9, "u1") {
		t.Fatalf("both bounds are inclusive")
	}
}

func TestRangeUnknownScopeHidesForEveryone(t *testing.T) {
	r := RangeTombstone{ConversationID: "c1", From: 1, Through: 9, Scope: Scope(42)}
	if !r.Hides(3, "u1") {
		t.Fatalf("a record that cannot be interpreted must never be read as visible")
	}
}

func TestAppendRejectsMalformedRanges(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	cases := []struct {
		name string
		op   Operation
		want error
	}{
		{"non positive from", clearForMe("o", 0, 9), ErrInvalidArgument},
		{"through below from", clearForMe("o", 9, 3), ErrInvalidArgument},
		{"range and sequences", func() Operation {
			op := clearForMe("o", 1, 9)
			op.Seqs = []int64{1}
			return op
		}(), ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Append(ctx, tc.op); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			current, _ := s.CurrentVersion(ctx)
			if current != 0 {
				t.Fatalf("a refused operation must write nothing, current version = %d", current)
			}
		})
	}
}

func TestRangeOperationReplaysAndConflicts(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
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
	// The same identifier with a different range must be refused: applying it
	// would clear a second, different history under one operation.
	if _, err := s.Append(ctx, clearForMe("op1", 1, 200)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a reused identifier with a different range must be refused, got %v", err)
	}
	// A range and an enumerated list under one identifier are different
	// parameters too.
	if _, err := s.Append(ctx, forMe("op1", 1)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a reused identifier with different targets must be refused, got %v", err)
	}
}

func TestListReturnsRangesWithoutSplittingAVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 101)); err != nil {
		t.Fatalf("append: %v", err)
	}
	first, err := s.List(ctx, "c1", "u1", 0, 1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(first.Ranges) != 1 || len(first.Tombstones) != 0 {
		t.Fatalf("the first version must carry its range whole, got %d ranges and %d tombstones", len(first.Ranges), len(first.Tombstones))
	}
	if !first.HasMore {
		t.Fatalf("the second version must still be pending")
	}
	second, err := s.List(ctx, "c1", "u1", first.NextSince, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(second.Ranges) != 0 || len(second.Tombstones) != 1 || second.Tombstones[0].Seq != 101 {
		t.Fatalf("continuing must not replay the range, got %+v", second)
	}
	if second.HasMore {
		t.Fatalf("the stream is exhausted")
	}
}

func TestListNeverDisclosesAnotherAccountsPrivateRange(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForMe("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	page, err := s.List(ctx, "c1", "u2", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Ranges) != 0 {
		t.Fatalf("another account private clear must never be disclosed, got %+v", page.Ranges)
	}
}

// A stored record that cannot be interpreted must make the ledger refuse
// instead of answering "nothing is hidden".
func TestUnreadableRangeMakesTheLedgerRefuse(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	s.ranges = append(s.ranges, RangeTombstone{ConversationID: "c1", From: 0, Through: 0, Scope: ScopeForEveryone})
	if _, err := s.Hidden(ctx, "c1", "u1", []int64{1}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make Hidden refuse, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", 0, 10); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make List refuse, got %v", err)
	}
}

func TestCompactRemovesRangesWithTheirVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, clearForEveryone("op1", 1, 100))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, clearForEveryone("op2", 1, 200))
	if err != nil {
		t.Fatalf("append: %v", err)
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
	// The operation record survives, so a replay cannot write a second range
	// for the same clear.
	replay, err := s.Append(ctx, clearForEveryone("op1", 1, 100))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("compaction must not drop an operation record, got %+v", replay)
	}
}
