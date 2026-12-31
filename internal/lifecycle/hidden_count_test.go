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

func TestHiddenCountCountsSingleTombstones(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 2, 4)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 5)); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Two private deletions plus one deletion for everybody, all inside 1..5.
	got, err := s.HiddenCount(ctx, "c1", "u1", 1, 5)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 3 {
		t.Fatalf("the actor must have 3 hidden messages in 1..5, got %d", got)
	}
	// The other party keeps the two private deletions and only loses seq 5.
	got, err = s.HiddenCount(ctx, "c1", "u2", 1, 5)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 1 {
		t.Fatalf("the other party must have 1 hidden message in 1..5, got %d", got)
	}
}

func TestHiddenCountCountsRangeTombstones(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForMe("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	cases := []struct {
		name    string
		userID  string
		from    int64
		through int64
		want    int64
	}{
		{name: "whole range", userID: "u1", from: 1, through: 100, want: 100},
		{name: "clipped at the start", userID: "u1", from: 50, through: 150, want: 51},
		{name: "inside the range", userID: "u1", from: 10, through: 20, want: 11},
		{name: "outside the range", userID: "u1", from: 101, through: 200, want: 0},
		{name: "private clear does not affect the other party", userID: "u2", from: 1, through: 100, want: 0},
	}
	for _, tc := range cases {
		got, err := s.HiddenCount(ctx, "c1", tc.userID, tc.from, tc.through)
		if err != nil {
			t.Fatalf("%s: count: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
}

func TestHiddenCountDoesNotDoubleCountOverlappingRecords(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	// A range 1..10 and a single tombstone at 5 hidden for everybody: 5 is
	// covered by both and must be counted once.
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 10)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 5, 12)); err != nil {
		t.Fatalf("append: %v", err)
	}
	// A second overlapping range 8..15 must not count 8..10 again.
	if _, err := s.Append(ctx, clearForEveryone("op3", 8, 15)); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := s.HiddenCount(ctx, "c1", "u1", 1, 20)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	// Union of 1..10, 8..15 and seq 12 is 1..15 = 15 distinct sequences.
	if got != 15 {
		t.Fatalf("a sequence covered by several records must be counted once, got %d", got)
	}
}

// A range clipped on both ends plus a single record outside the range: only
// sequences covered by some record are hidden. This mirrors the Mongo
// integration case and pins the exact expectation without a database.
func TestHiddenCountClipsRangeAndSingleWithoutOvercounting(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	for _, op := range []Operation{
		clearForEveryone("op1", 1, 10),
		forEveryone("op2", 5, 12),
		forMe("op3", 20),
	} {
		if _, err := s.Append(ctx, op); err != nil {
			t.Fatalf("append %s: %v", op.OperationID, err)
		}
	}
	cases := []struct {
		name    string
		userID  string
		from    int64
		through int64
		want    int64
	}{
		{name: "whole interval for the actor", userID: "u1", from: 1, through: 30, want: 12},
		{name: "private deletion excluded for the other party", userID: "u2", from: 1, through: 30, want: 11},
		{name: "clipped on both ends", userID: "u1", from: 8, through: 12, want: 4},
		{name: "single covered by the range counts once", userID: "u1", from: 5, through: 5, want: 1},
		{name: "gap between records stays visible", userID: "u1", from: 11, through: 11, want: 0},
		{name: "single outside the range", userID: "u1", from: 12, through: 12, want: 1},
		{name: "after the last record", userID: "u1", from: 13, through: 19, want: 0},
		{name: "single inside the range", userID: "u1", from: 1, through: 10, want: 10},
	}
	for _, tc := range cases {
		got, err := s.HiddenCount(ctx, "c1", tc.userID, tc.from, tc.through)
		if err != nil {
			t.Fatalf("%s: count: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %d want %d", tc.name, got, tc.want)
		}
	}
	// The count must equal the size of the per-sequence hidden view.
	seqs := make([]int64, 0, 5)
	for seq := int64(8); seq <= 12; seq++ {
		seqs = append(seqs, seq)
	}
	view, err := s.Hidden(ctx, "c1", "u1", seqs)
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if len(view) != 4 || !view[8] || !view[9] || !view[10] || !view[12] || view[11] {
		t.Fatalf("8..12 must hide exactly 8, 9, 10 and 12, got %v", view)
	}
}

func TestHiddenCountIsolatesConversationsAndAccounts(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 3)); err != nil {
		t.Fatalf("append: %v", err)
	}
	other := forMe("op2", 4)
	other.ConversationID = "c2"
	if _, err := s.Append(ctx, other); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := s.HiddenCount(ctx, "c1", "u1", 1, 10)
	if err != nil || got != 1 {
		t.Fatalf("c1 must count only its own record, got %d (%v)", got, err)
	}
	got, err = s.HiddenCount(ctx, "c1", "u2", 1, 10)
	if err != nil || got != 0 {
		t.Fatalf("a private deletion must not be counted for another account, got %d (%v)", got, err)
	}
	got, err = s.HiddenCount(ctx, "c2", "u1", 1, 10)
	if err != nil || got != 1 {
		t.Fatalf("c2 must count its own record, got %d (%v)", got, err)
	}
}

func TestHiddenCountTreatsAnUnknownScopeAsHidden(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	s.tombstones = append(s.tombstones, Tombstone{
		ConversationID: "c1",
		Seq:            3,
		Scope:          ScopeUnspecified,
		DeleteVersion:  1,
	})
	s.ranges = append(s.ranges, RangeTombstone{
		ConversationID: "c1",
		From:           4,
		Through:        4,
		Scope:          ScopeUnspecified,
		DeleteVersion:  1,
	})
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

func TestHiddenCountTreatsAnEmptyIntervalAsZero(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := s.HiddenCount(ctx, "c1", "u1", 5, 4)
	if err != nil {
		t.Fatalf("an inverted empty interval must not fail: %v", err)
	}
	if got != 0 {
		t.Fatalf("an empty interval must count zero, got %d", got)
	}
	got, err = s.HiddenCount(ctx, "c1", "u1", 1, 0)
	if err != nil {
		t.Fatalf("an empty interval below the first sequence must not fail: %v", err)
	}
	if got != 0 {
		t.Fatalf("an empty interval must count zero, got %d", got)
	}
}

func TestHiddenCountRejectsInvalidArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	cases := []struct {
		name           string
		conversationID string
		userID         string
		from           int64
		through        int64
	}{
		{name: "empty conversation", conversationID: "", userID: "u1", from: 1, through: 5},
		{name: "empty user", conversationID: "c1", userID: "", from: 1, through: 5},
		{name: "zero from", conversationID: "c1", userID: "u1", from: 0, through: 5},
		{name: "negative from", conversationID: "c1", userID: "u1", from: -1, through: 5},
	}
	for _, tc := range cases {
		if _, err := s.HiddenCount(ctx, tc.conversationID, tc.userID, tc.from, tc.through); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s: must be refused with ErrInvalidArgument, got %v", tc.name, err)
		}
	}
}

func TestHiddenCountRefusesAnUnreadableRange(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	// A corrupt record cannot be interpreted even when it does not overlap
	// the requested interval: guessing "nothing is hidden" would over count
	// unread messages.
	s.ranges = append(s.ranges, RangeTombstone{ConversationID: "c1", From: 0, Through: 0, Scope: ScopeForEveryone})
	if _, err := s.HiddenCount(ctx, "c1", "u1", 50, 60); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make the ledger refuse, got %v", err)
	}
}

func TestHiddenCountIsReadOnly(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 2)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, clearForMe("op2", 5, 10)); err != nil {
		t.Fatalf("append: %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	tombstones, ranges, operations := len(s.tombstones), len(s.ranges), len(s.operations)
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
	if len(s.tombstones) != tombstones || len(s.ranges) != ranges || len(s.operations) != operations {
		t.Fatalf("counting must not write or remove ledger records")
	}
}
