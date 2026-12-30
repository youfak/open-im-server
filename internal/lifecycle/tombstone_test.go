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
	"reflect"
	"strings"
	"testing"
)

func forMe(opID string, seqs ...int64) Operation {
	return Operation{
		OperationID:    opID,
		ConversationID: "c1",
		ActorUserID:    "u1",
		Seqs:           seqs,
		Scope:          ScopeForMe,
		Reason:         ReasonUserDeleted,
		NowMs:          1700000000000,
	}
}

func forEveryone(opID string, seqs ...int64) Operation {
	op := forMe(opID, seqs...)
	op.Scope = ScopeForEveryone
	return op
}

// A tombstone must never carry the original body or an attachment secret.
// Adding such a field is a security regression, so the field names are
// guarded the same way the protocol module guards its own.
func TestTombstoneCarriesNoContentField(t *testing.T) {
	forbidden := []string{"content", "body", "text", "attachment", "objectid", "key", "secret", "filename", "mime", "hash"}
	for _, typ := range []reflect.Type{reflect.TypeOf(Tombstone{}), reflect.TypeOf(RangeTombstone{})} {
		for i := 0; i < typ.NumField(); i++ {
			name := strings.ToLower(typ.Field(i).Name)
			for _, banned := range forbidden {
				if strings.Contains(name, banned) {
					t.Fatalf("%s field %q carries %q; a tombstone must never carry content or a secret", typ.Name(), typ.Field(i).Name, banned)
				}
			}
		}
	}
}

func TestAppendAssignsMonotonicVersions(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	first, err := s.Append(ctx, forMe("op1", 1, 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 3))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if first.DeleteVersion <= 0 || second.DeleteVersion <= first.DeleteVersion {
		t.Fatalf("versions must increase: %d then %d", first.DeleteVersion, second.DeleteVersion)
	}
	current, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if current != second.DeleteVersion {
		t.Fatalf("current version = %d, want %d", current, second.DeleteVersion)
	}
	for _, tomb := range second.Tombstones {
		if tomb.DeleteVersion != second.DeleteVersion {
			t.Fatalf("every tombstone of one operation must share its version")
		}
	}
}

func TestAppendIsIdempotentForIdenticalParameters(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	first, err := s.Append(ctx, forMe("op1", 2, 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	// The same sequences in another order are the same operation.
	replay, err := s.Append(ctx, forMe("op1", 1, 2))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate {
		t.Fatalf("a replay must be reported as a duplicate")
	}
	if replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("a replay must return the original version: %d vs %d", replay.DeleteVersion, first.DeleteVersion)
	}
	current, _ := s.CurrentVersion(ctx)
	if current != first.DeleteVersion {
		t.Fatalf("a replay must not allocate a version: current = %d", current)
	}
}

func TestAppendRejectsReusedOperationIDWithDifferentParameters(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forMe("op1", 2)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("different sequences under one operation id must conflict, got %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op1", 1)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a different scope under one operation id must conflict, got %v", err)
	}
}

func TestAppendRejectsMalformedOperations(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	tooMany := make([]int64, MaxSeqsPerOperation+1)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}

	cases := []struct {
		name string
		op   Operation
		want error
	}{
		{"no operation id", Operation{ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Scope: ScopeForMe, Reason: ReasonUserDeleted, NowMs: 1}, ErrInvalidArgument},
		{"no conversation", Operation{OperationID: "o", ActorUserID: "u1", Seqs: []int64{1}, Scope: ScopeForMe, Reason: ReasonUserDeleted, NowMs: 1}, ErrInvalidArgument},
		{"no actor", Operation{OperationID: "o", ConversationID: "c1", Seqs: []int64{1}, Scope: ScopeForMe, Reason: ReasonUserDeleted, NowMs: 1}, ErrInvalidArgument},
		{"no time", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Scope: ScopeForMe, Reason: ReasonUserDeleted}, ErrInvalidArgument},
		{"no sequences", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Scope: ScopeForMe, Reason: ReasonUserDeleted, NowMs: 1}, ErrInvalidArgument},
		{"non positive sequence", forMe("o", 0), ErrInvalidArgument},
		{"duplicate sequence", forMe("o", 1, 1), ErrInvalidArgument},
		{"unspecified scope", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Reason: ReasonUserDeleted, NowMs: 1}, ErrScopeNotAllowed},
		{"unknown scope", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Scope: Scope(9), Reason: ReasonUserDeleted, NowMs: 1}, ErrScopeNotAllowed},
		{"unspecified reason", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Scope: ScopeForMe, NowMs: 1}, ErrInvalidArgument},
		{"unknown reason", Operation{OperationID: "o", ConversationID: "c1", ActorUserID: "u1", Seqs: []int64{1}, Scope: ScopeForMe, Reason: Reason(9), NowMs: 1}, ErrInvalidArgument},
		{"batch too large", forMe("o", tooMany...), ErrBatchTooLarge},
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

func TestForMeIsIsolatedToTheActor(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	result, err := s.Append(ctx, forMe("op1", 7))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(result.Tombstones) != 1 {
		t.Fatalf("want one tombstone, got %d", len(result.Tombstones))
	}
	tomb := result.Tombstones[0]
	if len(tomb.VisibleTo) != 1 || tomb.VisibleTo[0] != "u1" {
		t.Fatalf("a private deletion must name exactly the actor, got %v", tomb.VisibleTo)
	}

	actor, err := s.Hidden(ctx, "c1", "u1", []int64{7})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if !actor[7] {
		t.Fatalf("the actor must not see the deleted message")
	}
	other, err := s.Hidden(ctx, "c1", "u2", []int64{7})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if other[7] {
		t.Fatalf("a private deletion must never remove the other party's visibility")
	}
}

func TestForEveryoneHidesForEveryUser(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	result, err := s.Append(ctx, forEveryone("op1", 9))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(result.Tombstones[0].VisibleTo) != 0 {
		t.Fatalf("a deletion for everyone must carry an empty VisibleTo, got %v", result.Tombstones[0].VisibleTo)
	}
	for _, user := range []string{"u1", "u2", "u3"} {
		hidden, err := s.Hidden(ctx, "c1", user, []int64{9})
		if err != nil {
			t.Fatalf("hidden: %v", err)
		}
		if !hidden[9] {
			t.Fatalf("user %s must not see a message deleted for everyone", user)
		}
	}
}

func TestUnknownScopeHidesForEveryone(t *testing.T) {
	if !(Tombstone{ConversationID: "c1", Seq: 1, Scope: Scope(42)}).Hides("u1") {
		t.Fatalf("a record that cannot be interpreted must never be read as visible")
	}
}

func TestHiddenRejectsInvalidArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Hidden(ctx, "", "u1", []int64{1}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing conversation must be refused, got %v", err)
	}
	if _, err := s.Hidden(ctx, "c1", "", []int64{1}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing user must be refused, got %v", err)
	}
	if _, err := s.Hidden(ctx, "c1", "u1", []int64{0}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a non positive sequence must be refused, got %v", err)
	}
	empty, err := s.Hidden(ctx, "c1", "u1", nil)
	if err != nil {
		t.Fatalf("an empty sequence list must not fail: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("an empty sequence list must return an empty map")
	}
}

func TestListFiltersOtherAccountsPrivateDeletions(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 2)); err != nil {
		t.Fatalf("append: %v", err)
	}

	page, err := s.List(ctx, "c1", "u2", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Tombstones) != 1 || page.Tombstones[0].Seq != 2 {
		t.Fatalf("another account's private deletion must never be disclosed, got %+v", page.Tombstones)
	}
	own, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(own.Tombstones) != 2 {
		t.Fatalf("the actor must receive both records, got %d", len(own.Tombstones))
	}
}

func TestListNeverSplitsAVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1, 2, 3)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 4)); err != nil {
		t.Fatalf("append: %v", err)
	}

	// The limit is smaller than the first version, which must still be whole.
	first, err := s.List(ctx, "c1", "u1", 0, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(first.Tombstones) != 3 {
		t.Fatalf("a version larger than the limit must be returned whole, got %d", len(first.Tombstones))
	}
	if !first.HasMore {
		t.Fatalf("the second version must still be pending")
	}

	second, err := s.List(ctx, "c1", "u1", first.NextSince, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(second.Tombstones) != 1 || second.Tombstones[0].Seq != 4 {
		t.Fatalf("continuing must not replay a version, got %+v", second.Tombstones)
	}
	if second.HasMore {
		t.Fatalf("the stream is exhausted")
	}
}

func TestListReportsNeedsFullSnapshotAfterCompaction(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	removed, err := s.Compact(ctx, second.DeleteVersion)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if removed != 1 {
		t.Fatalf("want one removed tombstone, got %d", removed)
	}

	stale, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !stale.NeedsFullSnapshot {
		t.Fatalf("a cursor behind the retention window must require a full snapshot")
	}
	fresh, err := s.List(ctx, "c1", "u1", first.DeleteVersion, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if fresh.NeedsFullSnapshot {
		t.Fatalf("a cursor inside the retention window must not require a full snapshot")
	}
}

func TestCompactNeverMovesTheWindowBackwards(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Compact(ctx, second.DeleteVersion); err != nil {
		t.Fatalf("compact: %v", err)
	}
	removed, err := s.Compact(ctx, 1)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if removed != 0 {
		t.Fatalf("the window must never move backwards, removed %d", removed)
	}
	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !page.NeedsFullSnapshot {
		t.Fatalf("moving the window back must not make an old cursor look fresh")
	}

	// An operation record survives compaction, so a replay cannot write a
	// second tombstone for the same deletion.
	replay, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate {
		t.Fatalf("a replay after compaction must still be a duplicate")
	}
	current, _ := s.CurrentVersion(ctx)
	if current != second.DeleteVersion {
		t.Fatalf("a replay after compaction must not allocate a version, current = %d", current)
	}
}

func TestListRejectsInvalidArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.List(ctx, "", "u1", 0, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing conversation must be refused, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "", 0, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("missing user must be refused, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", -1, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a negative cursor must be refused, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", 0, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a non positive limit must be refused, got %v", err)
	}
	if _, err := s.List(ctx, "c1", "u1", 0, MaxPageLimit+1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a limit above the bound must be refused, got %v", err)
	}
}

func TestCompactRejectsAnUnknownVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Compact(ctx, 100); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("compacting to a version that was never allocated must be refused, got %v", err)
	}
	if _, err := s.Compact(ctx, -1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a negative version must be refused, got %v", err)
	}
}
