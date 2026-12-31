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

package conversation

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// failingLedger cannot answer. The unread count must refuse instead of
// returning an unfiltered count.
type failingLedger struct{ err error }

func (f failingLedger) Append(context.Context, lifecycle.Operation) (lifecycle.Result, error) {
	return lifecycle.Result{}, f.err
}

func (f failingLedger) Hidden(context.Context, string, string, []int64) (map[int64]bool, error) {
	return nil, f.err
}

func (f failingLedger) HiddenForEveryone(context.Context, string, []int64) (map[int64]bool, error) {
	return nil, f.err
}

func (f failingLedger) HiddenCount(context.Context, string, string, int64, int64) (int64, error) {
	return 0, f.err
}

func (f failingLedger) List(context.Context, string, string, int64, int) (lifecycle.Page, error) {
	return lifecycle.Page{}, f.err
}

func (f failingLedger) CurrentVersion(context.Context) (int64, error) {
	return 0, f.err
}

func (f failingLedger) Compact(context.Context, int64) (int, error) {
	return 0, f.err
}

func recordSingle(t *testing.T, store lifecycle.Store, conversationID string, actor string, scope lifecycle.Scope, seqs ...int64) {
	t.Helper()
	_, err := store.Append(context.Background(), lifecycle.Operation{
		OperationID:    "single-" + conversationID + "-" + actor + "-" + strconv.FormatInt(seqs[0], 10),
		ConversationID: conversationID,
		ActorUserID:    actor,
		Seqs:           seqs,
		Scope:          scope,
		Reason:         lifecycle.ReasonUserDeleted,
		NowMs:          1700000000000,
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
}

func recordRange(t *testing.T, store lifecycle.Store, opID string, conversationID string, actor string, scope lifecycle.Scope, from, through int64) {
	t.Helper()
	_, err := store.Append(context.Background(), lifecycle.Operation{
		OperationID:    opID,
		ConversationID: conversationID,
		ActorUserID:    actor,
		Range:          &lifecycle.SeqRange{From: from, Through: through},
		Scope:          scope,
		Reason:         lifecycle.ReasonCleared,
		NowMs:          1700000000000,
	})
	if err != nil {
		t.Fatalf("append: %v", err)
	}
}

func TestCountUnreadExcludesHiddenMessages(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recordSingle(t, store, "c1", "u1", lifecycle.ScopeForMe, 2)
	recordSingle(t, store, "c1", "u2", lifecycle.ScopeForEveryone, 3)
	server := &conversationServer{tombstones: store}

	// u1 loses seq 2 (private) and seq 3 (everybody): 5 - 2 = 3 unread.
	got, err := server.countUnread(ctx, "c1", "u1", 5, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 3 {
		t.Fatalf("u1 must have 3 unread messages, got %d", got)
	}
	// u2 keeps the private deletion at seq 2 and only loses seq 3: 5 - 1 = 4.
	got, err = server.countUnread(ctx, "c1", "u2", 5, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 4 {
		t.Fatalf("u2 must have 4 unread messages, got %d", got)
	}
}

func TestCountUnreadExcludesRangeTombstones(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recordRange(t, store, "range1", "c1", "u1", lifecycle.ScopeForMe, 1, 100)
	recordRange(t, store, "range2", "c1", "u2", lifecycle.ScopeForEveryone, 1, 10)
	server := &conversationServer{tombstones: store}

	// The actor cleared 1..100, so nothing remains unread in that window.
	got, err := server.countUnread(ctx, "c1", "u1", 100, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 0 {
		t.Fatalf("a cleared history must not count as unread, got %d", got)
	}
	// A read cursor inside the cleared range still leaves nothing unread.
	got, err = server.countUnread(ctx, "c1", "u1", 100, 50)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 0 {
		t.Fatalf("a cleared history must not count as unread, got %d", got)
	}
	// The other party is only affected by the clear for everybody: 1..10.
	got, err = server.countUnread(ctx, "c1", "u2", 100, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 90 {
		t.Fatalf("the other party must keep 90 unread messages, got %d", got)
	}
}

func TestCountUnreadDoesNotDoubleCountOverlap(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recordRange(t, store, "range1", "c1", "u1", lifecycle.ScopeForEveryone, 1, 10)
	recordSingle(t, store, "c1", "u2", lifecycle.ScopeForEveryone, 5)
	server := &conversationServer{tombstones: store}

	// 1..10 plus seq 5 is still 10 hidden messages, so 15 - 10 = 5 unread.
	got, err := server.countUnread(ctx, "c1", "u1", 15, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 5 {
		t.Fatalf("an overlap must be counted once, got %d unread messages", got)
	}
}

func TestCountUnreadIsNeverNegative(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recordRange(t, store, "range1", "c1", "u1", lifecycle.ScopeForEveryone, 1, 20)
	server := &conversationServer{tombstones: store}

	for _, tc := range []struct{ maxSeq, hasReadSeq int64 }{
		{maxSeq: 5, hasReadSeq: 8},
		{maxSeq: 0, hasReadSeq: 0},
		{maxSeq: 5, hasReadSeq: -3},
	} {
		got, err := server.countUnread(ctx, "c1", "u1", tc.maxSeq, tc.hasReadSeq)
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		if got < 0 {
			t.Fatalf("an unread count must never be negative, got %d for max=%d read=%d", got, tc.maxSeq, tc.hasReadSeq)
		}
	}
	got, err := server.countUnread(ctx, "c1", "u1", 20, 0)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got != 0 {
		t.Fatalf("a fully hidden window must count zero unread, got %d", got)
	}
}

func TestCountUnreadFailsClosed(t *testing.T) {
	ctx := context.Background()
	if _, err := (&conversationServer{}).countUnread(ctx, "c1", "u1", 5, 0); err == nil {
		t.Fatal("a server without deletion evidence must refuse")
	}
	for _, ledgerErr := range []error{errors.New("ledger unavailable"), lifecycle.ErrUnreadableRecord} {
		server := &conversationServer{tombstones: failingLedger{err: ledgerErr}}
		if _, err := server.countUnread(ctx, "c1", "u1", 5, 0); err == nil {
			t.Fatalf("a failing ledger (%v) must refuse instead of returning an unfiltered count", ledgerErr)
		}
	}
}

func TestCountUnreadRejectsMissingIdentifiers(t *testing.T) {
	ctx := context.Background()
	server := &conversationServer{tombstones: lifecycle.NewMemoryStore()}
	if _, err := server.countUnread(ctx, "", "u1", 5, 0); err == nil {
		t.Fatal("a missing conversation identifier must be refused")
	}
	if _, err := server.countUnread(ctx, "c1", "", 5, 0); err == nil {
		t.Fatal("a missing user identifier must be refused")
	}
}
