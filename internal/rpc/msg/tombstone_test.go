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

package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/protocol/sdkws"
)

// failingStore is a ledger that cannot answer. The contract says a caller
// must then refuse instead of treating a message as visible.
type failingStore struct{ err error }

func (f failingStore) Append(context.Context, lifecycle.Operation) (lifecycle.Result, error) {
	return lifecycle.Result{}, f.err
}

func (f failingStore) Hidden(context.Context, string, string, []int64) (map[int64]bool, error) {
	return nil, f.err
}

func (f failingStore) HiddenForEveryone(context.Context, string, []int64) (map[int64]bool, error) {
	return nil, f.err
}

func (f failingStore) HiddenCount(context.Context, string, string, int64, int64) (int64, error) {
	return 0, f.err
}

func (f failingStore) List(context.Context, string, string, int64, int) (lifecycle.Page, error) {
	return lifecycle.Page{}, f.err
}

func (f failingStore) CurrentVersion(context.Context) (int64, error) {
	return 0, f.err
}

func (f failingStore) Compact(context.Context, int64) (int, error) {
	return 0, f.err
}

func serverWithLedger(store lifecycle.Store) *msgServer {
	return &msgServer{tombstones: store}
}

func msgData(seq int64) *sdkws.MsgData {
	return &sdkws.MsgData{Seq: seq}
}

func TestFilterHiddenRemovesTombstonedMessages(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{2}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{3}, "op2"); err != nil {
		t.Fatalf("record: %v", err)
	}
	msgs := []*sdkws.MsgData{msgData(1), msgData(2), msgData(3)}

	mine, err := m.filterHidden(ctx, "c1", "u1", msgs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(mine) != 1 || mine[0].Seq != 1 {
		t.Fatalf("both deletions must be hidden from the actor, got %d messages", len(mine))
	}
	// A deletion for me must never remove the other party's view.
	theirs, err := m.filterHidden(ctx, "c1", "u2", msgs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	// The deletion for me (seq 2) stays visible to the other party, while the
	// deletion for everybody (seq 3) does not.
	if len(theirs) != 2 || theirs[0].Seq != 1 || theirs[1].Seq != 2 {
		t.Fatalf("only the deletion for everybody must be hidden from the other party, got %d messages", len(theirs))
	}
}

func TestFilterHiddenFailsClosed(t *testing.T) {
	ctx := context.Background()
	msgs := []*sdkws.MsgData{msgData(1)}

	// Without a ledger the server must not serve messages it cannot check.
	if _, err := (&msgServer{}).filterHidden(ctx, "c1", "u1", msgs); err == nil {
		t.Fatal("a server without deletion evidence must refuse")
	}
	// A ledger that cannot answer must not be read as "nothing is hidden".
	m := serverWithLedger(failingStore{err: errors.New("ledger unavailable")})
	if _, err := m.filterHidden(ctx, "c1", "u1", msgs); err == nil {
		t.Fatal("a failing ledger must refuse instead of returning unfiltered messages")
	}
}

func TestFilterHiddenLastDropsADeletedSummary(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{5}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	out, err := m.filterHiddenLast(ctx, nil, "u1", map[string]*sdkws.MsgData{
		"c1": msgData(5),
		"c2": msgData(7),
	})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if _, ok := out["c1"]; ok {
		t.Fatal("a deleted last message must not be returned as a summary")
	}
	if msg, ok := out["c2"]; !ok || msg.Seq != 7 {
		t.Fatal("an untouched conversation must keep its summary")
	}
}

func TestRecordDeletionRefusesWithoutALedger(t *testing.T) {
	if _, err := (&msgServer{}).recordDeletion(context.Background(), "c1", "u1",
		lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1}, "op1"); err == nil {
		t.Fatal("a deletion without deletion evidence must be refused")
	}
}

func TestRecordDeletionReplaysAndRefusesConflicts(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())

	first, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1, 2}, "op1")
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	replay, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1, 2}, "op1")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("an identical replay must return the original result, got %+v", replay)
	}
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1, 2, 3}, "op1"); err == nil {
		t.Fatal("a reused identifier with different parameters must be refused")
	}
}

func TestRecordDeletionAllocatesAnIdentifierForAnOldClient(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1}, ""); err != nil {
		t.Fatalf("an old client without an operation identifier must still be served: %v", err)
	}
}

func TestRecordDeletionRefusesABatchThatIsTooLarge(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	seqs := make([]int64, 0, lifecycle.MaxSeqsPerOperation+1)
	for i := int64(1); i <= int64(lifecycle.MaxSeqsPerOperation)+1; i++ {
		seqs = append(seqs, i)
	}
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, seqs, "op1"); err == nil {
		t.Fatal("a batch larger than one operation may carry must be refused")
	}
}
