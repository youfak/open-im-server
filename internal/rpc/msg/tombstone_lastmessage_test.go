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
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// stubMessageSource answers like the message database: one entry per
// requested sequence, and a placeholder for a sequence that is not stored.
type stubMessageSource struct {
	msgs map[int64]*sdkws.MsgData
	err  error
}

func (s stubMessageSource) GetMessageBySeqs(_ context.Context, _ string, _ string, seqs []int64) ([]*sdkws.MsgData, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*sdkws.MsgData, 0, len(seqs))
	for _, seq := range seqs {
		if msg, ok := s.msgs[seq]; ok {
			out = append(out, msg)
			continue
		}
		out = append(out, &sdkws.MsgData{Seq: seq, Status: constant.MsgStatusHasDeleted})
	}
	return out, nil
}

func TestFilterHiddenLastFallsBackToTheNewestVisibleMessage(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{12}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	source := stubMessageSource{msgs: map[int64]*sdkws.MsgData{
		10: msgData(10),
		11: msgData(11),
	}}
	out, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	got, ok := out["c1"]
	if !ok || got.Seq != 11 {
		t.Fatalf("the summary must fall back to the newest visible message, got %+v", out)
	}
}

func TestFilterHiddenLastSkipsMessagesThatAreNotStored(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{12}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	// Sequences 11 and 10 are not stored any more, so only 9 may be shown.
	source := stubMessageSource{msgs: map[int64]*sdkws.MsgData{9: msgData(9)}}
	out, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	got, ok := out["c1"]
	if !ok || got.Seq != 9 {
		t.Fatalf("a placeholder must never become a summary, got %+v", out)
	}
}

func TestFilterHiddenLastOmitsWhenNothingVisibleRemains(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonCleared, 1, 100, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	source := stubMessageSource{msgs: map[int64]*sdkws.MsgData{10: msgData(10), 11: msgData(11)}}
	out, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if _, ok := out["c1"]; ok {
		t.Fatalf("a conversation without a visible message must have no summary, got %+v", out)
	}
}

func TestFilterHiddenLastKeepsAnUntouchedConversation(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	source := stubMessageSource{}
	out, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if got, ok := out["c1"]; !ok || got.Seq != 12 {
		t.Fatalf("an untouched conversation must keep its own summary, got %+v", out)
	}
}

// Another account private deletion must not change this account summary.
func TestFilterHiddenLastIgnoresAnotherAccountsPrivateDeletion(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{12}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	source := stubMessageSource{msgs: map[int64]*sdkws.MsgData{11: msgData(11)}}
	out, err := m.filterHiddenLast(ctx, source, "u2", map[string]*sdkws.MsgData{"c1": msgData(12)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if got, ok := out["c1"]; !ok || got.Seq != 12 {
		t.Fatalf("the other party must keep the message, got %+v", out)
	}
}

func TestFilterHiddenLastRefusesWhenTheSourceFails(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{12}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	source := stubMessageSource{err: errors.New("storage unavailable")}
	if _, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)}); err == nil {
		t.Fatal("a storage failure must not be answered with a guessed summary")
	}
}

func TestFilterHiddenLastRefusesWhenTheLedgerFailsDuringTheFallback(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(failingStore{err: errors.New("ledger unavailable")})
	source := stubMessageSource{msgs: map[int64]*sdkws.MsgData{11: msgData(11)}}
	if _, err := m.filterHiddenLast(ctx, source, "u1", map[string]*sdkws.MsgData{"c1": msgData(12)}); err == nil {
		t.Fatal("a failing ledger must refuse instead of returning an unfiltered summary")
	}
}
