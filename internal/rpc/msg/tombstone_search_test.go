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
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// singleChatSearchResult builds a single chat result between u1 and u2. The
// conversation the send path derives for it is "si_u1_u2".
func singleChatSearchResult(seq int64) *pbmsg.SearchedMsgData {
	return &pbmsg.SearchedMsgData{MsgData: &sdkws.MsgData{
		Seq:         seq,
		SessionType: constant.SingleChatType,
		SendID:      "u1",
		RecvID:      "u2",
	}}
}

const singleChatConversationID = "si_u1_u2"

func TestFilterSearchedForEveryoneRemovesWhatWasDeletedForEverybody(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, singleChatConversationID, "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{2}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	logs := []*pbmsg.SearchedMsgData{singleChatSearchResult(1), singleChatSearchResult(2), singleChatSearchResult(3)}
	out, err := m.filterSearchedForEveryone(ctx, logs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(out) != 2 || out[0].MsgData.Seq != 1 || out[1].MsgData.Seq != 3 {
		t.Fatalf("a message deleted for everybody must never be searched, got %d results", len(out))
	}
}

func TestFilterSearchedForEveryoneKeepsAnotherAccountsPrivateDeletion(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordDeletion(ctx, singleChatConversationID, "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{2}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	logs := []*pbmsg.SearchedMsgData{singleChatSearchResult(1), singleChatSearchResult(2)}
	out, err := m.filterSearchedForEveryone(ctx, logs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("a private deletion must not be decided for a caller without a user view, got %d results", len(out))
	}
}

func TestFilterSearchedForEveryoneRemovesAClearedHistory(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordRangeDeletion(ctx, singleChatConversationID, "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonCleared, 1, 100, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	logs := []*pbmsg.SearchedMsgData{singleChatSearchResult(50), singleChatSearchResult(101)}
	out, err := m.filterSearchedForEveryone(ctx, logs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(out) != 1 || out[0].MsgData.Seq != 101 {
		t.Fatalf("a cleared history must not be searched, got %d results", len(out))
	}
}

func TestFilterSearchedForEveryoneRefusesAnUnresolvableConversation(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	unknown := &pbmsg.SearchedMsgData{MsgData: &sdkws.MsgData{Seq: 1, SessionType: 99}}
	if _, err := m.filterSearchedForEveryone(ctx, []*pbmsg.SearchedMsgData{unknown}); err == nil {
		t.Fatal("a result whose conversation cannot be resolved must not be returned unchecked")
	}
}

func TestFilterSearchedForEveryoneRefusesWhenTheLedgerFails(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(failingStore{err: errors.New("ledger unavailable")})
	if _, err := m.filterSearchedForEveryone(ctx, []*pbmsg.SearchedMsgData{singleChatSearchResult(1)}); err == nil {
		t.Fatal("a failing ledger must refuse instead of returning unfiltered results")
	}
}

func TestFilterSearchedForEveryoneRefusesWithoutALedger(t *testing.T) {
	ctx := context.Background()
	if _, err := (&msgServer{}).filterSearchedForEveryone(ctx, []*pbmsg.SearchedMsgData{singleChatSearchResult(1)}); err == nil {
		t.Fatal("a server without deletion evidence must refuse")
	}
}

func TestFilterSearchedForEveryoneKeepsAnEmptyResult(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	out, err := m.filterSearchedForEveryone(ctx, nil)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("an empty result must stay empty")
	}
}
