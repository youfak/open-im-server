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
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// stubSummaryDatabase answers only the one message database call the
// conversation summary performs, so the test does not need a database.
type stubSummaryDatabase struct {
	controller.CommonMsgDatabase
	msgs map[string]*sdkws.MsgData
	// earlier answers the lookback the summary recomputation performs.
	earlier map[int64]*sdkws.MsgData
	err     error
	// seen records the view the summary was read with.
	seen *string
}

func (s stubSummaryDatabase) FindOneByDocIDs(_ context.Context, userID string, _ []string, _ map[string]int64) (map[string]*sdkws.MsgData, error) {
	if s.seen != nil {
		*s.seen = userID
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.msgs, nil
}

// GetMessageBySeqs answers the lookback. The stub embeds the database
// interface, so without this method the lookback would call a nil
// interface and panic instead of returning an empty result.
func (s stubSummaryDatabase) GetMessageBySeqs(_ context.Context, _ string, _ string, seqs []int64) ([]*sdkws.MsgData, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*sdkws.MsgData, 0, len(seqs))
	for _, seq := range seqs {
		if msg, ok := s.earlier[seq]; ok && msg != nil {
			out = append(out, msg)
		}
	}
	return out, nil
}

func summaryServer(store lifecycle.Store, db stubSummaryDatabase) *msgServer {
	return &msgServer{tombstones: store, MsgDatabase: db}
}

func TestGetMsgByConversationIDsFiltersDeletedSummaries(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	m := serverWithLedger(store)
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{5}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	if _, err := m.recordDeletion(ctx, "c2", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{7}, "op2"); err != nil {
		t.Fatalf("record: %v", err)
	}
	msgs := map[string]*sdkws.MsgData{
		"c1": msgData(5),
		"c2": msgData(7),
		"c3": msgData(9),
	}
	server := summaryServer(store, stubSummaryDatabase{msgs: msgs})

	// The actor loses c1 (private deletion) and c2 (deletion for everybody).
	resp, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if _, ok := resp.MsgDatas["c1"]; ok {
		t.Fatal("a deleted summary must never be returned to the actor")
	}
	if _, ok := resp.MsgDatas["c2"]; ok {
		t.Fatal("a summary deleted for everybody must never be returned")
	}
	if msg, ok := resp.MsgDatas["c3"]; !ok || msg.Seq != 9 {
		t.Fatalf("an untouched summary must stay visible, got %+v", resp.MsgDatas)
	}

	// The other party keeps c1: a private deletion is isolated to its actor.
	other, err := summaryServer(store, stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{
		"c1": msgData(5),
		"c2": msgData(7),
	}}).GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u2"})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if _, ok := other.MsgDatas["c1"]; !ok {
		t.Fatal("a private deletion must not hide the summary from the other party")
	}
	if _, ok := other.MsgDatas["c2"]; ok {
		t.Fatal("a summary deleted for everybody must never be returned")
	}
}

func TestGetMsgByConversationIDsRefusesAnEmptyUserID(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	server := summaryServer(store, stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{"c1": msgData(5)}})
	if _, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{}); err == nil {
		t.Fatal("a request without a userID must be refused instead of returning an unfiltered summary")
	}
}

func TestGetMsgByConversationIDsRefusesWhenTheLedgerFails(t *testing.T) {
	ctx := context.Background()
	for _, ledgerErr := range []error{errors.New("ledger unavailable"), lifecycle.ErrUnreadableRecord} {
		server := summaryServer(failingStore{err: ledgerErr}, stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{"c1": msgData(5)}})
		resp, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"})
		if err == nil || resp != nil {
			t.Fatalf("a failing ledger (%v) must refuse instead of returning messages", ledgerErr)
		}
	}
}

func TestGetMsgByConversationIDsRefusesWithoutALedger(t *testing.T) {
	ctx := context.Background()
	server := summaryServer(nil, stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{"c1": msgData(5)}})
	if _, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"}); err == nil {
		t.Fatal("a server without deletion evidence must refuse")
	}
}

func TestGetMsgByConversationIDsRefusesWhenTheDatabaseFails(t *testing.T) {
	ctx := context.Background()
	server := summaryServer(lifecycle.NewMemoryStore(), stubSummaryDatabase{err: errors.New("database unavailable")})
	if _, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"}); err == nil {
		t.Fatal("a database failure must be returned")
	}
}

func TestGetMsgByConversationIDsKeepsAnEmptySummary(t *testing.T) {
	ctx := context.Background()
	server := summaryServer(lifecycle.NewMemoryStore(), stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{}})
	resp, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if len(resp.MsgDatas) != 0 {
		t.Fatalf("an empty result must stay empty, got %+v", resp.MsgDatas)
	}
}

func TestGetMsgByConversationIDsRecomputesTheSummary(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	m := serverWithLedger(store)
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{12}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	server := summaryServer(store, stubSummaryDatabase{
		msgs:    map[string]*sdkws.MsgData{"c1": msgData(12)},
		earlier: map[int64]*sdkws.MsgData{10: msgData(10), 11: msgData(11)},
	})
	resp, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{
		UserID:          "u1",
		ConversationIDs: []string{"c1"},
		MaxSeqs:         map[string]int64{"c1": 12},
	})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	got, ok := resp.MsgDatas["c1"]
	if !ok || got.Seq != 11 {
		t.Fatalf("a deleted summary must be replaced by the newest visible message, got %+v", resp.MsgDatas)
	}
}

func TestGetMsgByConversationIDsUsesTheAuthoritativeSequence(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	m := serverWithLedger(store)
	if _, err := m.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{7}, "op2"); err != nil {
		t.Fatalf("record: %v", err)
	}
	// The stored sequence disagrees with the sequence the summary was read
	// from, so the ledger must be asked about the authoritative one.
	server := summaryServer(store, stubSummaryDatabase{msgs: map[string]*sdkws.MsgData{"c1": msgData(3)}})
	resp, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{
		UserID:          "u1",
		ConversationIDs: []string{"c1"},
		MaxSeqs:         map[string]int64{"c1": 7},
	})
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if _, ok := resp.MsgDatas["c1"]; ok {
		t.Fatalf("a stale stored sequence must not make a deleted summary visible, got %+v", resp.MsgDatas)
	}
}

// The summary embeds quotes, so it must be read with the requesting user's
// view: a message that user deleted for themselves must not stay readable
// through the copy a quote of it embeds.
func TestGetMsgByConversationIDsReadsTheSummaryWithTheRequestingUsersView(t *testing.T) {
	ctx := context.Background()
	var seen string
	server := summaryServer(lifecycle.NewMemoryStore(), stubSummaryDatabase{
		msgs: map[string]*sdkws.MsgData{"c1": msgData(5)},
		seen: &seen,
	})
	if _, err := server.GetMsgByConversationIDs(ctx, &pbmsg.GetMsgByConversationIDsReq{UserID: "u1"}); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if seen != "u1" {
		t.Fatalf("the summary was read with view %q, want the requesting user", seen)
	}
}
