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
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	pbconversation "github.com/openimsdk/protocol/conversation"
	"github.com/openimsdk/protocol/wrapperspb"
	"github.com/openimsdk/tools/mcontext"
)

// recordingConversationDB records what UpdateConversation would write. The
// embedded interface stays nil, so any other method panics: the test stays
// honest about the paths it exercises.
type recordingConversationDB struct {
	controller.ConversationDatabase
	calls          int
	userIDs        []string
	conversationID string
	args           map[string]any
}

func (r *recordingConversationDB) UpdateUsersConversationField(_ context.Context, userIDs []string, conversationID string, args map[string]any) error {
	r.calls++
	r.userIDs = userIDs
	r.conversationID = conversationID
	r.args = args
	return nil
}

func ownerContext() context.Context {
	return mcontext.WithOpUserIDContext(context.Background(), "u1")
}

func adminContext() context.Context {
	ctx := mcontext.WithOpUserIDContext(context.Background(), "imAdmin")
	return authverify.WithIMAdminUserIDs(ctx, []string{"imAdmin"})
}

func TestUpdateConversationRefusesWatermarkFields(t *testing.T) {
	cases := []struct {
		name string
		req  *pbconversation.UpdateConversationReq
	}{
		{"min seq", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MinSeq: &wrapperspb.Int64Value{Value: 10}}},
		{"max seq", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MaxSeq: &wrapperspb.Int64Value{Value: 20}}},
		{"both", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MinSeq: &wrapperspb.Int64Value{Value: 10}, MaxSeq: &wrapperspb.Int64Value{Value: 20}}},
		{"zero min seq", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MinSeq: &wrapperspb.Int64Value{Value: 0}}},
		{"negative max seq", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MaxSeq: &wrapperspb.Int64Value{Value: -1}}},
		{"watermark beside other fields", &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, Ex: &wrapperspb.StringValue{Value: "x"}, MinSeq: &wrapperspb.Int64Value{Value: 10}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := &recordingConversationDB{}
			server := &conversationServer{conversationDatabase: db}
			if _, err := server.UpdateConversation(ownerContext(), tc.req); err == nil {
				t.Fatal("a request that carries a visibility watermark must be refused")
			}
			if db.calls != 0 {
				t.Fatalf("a refused request must not reach the database, got %d calls", db.calls)
			}
		})
	}
}

func TestUpdateConversationRefusesWatermarkForAdministrator(t *testing.T) {
	if !authverify.IsAdmin(adminContext()) {
		t.Fatal("the administrator context is not an administrator")
	}
	db := &recordingConversationDB{}
	server := &conversationServer{conversationDatabase: db}
	req := &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}, MinSeq: &wrapperspb.Int64Value{Value: 10}}
	if _, err := server.UpdateConversation(adminContext(), req); err == nil {
		t.Fatal("an administrator must not write a visibility watermark through this entry")
	}
	if db.calls != 0 {
		t.Fatalf("a refused request must not reach the database, got %d calls", db.calls)
	}
}

func TestUpdateConversationWritesOnlyNonWatermarkFields(t *testing.T) {
	db := &recordingConversationDB{}
	server := &conversationServer{conversationDatabase: db}
	req := &pbconversation.UpdateConversationReq{
		ConversationID: "c1",
		UserIDs:        []string{"u1"},
		Ex:             &wrapperspb.StringValue{Value: "x"},
		IsPinned:       &wrapperspb.BoolValue{Value: true},
		RecvMsgOpt:     &wrapperspb.Int32Value{Value: 1},
	}
	if _, err := server.UpdateConversation(ownerContext(), req); err != nil {
		t.Fatalf("a request without watermarks must succeed, got %v", err)
	}
	if db.calls != 1 {
		t.Fatalf("the database must be updated once, got %d calls", db.calls)
	}
	if db.conversationID != "c1" || len(db.userIDs) != 1 || db.userIDs[0] != "u1" {
		t.Fatalf("the update targeted %v / %q, want [u1] / c1", db.userIDs, db.conversationID)
	}
	for _, field := range []string{"min_seq", "max_seq"} {
		if _, ok := db.args[field]; ok {
			t.Fatalf("the entry wrote the authoritative field %q", field)
		}
	}
	if db.args["ex"] != "x" || db.args["is_pinned"] != true || db.args["recv_msg_opt"] != int32(1) {
		t.Fatalf("unexpected update fields: %v", db.args)
	}
}

func TestUpdateConversationRefusesAnotherUser(t *testing.T) {
	db := &recordingConversationDB{}
	server := &conversationServer{conversationDatabase: db}
	req := &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u2"}, Ex: &wrapperspb.StringValue{Value: "x"}}
	if _, err := server.UpdateConversation(ownerContext(), req); err == nil {
		t.Fatal("a caller must not update another user's conversation")
	}
	if db.calls != 0 {
		t.Fatalf("a refused request must not reach the database, got %d calls", db.calls)
	}
}

func TestUpdateConversationWithoutFieldsDoesNotWrite(t *testing.T) {
	db := &recordingConversationDB{}
	server := &conversationServer{conversationDatabase: db}
	req := &pbconversation.UpdateConversationReq{ConversationID: "c1", UserIDs: []string{"u1"}}
	if _, err := server.UpdateConversation(ownerContext(), req); err != nil {
		t.Fatalf("an empty update must succeed, got %v", err)
	}
	if db.calls != 0 {
		t.Fatalf("an empty update must not write, got %d calls", db.calls)
	}
}

// The refusal above runs first, so it alone cannot prove that the write path
// is gone. This asserts the builder itself, independently of the refusal.
func TestUpdateConversationFieldsNeverCarryWatermarks(t *testing.T) {
	req := &pbconversation.UpdateConversationReq{
		ConversationID: "c1",
		UserIDs:        []string{"u1"},
		Ex:             &wrapperspb.StringValue{Value: "x"},
		MinSeq:         &wrapperspb.Int64Value{Value: 10},
		MaxSeq:         &wrapperspb.Int64Value{Value: 20},
	}
	fields := updateConversationFields(req)
	for _, field := range []string{"min_seq", "max_seq"} {
		if _, ok := fields[field]; ok {
			t.Fatalf("the field builder produced the authoritative field %q", field)
		}
	}
	if fields["ex"] != "x" {
		t.Fatalf("the field builder dropped an ordinary field: %v", fields)
	}
}
