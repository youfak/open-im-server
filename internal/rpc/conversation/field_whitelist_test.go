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

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	dbModel "github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
	pbconversation "github.com/openimsdk/protocol/conversation"
	"github.com/openimsdk/protocol/wrapperspb"
)

func TestOnlyUpdatableFieldsAcceptsTheWhitelist(t *testing.T) {
	if err := onlyUpdatableFields(map[string]any{
		"recv_msg_opt":             int32(1),
		"is_pinned":                true,
		"is_private_chat":          true,
		"burn_duration":            int32(30),
		"group_at_type":            int32(1),
		"attached_info":            "a",
		"ex":                       "x",
		"is_msg_destruct":          true,
		"msg_destruct_time":        int64(1),
		"latest_msg_destruct_time": int64(1),
	}); err != nil {
		t.Fatalf("the whitelist must be accepted: %v", err)
	}
	if err := onlyUpdatableFields(nil); err != nil {
		t.Fatalf("an empty update must be accepted: %v", err)
	}
}

func TestOnlyUpdatableFieldsRefusesAProtectedField(t *testing.T) {
	for _, field := range []string{
		"min_seq", "max_seq", "owner_user_id", "conversation_id",
		"conversation_type", "user_id", "group_id", "create_time",
		"has_read_seq", "version", "unknown_field",
	} {
		t.Run(field, func(t *testing.T) {
			if err := onlyUpdatableFields(map[string]any{field: int64(1)}); err == nil {
				t.Fatalf("the field %q must not be writable through a generic update", field)
			}
		})
	}
}

// A field can never be both updatable and protected.
func TestWhitelistAndProtectedSetsAreDisjoint(t *testing.T) {
	for field := range updatableConversationFields {
		if _, ok := protectedConversationFields[field]; ok {
			t.Fatalf("the field %q is both updatable and protected", field)
		}
	}
}

func TestDecideProtectedField(t *testing.T) {
	cases := []struct {
		name      string
		supplied  bool
		requested int64
		stored    int64
		found     bool
		want      protectedFieldDecision
	}{
		{"not supplied", false, 10, 5, true, protectedFieldAbsent},
		{"unchanged", true, 5, 5, true, protectedFieldUnchanged},
		{"modified", true, 10, 5, true, protectedFieldRefused},
		{"cleared", true, 0, 5, true, protectedFieldRefused},
		{"default on a new conversation", true, 0, 0, false, protectedFieldUnchanged},
		{"set on a new conversation", true, 7, 0, false, protectedFieldRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := decideProtectedField(tc.supplied, tc.requested, tc.stored, tc.found); got != tc.want {
				t.Fatalf("decision = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRecordIgnoredProtectedFieldCounts(t *testing.T) {
	before := ProtectedFieldIgnoredCount()
	recordIgnoredProtectedField(context.Background(), "test", "min_seq", protectedFieldUnchanged)
	if got := ProtectedFieldIgnoredCount(); got != before+1 {
		t.Fatalf("counter = %d, want %d", got, before+1)
	}
}

// guardedConversationDB answers the reads the guard needs and records every
// write, so a refused request can be shown to reach no write at all.
type guardedConversationDB struct {
	controller.ConversationDatabase
	stored map[string][]*dbModel.Conversation
	writes int
}

func (g *guardedConversationDB) FindConversations(_ context.Context, ownerUserID string, _ []string) ([]*dbModel.Conversation, error) {
	return g.stored[ownerUserID], nil
}

func (g *guardedConversationDB) SetUsersConversationFieldTx(_ context.Context, _ []string, _ *dbModel.Conversation, _ map[string]any) error {
	g.writes++
	return nil
}

func (g *guardedConversationDB) SyncPeerUserPrivateConversationTx(_ context.Context, _ []*dbModel.Conversation) error {
	g.writes++
	return nil
}

func storedConversation(minSeq, maxSeq int64) *dbModel.Conversation {
	return &dbModel.Conversation{ConversationID: "c1", MinSeq: minSeq, MaxSeq: maxSeq}
}

func TestSetConversationsRefusesAnExplicitWatermarkChange(t *testing.T) {
	cases := map[string]*pbconversation.ConversationReq{
		"min seq":         {ConversationID: "c1", ConversationType: constant.SingleChatType, MinSeq: &wrapperspb.Int64Value{Value: 10}},
		"max seq":         {ConversationID: "c1", ConversationType: constant.SingleChatType, MaxSeq: &wrapperspb.Int64Value{Value: 20}},
		"cleared min seq": {ConversationID: "c1", ConversationType: constant.SingleChatType, MinSeq: &wrapperspb.Int64Value{Value: 0}},
	}
	for name, conversation := range cases {
		t.Run(name, func(t *testing.T) {
			db := &guardedConversationDB{stored: map[string][]*dbModel.Conversation{"u1": {storedConversation(5, 9)}}}
			server := &conversationServer{conversationDatabase: db}
			req := &pbconversation.SetConversationsReq{UserIDs: []string{"u1"}, Conversation: conversation}
			if _, err := server.SetConversations(ownerContext(), req); err == nil {
				t.Fatal("an explicit attempt to change a protected field must be refused")
			}
			if db.writes != 0 {
				t.Fatalf("a refused request must not write, got %d writes", db.writes)
			}
		})
	}
}

// A protected field that carries the value the server already stores is not
// an attempt to change anything: it is ignored and counted.
func TestGuardIgnoresAnUnchangedWatermark(t *testing.T) {
	before := ProtectedFieldIgnoredCount()
	existing := map[string]*dbModel.Conversation{"u1": storedConversation(5, 9)}
	req := &pbconversation.ConversationReq{ConversationID: "c1", MinSeq: &wrapperspb.Int64Value{Value: 5}, MaxSeq: &wrapperspb.Int64Value{Value: 9}}
	if err := guardProtectedConversationFields(context.Background(), "SetConversations", req, []string{"u1"}, existing); err != nil {
		t.Fatalf("an unchanged protected field must be ignored: %v", err)
	}
	if got := ProtectedFieldIgnoredCount(); got != before+2 {
		t.Fatalf("counter = %d, want %d", got, before+2)
	}
}

// A user whose conversation does not exist yet may not have a watermark
// written for it either.
func TestGuardRefusesAWatermarkOnANewConversation(t *testing.T) {
	req := &pbconversation.ConversationReq{ConversationID: "c1", MinSeq: &wrapperspb.Int64Value{Value: 7}}
	if err := guardProtectedConversationFields(context.Background(), "SetConversations", req, []string{"u1"}, nil); err == nil {
		t.Fatal("a watermark on a conversation that does not exist must be refused")
	}
	defaultReq := &pbconversation.ConversationReq{ConversationID: "c1", MinSeq: &wrapperspb.Int64Value{Value: 0}}
	if err := guardProtectedConversationFields(context.Background(), "SetConversations", defaultReq, []string{"u1"}, nil); err != nil {
		t.Fatalf("the default value of a field an old client never set must be ignored: %v", err)
	}
}

// One user whose stored value differs is enough to refuse the whole batch.
func TestGuardRefusesTheWholeBatch(t *testing.T) {
	existing := map[string]*dbModel.Conversation{
		"u1": storedConversation(5, 9),
		"u2": storedConversation(11, 9),
	}
	req := &pbconversation.ConversationReq{ConversationID: "c1", MinSeq: &wrapperspb.Int64Value{Value: 5}}
	if err := guardProtectedConversationFields(context.Background(), "SetConversations", req, []string{"u1", "u2"}, existing); err == nil {
		t.Fatal("a batch must be refused as a whole when one user would change")
	}
}
