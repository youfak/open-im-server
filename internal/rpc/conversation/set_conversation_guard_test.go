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
)

// recordingSetConversationDB answers the read and records every write of the
// deprecated single conversation entry.
type recordingSetConversationDB struct {
	controller.ConversationDatabase
	stored      *dbModel.Conversation
	readOwner   string
	fieldWrites int
	docWrites   int
	fields      map[string]any
	documents   []*dbModel.Conversation
}

func (r *recordingSetConversationDB) FindConversations(_ context.Context, ownerUserID string, _ []string) ([]*dbModel.Conversation, error) {
	r.readOwner = ownerUserID
	if r.stored == nil {
		return nil, nil
	}
	return []*dbModel.Conversation{r.stored}, nil
}

func (r *recordingSetConversationDB) UpdateUsersConversationField(_ context.Context, _ []string, _ string, args map[string]any) error {
	r.fieldWrites++
	r.fields = args
	return nil
}

func (r *recordingSetConversationDB) SetUserConversations(_ context.Context, _ string, conversations []*dbModel.Conversation) error {
	r.docWrites++
	r.documents = conversations
	return nil
}

func storedSetConversation() *dbModel.Conversation {
	return &dbModel.Conversation{
		OwnerUserID:      "u1",
		ConversationID:   "c1",
		ConversationType: constant.SingleChatType,
		UserID:           "u2",
		MinSeq:           5,
		MaxSeq:           9,
	}
}

// The write target is the owner, so the owner is what must be authorized.
// Checking the peer instead lets any caller write into another account.
func TestSetConversationRefusesAnotherOwner(t *testing.T) {
	db := &recordingSetConversationDB{stored: storedSetConversation()}
	server := &conversationServer{conversationDatabase: db}
	req := &pbconversation.SetConversationReq{Conversation: &pbconversation.Conversation{
		OwnerUserID:    "u2",
		UserID:         "u1",
		ConversationID: "c1",
	}}
	if _, err := server.SetConversation(ownerContext(), req); err == nil {
		t.Fatal("a caller must not write into another account's conversation")
	}
	if db.fieldWrites != 0 || db.docWrites != 0 {
		t.Fatalf("a refused request must not write, got %d field and %d document writes", db.fieldWrites, db.docWrites)
	}
	if db.readOwner != "" {
		t.Fatal("an unauthorized request must not even read another account's conversation")
	}
}

func TestSetConversationRefusesAProtectedWatermark(t *testing.T) {
	cases := map[string]*pbconversation.Conversation{
		"min seq": {OwnerUserID: "u1", ConversationID: "c1", MinSeq: 10},
		"max seq": {OwnerUserID: "u1", ConversationID: "c1", MaxSeq: 20},
		"both":    {OwnerUserID: "u1", ConversationID: "c1", MinSeq: 10, MaxSeq: 20},
	}
	for name, conversation := range cases {
		t.Run(name, func(t *testing.T) {
			db := &recordingSetConversationDB{stored: storedSetConversation()}
			server := &conversationServer{conversationDatabase: db}
			if _, err := server.SetConversation(ownerContext(), &pbconversation.SetConversationReq{Conversation: conversation}); err == nil {
				t.Fatal("an explicit attempt to change a protected field must be refused")
			}
			if db.fieldWrites != 0 || db.docWrites != 0 {
				t.Fatal("a refused request must not write")
			}
		})
	}
}

// The identity of an existing conversation is server authoritative. The
// watermarks are carried unchanged here, so only the identity differs.
func TestSetConversationRefusesAnIdentityChange(t *testing.T) {
	cases := map[string]*pbconversation.Conversation{
		"conversation type": {OwnerUserID: "u1", ConversationID: "c1", ConversationType: constant.ReadGroupChatType, MinSeq: 5, MaxSeq: 9},
		"peer":              {OwnerUserID: "u1", ConversationID: "c1", UserID: "u3", MinSeq: 5, MaxSeq: 9},
		"group":             {OwnerUserID: "u1", ConversationID: "c1", GroupID: "g1", MinSeq: 5, MaxSeq: 9},
	}
	for name, conversation := range cases {
		t.Run(name, func(t *testing.T) {
			db := &recordingSetConversationDB{stored: storedSetConversation()}
			server := &conversationServer{conversationDatabase: db}
			if _, err := server.SetConversation(ownerContext(), &pbconversation.SetConversationReq{Conversation: conversation}); err == nil {
				t.Fatal("the identity of an existing conversation must not be changed")
			}
			if db.fieldWrites != 0 || db.docWrites != 0 {
				t.Fatal("a refused request must not write")
			}
		})
	}
}

func TestSetConversationRequiresAnOwnerAndAConversation(t *testing.T) {
	server := &conversationServer{conversationDatabase: &recordingSetConversationDB{}}
	cases := map[string]*pbconversation.SetConversationReq{
		"no request":      nil,
		"no conversation": {},
		"no owner":        {Conversation: &pbconversation.Conversation{ConversationID: "c1"}},
		"no identifier":   {Conversation: &pbconversation.Conversation{OwnerUserID: "u1"}},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := server.SetConversation(ownerContext(), req); err == nil {
				t.Fatal("an unusable request must be refused")
			}
		})
	}
}

// The builder of the deprecated entry must never produce a protected field,
// so no request can write or reset a watermark through it.
func TestSetConversationFieldsNeverCarryProtectedFields(t *testing.T) {
	req := &pbconversation.Conversation{
		OwnerUserID:           "u1",
		ConversationID:        "c1",
		ConversationType:      constant.SingleChatType,
		UserID:                "u2",
		GroupID:               "g1",
		MinSeq:                10,
		MaxSeq:                20,
		Ex:                    "x",
		IsPinned:              true,
		RecvMsgOpt:            1,
		LatestMsgDestructTime: 1700000000000,
	}
	fields := setConversationFields(req)
	for _, field := range []string{
		"min_seq", "max_seq", "owner_user_id", "conversation_id",
		"conversation_type", "user_id", "group_id", "create_time",
	} {
		if _, ok := fields[field]; ok {
			t.Fatalf("the builder produced the protected field %q", field)
		}
	}
	if fields["ex"] != "x" || fields["is_pinned"] != true || fields["recv_msg_opt"] != int32(1) {
		t.Fatalf("the builder dropped an ordinary field: %v", fields)
	}
	if err := onlyUpdatableFields(fields); err != nil {
		t.Fatalf("the builder produced a field outside the whitelist: %v", err)
	}
}

// A conversation that does not exist yet may not be created with a watermark.
func TestGuardSetConversationRefusesAWatermarkOnANewConversation(t *testing.T) {
	req := &pbconversation.Conversation{OwnerUserID: "u1", ConversationID: "c1", MinSeq: 7}
	if err := guardSetConversation(context.Background(), req, nil); err == nil {
		t.Fatal("a watermark on a conversation that does not exist must be refused")
	}
}

// A watermark that carries the value the server already stores is ignored
// and counted.
func TestGuardSetConversationIgnoresUnchangedWatermarks(t *testing.T) {
	before := ProtectedFieldIgnoredCount()
	req := &pbconversation.Conversation{OwnerUserID: "u1", ConversationID: "c1", MinSeq: 5, MaxSeq: 9}
	if err := guardSetConversation(context.Background(), req, storedSetConversation()); err != nil {
		t.Fatalf("unchanged watermarks must be ignored: %v", err)
	}
	if got := ProtectedFieldIgnoredCount(); got != before+2 {
		t.Fatalf("counter = %d, want %d", got, before+2)
	}
}

// A plain protocol field cannot distinguish an absent value from its default,
// so a zero watermark is treated as not supplied and is not counted.
func TestGuardSetConversationTreatsAZeroWatermarkAsAbsent(t *testing.T) {
	before := ProtectedFieldIgnoredCount()
	req := &pbconversation.Conversation{OwnerUserID: "u1", ConversationID: "c1"}
	if err := guardSetConversation(context.Background(), req, storedSetConversation()); err != nil {
		t.Fatalf("a zero watermark must not be an attempt to change anything: %v", err)
	}
	if got := ProtectedFieldIgnoredCount(); got != before {
		t.Fatalf("counter = %d, want %d", got, before)
	}
}
