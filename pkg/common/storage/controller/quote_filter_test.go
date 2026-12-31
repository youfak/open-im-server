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

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
)

const quotedSecret = "SECRET-QUOTED-PLAINTEXT"

// stubQuoteDocDatabase answers only the quoted message lookup.
type stubQuoteDocDatabase struct {
	database.Msg
	msgs   map[int64]*model.MsgInfoModel
	err    error
	docIDs []string
}

func (s *stubQuoteDocDatabase) GetMsgBySeqIndexIn1Doc(_ context.Context, _ string, docID string, seqs []int64) ([]*model.MsgInfoModel, error) {
	s.docIDs = append(s.docIDs, docID)
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*model.MsgInfoModel, 0, len(seqs))
	for _, seq := range seqs {
		if msg, ok := s.msgs[seq]; ok {
			out = append(out, msg)
		}
	}
	return out, nil
}

func quoteInfoModel(quoted *quoteMsgData) *model.MsgInfoModel {
	content, err := json.Marshal(&quoteContent{Text: "reply", QuoteMessage: quoted})
	if err != nil {
		panic(err)
	}
	return &model.MsgInfoModel{
		Msg: &model.MsgDataModel{
			SendID:      "u1",
			RecvID:      "u2",
			SessionType: constant.SingleChatType,
			ContentType: constant.Quote,
			Content:     string(content),
			Seq:         99,
		},
	}
}

func embeddedQuote(t *testing.T, msg *model.MsgInfoModel) *quoteMsgData {
	t.Helper()
	var content quoteContent
	if err := json.Unmarshal([]byte(msg.Msg.Content), &content); err != nil {
		t.Fatalf("quote content is not valid json: %v", err)
	}
	if content.QuoteMessage == nil {
		t.Fatal("the quote message no longer embeds a quoted message")
	}
	return content.QuoteMessage
}

func quoteDatabase(msgs map[int64]*model.MsgInfoModel) *commonMsgDatabase {
	return &commonMsgDatabase{
		msgDocDatabase: &stubQuoteDocDatabase{msgs: msgs},
		msgTable:       model.MsgDocModel{},
		tombstones:     &stubQuoteTombstones{},
	}
}

func visibleQuoted() *model.MsgInfoModel {
	return &model.MsgInfoModel{Msg: &model.MsgDataModel{
		Seq:         12,
		ClientMsgID: "quoted-client-id",
		ContentType: constant.Text,
		Content:     quotedSecret,
	}}
}

func quotedMessage(seq int64) *quoteMsgData {
	return &quoteMsgData{
		SendID:      "u2",
		RecvID:      "u1",
		ClientMsgID: "quoted-client-id",
		ContentType: constant.Text,
		Content:     quotedSecret,
		Seq:         seq,
	}
}

func TestApplyQuoteFilterKeepsAVisibleQuote(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := quoteInfoModel(quotedMessage(12))
	before := msg.Msg.Content
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
		t.Fatalf("a visible quote was refused: %v", err)
	}
	if msg.Msg.Content != before {
		t.Fatalf("a visible quote was rewritten: %q", msg.Msg.Content)
	}
}

func TestApplyQuoteFilterReplacesARevokedQuote(t *testing.T) {
	ctx := context.Background()
	revoked := visibleQuoted()
	revoked.Msg.ContentType = constant.MsgRevokeNotification
	revoked.Msg.Content = `{"detail":"revoked"}`
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: revoked})
	msg := quoteInfoModel(quotedMessage(12))
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
		t.Fatalf("a revoked quote was refused: %v", err)
	}
	quoted := embeddedQuote(t, msg)
	if quoted.ContentType != constant.MsgRevokeNotification {
		t.Fatalf("quoted content type is %d, want %d", quoted.ContentType, constant.MsgRevokeNotification)
	}
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
	}
	if quoted.Content != `{"detail":"revoked"}` {
		t.Fatalf("the revocation notification was not embedded: %q", quoted.Content)
	}
}

func TestApplyQuoteFilterBlanksAnUnreadableQuote(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		msgs           map[int64]*model.MsgInfoModel
		conversationID string
		quoted         *quoteMsgData
	}{
		"quoted message is gone":       {msgs: map[int64]*model.MsgInfoModel{}, conversationID: "si_u1_u2", quoted: quotedMessage(12)},
		"lookup returns a nil entry":   {msgs: map[int64]*model.MsgInfoModel{12: nil}, conversationID: "si_u1_u2", quoted: quotedMessage(12)},
		"lookup returns a placeholder": {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12}}}, conversationID: "si_u1_u2", quoted: quotedMessage(12)},
		"another message is stored":    {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12, ClientMsgID: "other", ContentType: constant.Text, Content: quotedSecret}}}, conversationID: "si_u1_u2", quoted: quotedMessage(12)},
		"quoted message is deleted":    {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12, ClientMsgID: "quoted-client-id", ContentType: constant.Text, Status: constant.MsgDeleted}}}, conversationID: "si_u1_u2", quoted: quotedMessage(12)},
		"conversation is unknown":      {msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}, conversationID: "", quoted: quotedMessage(12)},
		"quoted sequence is missing":   {msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}, conversationID: "si_u1_u2", quoted: quotedMessage(0)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			db := quoteDatabase(c.msgs)
			msg := quoteInfoModel(c.quoted)
			if err := db.applyQuoteFilter(ctx, "", c.conversationID, msg); err != nil {
				t.Fatalf("an unreadable quote must be blanked, not refused: %v", err)
			}
			if strings.Contains(msg.Msg.Content, quotedSecret) {
				t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
			}
			if quoted := embeddedQuote(t, msg); quoted.Content != "{}" {
				t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
			}
		})
	}
}

func TestApplyQuoteFilterFailsClosedOnADatabaseError(t *testing.T) {
	ctx := context.Background()
	db := &commonMsgDatabase{
		msgDocDatabase: &stubQuoteDocDatabase{err: errors.New("database is unavailable")},
		msgTable:       model.MsgDocModel{},
		tombstones:     &stubQuoteTombstones{},
	}
	msg := quoteInfoModel(quotedMessage(12))
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err == nil {
		t.Fatal("a database failure must not leave the embedded original content readable")
	}
}

func TestApplyQuoteFilterRefusesMalformedContent(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := &model.MsgInfoModel{Msg: &model.MsgDataModel{ContentType: constant.Quote, Content: "not json", Seq: 99}}
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err == nil {
		t.Fatal("a quote whose content cannot be parsed must be refused")
	}
}

func TestApplyQuoteFilterIgnoresOtherMessages(t *testing.T) {
	ctx := context.Background()
	stub := &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}}
	db := &commonMsgDatabase{msgDocDatabase: stub, msgTable: model.MsgDocModel{}, tombstones: &stubQuoteTombstones{}}
	cases := map[string]*model.MsgInfoModel{
		"nil message":                    nil,
		"nil message data":               {Msg: nil},
		"not a quote":                    {Msg: &model.MsgDataModel{ContentType: constant.Text, Content: quotedSecret}},
		"empty quote":                    {Msg: &model.MsgDataModel{ContentType: constant.Quote, Content: ""}},
		"quote without a quoted message": {Msg: &model.MsgDataModel{ContentType: constant.Quote, Content: `{"text":"reply"}`}},
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			before := ""
			if msg != nil && msg.Msg != nil {
				before = msg.Msg.Content
			}
			if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
				t.Fatalf("a message that embeds nothing must not be refused: %v", err)
			}
			if msg != nil && msg.Msg != nil && msg.Msg.Content != before {
				t.Fatalf("a message that embeds nothing was rewritten: %q", msg.Msg.Content)
			}
		})
	}
	if len(stub.docIDs) != 0 {
		t.Fatalf("the quoted message was looked up although nothing is embedded: %v", stub.docIDs)
	}
}

func TestApplyQuoteFilterReadsTheConversationDocument(t *testing.T) {
	ctx := context.Background()
	stub := &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}}
	db := &commonMsgDatabase{msgDocDatabase: stub, msgTable: model.MsgDocModel{}, tombstones: &stubQuoteTombstones{}}
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", quoteInfoModel(quotedMessage(12))); err != nil {
		t.Fatalf("a visible quote was refused: %v", err)
	}
	if len(stub.docIDs) != 1 || !strings.HasPrefix(stub.docIDs[0], "si_u1_u2:") {
		t.Fatalf("the quoted message was not read from its own conversation document: %v", stub.docIDs)
	}
}
