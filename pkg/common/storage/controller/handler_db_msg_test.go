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
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
)

// handlerDBMsg is the quote handler of the main read paths. It must never
// leave the embedded original content of an unreadable quoted message in
// place, and it must never fail the read it belongs to.
func TestHandlerDBMsgKeepsAVisibleQuote(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := quoteInfoModel(quotedMessage(12))
	before := msg.Msg.Content
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if msg.Msg.Content != before {
		t.Fatalf("a visible quote was rewritten: %q", msg.Msg.Content)
	}
}

func TestHandlerDBMsgReplacesARevokedQuote(t *testing.T) {
	ctx := context.Background()
	revoked := visibleQuoted()
	revoked.Msg.ContentType = constant.MsgRevokeNotification
	revoked.Msg.Content = `{"detail":"revoked"}`
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: revoked})
	msg := quoteInfoModel(quotedMessage(12))
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	quoted := embeddedQuote(t, msg)
	if quoted.ContentType != constant.MsgRevokeNotification {
		t.Fatalf("quoted content type is %d, want %d", quoted.ContentType, constant.MsgRevokeNotification)
	}
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
	}
}

func TestHandlerDBMsgBlanksAnUnreadableQuote(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		msgs map[int64]*model.MsgInfoModel
		err  error
	}{
		"quoted message is gone":       {msgs: map[int64]*model.MsgInfoModel{}},
		"lookup returns a nil entry":   {msgs: map[int64]*model.MsgInfoModel{12: nil}},
		"lookup returns a placeholder": {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12}}}},
		"another message is stored":    {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12, ClientMsgID: "other", ContentType: constant.Text, Content: quotedSecret}}}},
		"quoted message is deleted":    {msgs: map[int64]*model.MsgInfoModel{12: {Msg: &model.MsgDataModel{Seq: 12, ClientMsgID: "quoted-client-id", ContentType: constant.Text, Status: constant.MsgDeleted}}}},
		"the lookup fails":             {msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}, err: errors.New("database is unavailable")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			db := &commonMsgDatabase{
				msgDocDatabase: &stubQuoteDocDatabase{msgs: c.msgs, err: c.err},
				msgTable:       model.MsgDocModel{},
				tombstones:     &stubQuoteTombstones{},
			}
			msg := quoteInfoModel(quotedMessage(12))
			db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
			if strings.Contains(msg.Msg.Content, quotedSecret) {
				t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
			}
			if quoted := embeddedQuote(t, msg); quoted.Content != "{}" {
				t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
			}
		})
	}
}

func TestHandlerDBMsgBlanksUnparseableContent(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := &model.MsgInfoModel{Msg: &model.MsgDataModel{
		ContentType: constant.Quote,
		Content:     "not json " + quotedSecret,
		Seq:         99,
	}}
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("an unparseable quote kept its content: %q", msg.Msg.Content)
	}
}

func TestHandlerDBMsgKeepsAnAlreadyRevokedQuote(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := quoteInfoModel(&quoteMsgData{
		ClientMsgID: "quoted-client-id",
		ContentType: constant.MsgRevokeNotification,
		Content:     `{"detail":"revoked"}`,
	})
	before := msg.Msg.Content
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if msg.Msg.Content != before {
		t.Fatalf("an already revoked quote was rewritten: %q", msg.Msg.Content)
	}
}

func TestHandlerDBMsgReadsAQuotedMessageOnce(t *testing.T) {
	ctx := context.Background()
	stub := &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}}
	db := &commonMsgDatabase{msgDocDatabase: stub, msgTable: model.MsgDocModel{}, tombstones: &stubQuoteTombstones{}}
	cache := make(map[int64][]*model.MsgInfoModel)
	db.handlerDBMsg(ctx, cache, "u1", "si_u1_u2", quoteInfoModel(quotedMessage(12)))
	db.handlerDBMsg(ctx, cache, "u1", "si_u1_u2", quoteInfoModel(quotedMessage(12)))
	if len(stub.docIDs) != 1 {
		t.Fatalf("the quoted message was looked up %d times, want 1", len(stub.docIDs))
	}
}

func TestHandlerDBMsgCarriesTheReadState(t *testing.T) {
	ctx := context.Background()
	db := quoteDatabase(map[int64]*model.MsgInfoModel{12: visibleQuoted()})
	msg := quoteInfoModel(quotedMessage(12))
	msg.IsRead = true
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if !msg.Msg.IsRead {
		t.Fatal("the read state was not carried into the message")
	}
}
