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

// stubTombstoneCall records one lookup the quote filter made.
type stubTombstoneCall struct {
	conversationID string
	userID         string
	seqs           []int64
}

// stubQuoteTombstones answers the deletion evidence lookups of the quote
// filter. Hidden answers what a user view hides, so it also reports what is
// deleted for everybody, exactly like the real ledger does.
type stubQuoteTombstones struct {
	userHidden     map[int64]bool
	everyoneHidden map[int64]bool
	err            error
	userCalls      []stubTombstoneCall
	everyoneCalls  []stubTombstoneCall
}

func (s *stubQuoteTombstones) Hidden(_ context.Context, conversationID string, userID string, seqs []int64) (map[int64]bool, error) {
	s.userCalls = append(s.userCalls, stubTombstoneCall{conversationID: conversationID, userID: userID, seqs: seqs})
	if s.err != nil {
		return nil, s.err
	}
	out := make(map[int64]bool, len(seqs))
	for _, seq := range seqs {
		if s.userHidden[seq] || s.everyoneHidden[seq] {
			out[seq] = true
		}
	}
	return out, nil
}

func (s *stubQuoteTombstones) HiddenForEveryone(_ context.Context, conversationID string, seqs []int64) (map[int64]bool, error) {
	s.everyoneCalls = append(s.everyoneCalls, stubTombstoneCall{conversationID: conversationID, seqs: seqs})
	if s.err != nil {
		return nil, s.err
	}
	out := make(map[int64]bool, len(seqs))
	for _, seq := range seqs {
		if s.everyoneHidden[seq] {
			out[seq] = true
		}
	}
	return out, nil
}

// quoteDatabaseWithTombstones builds a message database that reads the quoted
// message from msgs and consults tombstones for the deletion evidence.
func quoteDatabaseWithTombstones(msgs map[int64]*model.MsgInfoModel, tombstones *stubQuoteTombstones) *commonMsgDatabase {
	return &commonMsgDatabase{
		msgDocDatabase: &stubQuoteDocDatabase{msgs: msgs},
		msgTable:       model.MsgDocModel{},
		tombstones:     tombstones,
	}
}

// A message deleted for the reading user must not stay readable through the
// copy every quote of it embeds.
func TestQuoteFilterBlanksAQuotedMessageDeletedForTheUser(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{userHidden: map[int64]bool{12: true}}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("a message deleted for the user is still readable through a quote: %q", msg.Msg.Content)
	}
	if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
		t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
	}
}

// A message deleted for everybody must not stay readable through a quote on a
// user path either.
func TestQuoteFilterBlanksAQuotedMessageDeletedForEveryoneOnAUserPath(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{everyoneHidden: map[int64]bool{12: true}}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("a message deleted for everybody is still readable through a quote: %q", msg.Msg.Content)
	}
	if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
		t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
	}
}

// A caller without a user view of its own may only apply what is deleted for
// everybody.
func TestQuoteFilterBlanksAQuotedMessageDeletedForEveryoneWithoutAUserView(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{everyoneHidden: map[int64]bool{12: true}}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
		t.Fatalf("a deleted quote must be blanked, not refused: %v", err)
	}
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("a message deleted for everybody is still readable through a quote: %q", msg.Msg.Content)
	}
	if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
		t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
	}
}

// The deletion evidence decides, so a hidden message is not embedded as a
// revocation notification either.
func TestQuoteFilterBlanksAHiddenQuoteEvenWhenItWasRevoked(t *testing.T) {
	ctx := context.Background()
	revoked := visibleQuoted()
	revoked.Msg.ContentType = constant.MsgRevokeNotification
	revoked.Msg.Content = `{"detail":"revoked-notification"}`
	ledger := &stubQuoteTombstones{everyoneHidden: map[int64]bool{12: true}}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: revoked}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
		t.Fatalf("a deleted quote must be blanked, not refused: %v", err)
	}
	quoted := embeddedQuote(t, msg)
	if quoted.Content != emptyQuoteContent {
		t.Fatalf("a hidden quote was embedded instead of blanked: %q", quoted.Content)
	}
	if strings.Contains(msg.Msg.Content, "revoked-notification") {
		t.Fatalf("the revocation notification of a hidden message is still embedded: %q", msg.Msg.Content)
	}
}

// A user view asks the ledger what is removed from that user's view.
func TestQuoteFilterAsksTheUserLedgerForAUserView(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	before := msg.Msg.Content
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if msg.Msg.Content != before {
		t.Fatalf("a visible quote was rewritten: %q", msg.Msg.Content)
	}
	if len(ledger.userCalls) != 1 {
		t.Fatalf("the user ledger was asked %d times, want 1", len(ledger.userCalls))
	}
	call := ledger.userCalls[0]
	if call.conversationID != "si_u1_u2" || call.userID != "u1" || len(call.seqs) != 1 || call.seqs[0] != 12 {
		t.Fatalf("the user ledger was asked for the wrong message: %+v", call)
	}
	if len(ledger.everyoneCalls) != 0 {
		t.Fatalf("a caller with a user view must not use the everyone ledger: %+v", ledger.everyoneCalls)
	}
}

// A caller without a user view must not decide another account's private
// deletion.
func TestQuoteFilterAsksTheEveryoneLedgerWithoutAUserView(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	before := msg.Msg.Content
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err != nil {
		t.Fatalf("a visible quote was refused: %v", err)
	}
	if msg.Msg.Content != before {
		t.Fatalf("a visible quote was rewritten: %q", msg.Msg.Content)
	}
	if len(ledger.everyoneCalls) != 1 {
		t.Fatalf("the everyone ledger was asked %d times, want 1", len(ledger.everyoneCalls))
	}
	call := ledger.everyoneCalls[0]
	if call.conversationID != "si_u1_u2" || len(call.seqs) != 1 || call.seqs[0] != 12 {
		t.Fatalf("the everyone ledger was asked for the wrong message: %+v", call)
	}
	if len(ledger.userCalls) != 0 {
		t.Fatalf("a caller without a user view must not ask the user ledger: %+v", ledger.userCalls)
	}
}

// A ledger failure must never leave the embedded original content readable.
func TestQuoteFilterRefusesWhenTheLedgerFails(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{err: errors.New("deletion evidence is unavailable")}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	// applyQuoteFilter refuses the whole read, and both callers return the
	// error without any message, so nothing of the quote is ever served.
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err == nil {
		t.Fatal("a ledger failure must refuse the read instead of serving the embedded original content")
	}
}

// Without deletion evidence the filter cannot know whether the quoted message
// was deleted, so it must refuse instead of trusting the stored message.
func TestQuoteFilterRefusesWithoutDeletionEvidence(t *testing.T) {
	ctx := context.Background()
	db := &commonMsgDatabase{
		msgDocDatabase: &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}},
		msgTable:       model.MsgDocModel{},
	}
	msg := quoteInfoModel(quotedMessage(12))
	// Without deletion evidence the filter cannot know whether the quoted
	// message was deleted, so the read is refused instead of trusted.
	if err := db.applyQuoteFilter(ctx, "", "si_u1_u2", msg); err == nil {
		t.Fatal("a database without deletion evidence must not serve an unchecked quote")
	}
}

// The main read path never fails the read it belongs to, but it never leaves
// the embedded original content in place either.
func TestQuoteFilterBlanksTheEmbeddedCopyWhenTheLedgerFailsOnTheMainPath(t *testing.T) {
	ctx := context.Background()
	ledger := &stubQuoteTombstones{err: errors.New("deletion evidence is unavailable")}
	db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
	msg := quoteInfoModel(quotedMessage(12))
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
	}
	if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
		t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
	}
}

// A quote that cannot be checked at all is already blanked, so the ledger must
// not be asked for it.
func TestQuoteFilterDoesNotAskTheLedgerWhenTheQuoteCannotBeChecked(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		conversationID string
		quoted         *quoteMsgData
	}{
		"the conversation is unknown":    {conversationID: "", quoted: quotedMessage(12)},
		"the quoted sequence is missing": {conversationID: "si_u1_u2", quoted: quotedMessage(0)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ledger := &stubQuoteTombstones{}
			db := quoteDatabaseWithTombstones(map[int64]*model.MsgInfoModel{12: visibleQuoted()}, ledger)
			msg := quoteInfoModel(c.quoted)
			if err := db.applyQuoteFilter(ctx, "", c.conversationID, msg); err != nil {
				t.Fatalf("an uncheckable quote must be blanked, not refused: %v", err)
			}
			if len(ledger.userCalls)+len(ledger.everyoneCalls) != 0 {
				t.Fatalf("the ledger was asked for a quote that cannot be checked: %+v %+v", ledger.userCalls, ledger.everyoneCalls)
			}
			if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
				t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
			}
		})
	}
}

// The deletion evidence alone decides a hidden quote, so the stored message is
// not read at all: nothing in the storage layer may bring the content back.
func TestQuoteFilterDoesNotReadTheStoredMessageOfAHiddenQuote(t *testing.T) {
	ctx := context.Background()
	stub := &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{12: visibleQuoted()}}
	db := &commonMsgDatabase{
		msgDocDatabase: stub,
		msgTable:       model.MsgDocModel{},
		tombstones:     &stubQuoteTombstones{userHidden: map[int64]bool{12: true}},
	}
	msg := quoteInfoModel(quotedMessage(12))
	db.handlerDBMsg(ctx, nil, "u1", "si_u1_u2", msg)
	if len(stub.docIDs) != 0 {
		t.Fatalf("the stored message of a hidden quote was read: %v", stub.docIDs)
	}
	if strings.Contains(msg.Msg.Content, quotedSecret) {
		t.Fatalf("the original quoted content is still embedded: %q", msg.Msg.Content)
	}
	if quoted := embeddedQuote(t, msg); quoted.Content != emptyQuoteContent {
		t.Fatalf("the quoted content was not blanked: %q", quoted.Content)
	}
}

// stubSummaryDocDatabase answers the document lookup of the conversation
// summary and the quoted message lookup of the quote filter.
type stubSummaryDocDatabase struct {
	*stubQuoteDocDatabase
	doc *model.MsgDocModel
}

func (s *stubSummaryDocDatabase) FindOneByDocID(_ context.Context, _ string) (*model.MsgDocModel, error) {
	return s.doc, nil
}

// The conversation summary is a user read path, so a message the reading user
// deleted for themselves must not stay readable through the copy a quote of it
// embeds.
func TestFindOneByDocIDsFiltersAQuoteWithTheReadingUsersView(t *testing.T) {
	ctx := context.Background()
	var table model.MsgDocModel
	index := table.GetMsgIndex(12)
	quote := quoteInfoModel(quotedMessage(5))
	quote.Msg.Seq = 12
	doc := &model.MsgDocModel{Msg: make([]*model.MsgInfoModel, index+1)}
	doc.Msg[index] = quote
	stored := visibleQuoted()
	stored.Msg.Seq = 5
	ledger := &stubQuoteTombstones{userHidden: map[int64]bool{5: true}}
	db := &commonMsgDatabase{
		msgDocDatabase: &stubSummaryDocDatabase{
			stubQuoteDocDatabase: &stubQuoteDocDatabase{msgs: map[int64]*model.MsgInfoModel{5: stored}},
			doc:                  doc,
		},
		msgTable:   table,
		tombstones: ledger,
	}
	msgs, err := db.FindOneByDocIDs(ctx, "u1", []string{"si_u1_u2"}, map[string]int64{"si_u1_u2": 12})
	if err != nil {
		t.Fatalf("the summary was refused: %v", err)
	}
	msgData := msgs["si_u1_u2"]
	if msgData == nil {
		t.Fatal("the summary is missing")
	}
	if strings.Contains(string(msgData.Content), quotedSecret) {
		t.Fatalf("a message the reading user deleted is still readable through the summary quote: %q", msgData.Content)
	}
	if len(ledger.userCalls) != 1 || ledger.userCalls[0].userID != "u1" {
		t.Fatalf("the reading user view was not used: %+v %+v", ledger.userCalls, ledger.everyoneCalls)
	}
	if len(ledger.everyoneCalls) != 0 {
		t.Fatalf("a user view must not use the everyone ledger: %+v", ledger.everyoneCalls)
	}
}
