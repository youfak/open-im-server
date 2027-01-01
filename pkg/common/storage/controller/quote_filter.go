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

	"github.com/openimsdk/open-im-server/v3/pkg/common/convert"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/open-im-server/v3/pkg/msgprocessor"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// emptyQuoteContent is what an embedded quoted message carries once its
// original content may no longer be shown.
const emptyQuoteContent = "{}"

// blankQuoteMessage is the whole content of a quote message that cannot be
// parsed: nothing of it may be shown, because what it embeds is unknown.
const blankQuoteMessage = "{}"

// legacyEmptyQuoteContent is the base64 form of an empty object some clients
// store as the content of a quoted message.
const legacyEmptyQuoteContent = "e30="

// quoteMsgData is the message a quote message embeds.
type quoteMsgData struct {
	SendID           string                 `json:"sendID"`
	RecvID           string                 `json:"recvID"`
	GroupID          string                 `json:"groupID"`
	ClientMsgID      string                 `json:"clientMsgID"`
	ServerMsgID      string                 `json:"serverMsgID"`
	SenderPlatformID int32                  `json:"senderPlatformID"`
	SenderNickname   string                 `json:"senderNickname"`
	SenderFaceURL    string                 `json:"senderFaceURL"`
	SessionType      int32                  `json:"sessionType"`
	MsgFrom          int32                  `json:"msgFrom"`
	ContentType      int32                  `json:"contentType"`
	Content          string                 `json:"content"`
	Seq              int64                  `json:"seq"`
	SendTime         int64                  `json:"sendTime"`
	CreateTime       int64                  `json:"createTime"`
	Status           int32                  `json:"status"`
	IsRead           bool                   `json:"isRead"`
	Options          map[string]bool        `json:"options,omitempty"`
	OfflinePushInfo  *sdkws.OfflinePushInfo `json:"offlinePushInfo"`
	AtUserIDList     []string               `json:"atUserIDList"`
	AttachedInfo     string                 `json:"attachedInfo"`
	Ex               string                 `json:"ex"`
	KeyVersion       int32                  `json:"keyVersion"`
	DstUserIDs       []string               `json:"dstUserIDs"`
}

// quoteContent is the stored content of a quote message.
type quoteContent struct {
	Text              string          `json:"text,omitempty"`
	QuoteMessage      *quoteMsgData   `json:"quoteMessage,omitempty"`
	MessageEntityList json.RawMessage `json:"messageEntityList,omitempty"`
}

// quoteTombstones is the deletion evidence the quote filter consults.
//
// A message a tombstone removed must not stay readable through the copy every
// quote of it embeds, so the filter asks the ledger instead of trusting the
// stored message. Hidden answers what is removed from one user view, and
// HiddenForEveryone answers what is removed from every account, for a caller
// that has no user view of its own.
type quoteTombstones interface {
	Hidden(ctx context.Context, conversationID string, userID string, seqs []int64) (map[int64]bool, error)
	HiddenForEveryone(ctx context.Context, conversationID string, seqs []int64) (map[int64]bool, error)
}

// quotedMessageHidden reports whether the deletion evidence removes the quoted
// message from the view the caller reads with.
//
// A caller without a user view of its own must not decide another account's
// private deletion, so it asks what is deleted for everybody instead. Every
// failure is returned: a quoted message that cannot be checked must never be
// served with its original content.
func (db *commonMsgDatabase) quotedMessageHidden(ctx context.Context, userID, conversationID string, seq int64) (bool, error) {
	if db.tombstones == nil {
		return false, errs.ErrInternalServer.WrapMsg("deletion evidence is not available")
	}
	var (
		hidden map[int64]bool
		err    error
	)
	if userID == "" {
		hidden, err = db.tombstones.HiddenForEveryone(ctx, conversationID, []int64{seq})
	} else {
		hidden, err = db.tombstones.Hidden(ctx, conversationID, userID, []int64{seq})
	}
	if err != nil {
		return false, errs.WrapMsg(err, "deletion evidence could not be read")
	}
	return hidden[seq], nil
}

// msgInfoAt returns the message stored at index of a message document.
func msgInfoAt(doc *model.MsgDocModel, index int64) *model.MsgInfoModel {
	if doc == nil || index < 0 || index >= int64(len(doc.Msg)) {
		return nil
	}
	return doc.Msg[index]
}

// quoteConversationID returns the conversation a stored message belongs to.
func quoteConversationID(msg *model.MsgInfoModel) string {
	if msg == nil || msg.Msg == nil {
		return ""
	}
	converted, err := convert.MsgDB2Pb(msg.Msg)
	if err != nil {
		// A stored message whose envelope cannot be read has no usable
		// conversation, and an unknown conversation is never embedded.
		return ""
	}
	return msgprocessor.GetConversationIDByMsg(converted)
}

// parseQuote returns the parsed content of a quote message, or nil when the
// message embeds nothing.
func parseQuote(msg *model.MsgInfoModel) (*quoteContent, error) {
	if msg == nil || msg.Msg == nil {
		return nil, nil
	}
	if msg.Msg.ContentType != constant.Quote || msg.Msg.Content == "" {
		return nil, nil
	}
	var content quoteContent
	if err := json.Unmarshal([]byte(msg.Msg.Content), &content); err != nil {
		return nil, errs.WrapMsg(err, "quote message content is invalid")
	}
	if content.QuoteMessage == nil {
		return nil, nil
	}
	return &content, nil
}

// applyQuoteFilter makes sure the message a quote message embeds may still be
// shown, and refuses the read when it cannot be checked.
//
// A quote message stores a copy of the quoted message, so a revoked or
// deleted message stays readable through every quote of it unless the
// embedded copy is rewritten (AGENTS.md section 39, ADR 0021 section 14.1).
// The quoted message is read through the storage layer, which already
// rewrites a revoked message into a revocation notification.
//
// The deletion evidence decides whether the quoted message is still visible:
// a message a tombstone removed is never embedded, and a failure to read that
// evidence refuses the whole read.
//
// A quoted message that cannot be checked is blanked instead of being served
// with its original content, and a failure to read or to rewrite refuses the
// whole read: no path may fall back to the embedded original.
func (db *commonMsgDatabase) applyQuoteFilter(ctx context.Context, userID, conversationID string, msg *model.MsgInfoModel) error {
	content, err := parseQuote(msg)
	if err != nil || content == nil {
		return err
	}
	return db.rewriteQuote(ctx, nil, userID, conversationID, msg, content)
}

// rewriteQuote decides what the embedded quoted message may carry and writes
// the result back.
//
// An error means the quoted message could not be read, its deletion state
// could not be read or the content could not be rewritten; the caller decides
// whether to refuse the read or to blank the embedded copy. cache may be nil.
func (db *commonMsgDatabase) rewriteQuote(ctx context.Context, cache map[int64][]*model.MsgInfoModel, userID, conversationID string, msg *model.MsgInfoModel, content *quoteContent) error {
	quoted := content.QuoteMessage
	if quoted == nil {
		return nil
	}
	changed := false
	if quoted.Content == legacyEmptyQuoteContent {
		quoted.Content = emptyQuoteContent
		changed = true
	}
	// A quote that already carries a revocation notification embeds nothing
	// of the original content.
	hide := quoted.ContentType != constant.MsgRevokeNotification
	if quoted.Seq > 0 && conversationID != "" {
		hidden, err := db.quotedMessageHidden(ctx, userID, conversationID, quoted.Seq)
		if err != nil {
			return err
		}
		if hidden {
			// The deletion evidence decides: a removed message is never readable
			// through a quote, not even as a revocation notification, so the
			// stored message is not consulted at all.
			hide = true
		} else {
			msgs, ok := cachedQuotedMessages(cache, quoted.Seq)
			if !ok {
				looked, err := db.msgDocDatabase.GetMsgBySeqIndexIn1Doc(ctx, userID, db.msgTable.GetDocID(conversationID, quoted.Seq), []int64{quoted.Seq})
				if err != nil {
					return err
				}
				msgs = looked
				if cache != nil {
					cache[quoted.Seq] = looked
				}
			}
			if stored := quotedMessageOf(msgs, quoted.Seq); stored != nil {
				switch {
				case stored.Seq != quoted.Seq:
				case quoted.ClientMsgID != "" && stored.ClientMsgID != quoted.ClientMsgID:
				case stored.ContentType == constant.MsgRevokeNotification:
					// The storage layer already replaced the content with the
					// revocation notification: embed that instead of the original.
					quoted.ContentType = constant.MsgRevokeNotification
					quoted.Content = stored.Content
					hide = false
					changed = true
				case stored.Status == constant.MsgDeleted || stored.Status == constant.MsgStatusHasDeleted:
				case stored.ContentType == 0 && stored.Content == "":
					// The storage layer answers a missing message with a placeholder.
				default:
					// The quoted message is still visible.
					hide = false
				}
			}
		}
	}
	if hide {
		quoted.Content = emptyQuoteContent
		changed = true
	}
	if !changed {
		return nil
	}
	data, err := json.Marshal(content)
	if err != nil {
		return errs.WrapMsg(err, "quote message content could not be rewritten")
	}
	msg.Msg.Content = string(data)
	return nil
}

// cachedQuotedMessages returns the lookup already performed for seq.
func cachedQuotedMessages(cache map[int64][]*model.MsgInfoModel, seq int64) ([]*model.MsgInfoModel, bool) {
	if cache == nil {
		return nil, false
	}
	msgs, ok := cache[seq]
	return msgs, ok
}

// quotedMessageOf returns the stored message of seq, or nil when the lookup
// answered with nothing usable.
func quotedMessageOf(msgs []*model.MsgInfoModel, seq int64) *model.MsgDataModel {
	for _, info := range msgs {
		if info == nil || info.Msg == nil {
			continue
		}
		if info.Msg.Seq == seq {
			return info.Msg
		}
	}
	return nil
}

// filterQuote is the quote handler of the main read paths.
//
// It never fails the read it belongs to, and it never leaves the embedded
// original content of an unchecked quoted message in place: a quote whose
// content cannot be parsed is blanked as a whole, and a quote whose quoted
// message or deletion state cannot be read keeps its own text but loses the
// embedded copy.
func (db *commonMsgDatabase) filterQuote(ctx context.Context, cache map[int64][]*model.MsgInfoModel, userID, conversationID string, msg *model.MsgInfoModel) {
	content, err := parseQuote(msg)
	if err != nil {
		log.ZError(ctx, "filterQuote parseQuote", err, "conversationID", conversationID, "seq", msg.Msg.Seq)
		msg.Msg.Content = blankQuoteMessage
		return
	}
	if content == nil {
		return
	}
	if err := db.rewriteQuote(ctx, cache, userID, conversationID, msg, content); err != nil {
		log.ZError(ctx, "filterQuote rewriteQuote", err, "conversationID", conversationID, "seq", msg.Msg.Seq)
		content.QuoteMessage.Content = emptyQuoteContent
		data, marshalErr := json.Marshal(content)
		if marshalErr != nil {
			msg.Msg.Content = blankQuoteMessage
			return
		}
		msg.Msg.Content = string(data)
	}
}
