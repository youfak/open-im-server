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
)

// emptyQuoteContent is what an embedded quoted message carries once its
// original content may no longer be shown.
const emptyQuoteContent = "{}"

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
	return msgprocessor.GetConversationIDByMsg(convert.MsgDB2Pb(msg.Msg))
}

// applyQuoteFilter makes sure the message a quote message embeds may still be
// shown.
//
// A quote message stores a copy of the quoted message, so a revoked or
// deleted message stays readable through every quote of it unless the
// embedded copy is rewritten (AGENTS.md section 39, ADR 0021 section 14.1).
// The quoted message is read through the storage layer, which already
// rewrites a revoked message into a revocation notification.
//
// A quoted message that cannot be checked is blanked instead of being served
// with its original content, and a failure to read or to rewrite refuses the
// whole read: no path may fall back to the embedded original.
func (db *commonMsgDatabase) applyQuoteFilter(ctx context.Context, userID, conversationID string, msg *model.MsgInfoModel) error {
	if msg == nil || msg.Msg == nil {
		return nil
	}
	if msg.Msg.ContentType != constant.Quote || msg.Msg.Content == "" {
		return nil
	}
	var content quoteContent
	if err := json.Unmarshal([]byte(msg.Msg.Content), &content); err != nil {
		return errs.WrapMsg(err, "quote message content is invalid")
	}
	quoted := content.QuoteMessage
	if quoted == nil {
		return nil
	}
	hide := true
	if quoted.Seq > 0 && conversationID != "" {
		msgs, err := db.msgDocDatabase.GetMsgBySeqIndexIn1Doc(ctx, userID, db.msgTable.GetDocID(conversationID, quoted.Seq), []int64{quoted.Seq})
		if err != nil {
			return err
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
			case stored.Status == constant.MsgDeleted || stored.Status == constant.MsgStatusHasDeleted:
			case stored.ContentType == 0 && stored.Content == "":
				// The storage layer answers a missing message with a placeholder.
			default:
				// The quoted message is still visible.
				return nil
			}
		}
	}
	if hide {
		quoted.Content = emptyQuoteContent
	}
	data, err := json.Marshal(&content)
	if err != nil {
		return errs.WrapMsg(err, "quote message content could not be rewritten")
	}
	msg.Msg.Content = string(data)
	return nil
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
