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
	"encoding/json"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// secretContent is the plaintext that must never survive a revocation on any
// read path.
const secretContent = `{"text":"SECRET-PLAINTEXT"}`

func revokedInfoModel() *model.MsgInfoModel {
	return &model.MsgInfoModel{
		Msg: &model.MsgDataModel{
			SendID:         "sender",
			ClientMsgID:    "client-msg-id",
			SessionType:    1,
			ContentType:    constant.Text,
			Content:        secretContent,
			Seq:            42,
			SendTime:       1700000000000,
			SenderNickname: "sender-nick",
			Ex:             "ex-value",
		},
		Revoke: &model.RevokeModel{
			Role:     2,
			UserID:   "revoker",
			Nickname: "revoker-nick",
			Time:     1700000009999,
		},
	}
}

func plainInfoModel() *model.MsgInfoModel {
	return &model.MsgInfoModel{
		Msg: &model.MsgDataModel{
			SendID:      "sender",
			ClientMsgID: "client-msg-id",
			ContentType: constant.Text,
			Content:     secretContent,
			Seq:         7,
		},
	}
}

// decodeRevokeNotification parses the notification a revoked message must
// carry instead of its original content.
func decodeRevokeNotification(t *testing.T, content string) *sdkws.MessageRevokedContent {
	t.Helper()
	if strings.Contains(content, "SECRET-PLAINTEXT") {
		t.Fatalf("revoked content still exposes the original plaintext: %q", content)
	}
	var elem sdkws.NotificationElem
	if err := json.Unmarshal([]byte(content), &elem); err != nil {
		t.Fatalf("revoked content is not a notification element: %v", err)
	}
	var revoked sdkws.MessageRevokedContent
	if err := json.Unmarshal([]byte(elem.Detail), &revoked); err != nil {
		t.Fatalf("notification detail is not a revocation: %v", err)
	}
	return &revoked
}

func TestApplyRevokeReplacesRevokedContent(t *testing.T) {
	msg := revokedInfoModel()
	revoked, err := applyRevoke(msg)
	if err != nil {
		t.Fatalf("applyRevoke returned an error: %v", err)
	}
	if !revoked {
		t.Fatal("applyRevoke did not report a revoked message")
	}
	if msg.Msg.ContentType != constant.MsgRevokeNotification {
		t.Fatalf("content type is %d, want %d", msg.Msg.ContentType, constant.MsgRevokeNotification)
	}
	notification := decodeRevokeNotification(t, msg.Msg.Content)
	if notification.RevokerID != "revoker" || notification.RevokerRole != 2 {
		t.Fatalf("unexpected revoker in notification: %+v", notification)
	}
	if notification.ClientMsgID != "client-msg-id" || notification.Seq != 42 {
		t.Fatalf("notification does not identify the revoked message: %+v", notification)
	}
	if notification.SourceMessageSendID != "sender" || notification.SourceMessageSendTime != 1700000000000 {
		t.Fatalf("notification does not carry the source message identity: %+v", notification)
	}
}

func TestApplyRevokeLeavesUnrevokedMessageUntouched(t *testing.T) {
	msg := plainInfoModel()
	revoked, err := applyRevoke(msg)
	if err != nil {
		t.Fatalf("applyRevoke returned an error: %v", err)
	}
	if revoked {
		t.Fatal("applyRevoke reported a revocation for a message that was never revoked")
	}
	if msg.Msg.Content != secretContent {
		t.Fatalf("content of an unrevoked message changed: %q", msg.Msg.Content)
	}
	if msg.Msg.ContentType != constant.Text {
		t.Fatalf("content type of an unrevoked message changed: %d", msg.Msg.ContentType)
	}
}

func TestApplyRevokeAcceptsMissingInput(t *testing.T) {
	cases := map[string]*model.MsgInfoModel{
		"nil message":      nil,
		"nil message data": {Msg: nil, Revoke: &model.RevokeModel{UserID: "revoker"}},
		"nil revoke":       {Msg: &model.MsgDataModel{Content: secretContent}},
	}
	for name, msg := range cases {
		t.Run(name, func(t *testing.T) {
			revoked, err := applyRevoke(msg)
			if err != nil {
				t.Fatalf("applyRevoke returned an error: %v", err)
			}
			if revoked {
				t.Fatal("applyRevoke reported a revocation without a revocation record")
			}
		})
	}
}

func TestSearchedMsgDataHidesRevokedContent(t *testing.T) {
	msg := revokedInfoModel()
	msg.IsRead = true
	searched, err := searchedMsgData(msg)
	if err != nil {
		t.Fatalf("searchedMsgData returned an error: %v", err)
	}
	if searched == nil {
		t.Fatal("searchedMsgData dropped a revoked message")
	}
	if !searched.IsRevoked {
		t.Fatal("search result is not marked as revoked")
	}
	if !searched.MsgData.IsRead {
		t.Fatal("read state was not carried into the search result")
	}
	if searched.MsgData.ContentType != constant.MsgRevokeNotification {
		t.Fatalf("search result content type is %d, want %d", searched.MsgData.ContentType, constant.MsgRevokeNotification)
	}
	decodeRevokeNotification(t, string(searched.MsgData.Content))
}

func TestSearchedMsgDataKeepsUnrevokedContent(t *testing.T) {
	searched, err := searchedMsgData(plainInfoModel())
	if err != nil {
		t.Fatalf("searchedMsgData returned an error: %v", err)
	}
	if searched == nil {
		t.Fatal("searchedMsgData dropped an unrevoked message")
	}
	if searched.IsRevoked {
		t.Fatal("an unrevoked message was marked as revoked")
	}
	if string(searched.MsgData.Content) != secretContent {
		t.Fatalf("content of an unrevoked search result changed: %q", searched.MsgData.Content)
	}
}

func TestSearchedMsgDataSkipsMissingMessage(t *testing.T) {
	for name, msg := range map[string]*model.MsgInfoModel{
		"nil message":      nil,
		"nil message data": {Msg: nil},
	} {
		t.Run(name, func(t *testing.T) {
			searched, err := searchedMsgData(msg)
			if err != nil {
				t.Fatalf("searchedMsgData returned an error: %v", err)
			}
			if searched != nil {
				t.Fatalf("searchedMsgData returned %+v for a missing message", searched)
			}
		})
	}
}

func TestMsgDataFromDocHidesRevokedSummary(t *testing.T) {
	doc := &model.MsgDocModel{DocID: "c1:0", Msg: []*model.MsgInfoModel{revokedInfoModel()}}
	msgData, err := msgDataFromDoc(doc, 0)
	if err != nil {
		t.Fatalf("msgDataFromDoc returned an error: %v", err)
	}
	if msgData == nil {
		t.Fatal("msgDataFromDoc dropped a revoked summary")
	}
	if msgData.ContentType != constant.MsgRevokeNotification {
		t.Fatalf("summary content type is %d, want %d", msgData.ContentType, constant.MsgRevokeNotification)
	}
	decodeRevokeNotification(t, string(msgData.Content))
}

func TestMsgDataFromDocKeepsUnrevokedSummary(t *testing.T) {
	doc := &model.MsgDocModel{DocID: "c1:0", Msg: []*model.MsgInfoModel{plainInfoModel()}}
	msgData, err := msgDataFromDoc(doc, 0)
	if err != nil {
		t.Fatalf("msgDataFromDoc returned an error: %v", err)
	}
	if msgData == nil || string(msgData.Content) != secretContent {
		t.Fatalf("content of an unrevoked summary changed: %+v", msgData)
	}
}

func TestMsgDataFromDocReturnsNothingForMissingMessage(t *testing.T) {
	doc := &model.MsgDocModel{DocID: "c1:0", Msg: []*model.MsgInfoModel{nil, {Msg: nil}}}
	cases := map[string]struct {
		doc   *model.MsgDocModel
		index int64
	}{
		"nil document":     {doc: nil, index: 0},
		"negative index":   {doc: doc, index: -1},
		"index past end":   {doc: doc, index: 2},
		"nil entry":        {doc: doc, index: 0},
		"nil message data": {doc: doc, index: 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			msgData, err := msgDataFromDoc(c.doc, c.index)
			if err != nil {
				t.Fatalf("msgDataFromDoc returned an error: %v", err)
			}
			if msgData != nil {
				t.Fatalf("msgDataFromDoc returned %+v for a missing message", msgData)
			}
		})
	}
}
