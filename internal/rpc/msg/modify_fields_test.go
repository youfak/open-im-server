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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/webhook"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/e2ee"
	pbchat "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/mcontext"
)

const (
	testMsgModifyOpID  = "op-before-msg-modify-whitelist"
	testSecretSentinel = "SENTINEL-SECRET-VALUE"
)

func baselineModifyMsgData() *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:           "send-user",
		RecvID:           "recv-user",
		GroupID:          "group-1",
		ClientMsgID:      "client-msg-1",
		ServerMsgID:      "server-msg-1",
		SenderPlatformID: 2,
		SenderNickname:   "original-nickname",
		SenderFaceURL:    "original-face-url",
		SessionType:      constant.SingleChatType,
		MsgFrom:          constant.UserMsgType,
		ContentType:      constant.Text,
		Content:          []byte(`{"content":"original-body"}`),
		Seq:              42,
		SendTime:         1700000000,
		CreateTime:       1700000001,
		Status:           1,
		Options:          map[string]bool{"original-option": true},
		OfflinePushInfo:  &sdkws.OfflinePushInfo{Title: "original-push"},
		AtUserIDList:     []string{"at-1"},
		AttachedInfo:     "original-attached",
		Ex:               "original-ex",
		AcceptedTime:     1700000000123,
		E2EeEnvelope:     &e2ee.EncryptedEnvelope{EnvelopeVersion: 1, CipherSuite: "original-suite"},
	}
}

func runBeforeMsgModifyWebhook(t *testing.T, response map[string]any, msgData *sdkws.MsgData) (*sdkws.MsgData, []msgModifyAuditRecord) {
	t.Helper()
	body, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal webhook response: %v", err)
	}
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	var audits []msgModifyAuditRecord
	originalAudit := logMsgModifyProtectedFieldAudit
	logMsgModifyProtectedFieldAudit = func(_ context.Context, record msgModifyAuditRecord) {
		audits = append(audits, record)
	}
	defer func() { logMsgModifyProtectedFieldAudit = originalAudit }()

	m := &msgServer{
		webhookClient: webhook.NewWebhookClient(srv.URL),
		config: &Config{
			WebhooksConfig: config.Webhooks{
				BeforeMsgModify: config.BeforeConfig{Enable: true, Timeout: 5},
			},
		},
	}
	ctx := mcontext.SetOperationID(context.Background(), testMsgModifyOpID)
	req := &pbchat.SendMsgReq{MsgData: msgData}
	var before *sdkws.MsgData
	if err := m.webhookBeforeMsgModify(ctx, &m.config.WebhooksConfig.BeforeMsgModify, req, &before); err != nil {
		t.Fatalf("webhookBeforeMsgModify returned an error: %v", err)
	}
	if requests != 1 {
		t.Fatalf("the webhook must be called exactly once, got %d", requests)
	}
	return before, audits
}

func assertModifyMsgDataUnchanged(t *testing.T, msgData *sdkws.MsgData) {
	t.Helper()
	if string(msgData.Content) != `{"content":"original-body"}` {
		t.Fatalf("content must stay original, got %q", string(msgData.Content))
	}
	if msgData.Ex != "original-ex" {
		t.Fatalf("ex must stay original, got %q", msgData.Ex)
	}
	if msgData.AttachedInfo != "original-attached" {
		t.Fatalf("attachedInfo must stay original, got %q", msgData.AttachedInfo)
	}
	if !reflect.DeepEqual(msgData.AtUserIDList, []string{"at-1"}) {
		t.Fatalf("atUserIDList must stay original, got %v", msgData.AtUserIDList)
	}
	if msgData.OfflinePushInfo == nil || msgData.OfflinePushInfo.Title != "original-push" {
		t.Fatalf("offlinePushInfo must stay original, got %v", msgData.OfflinePushInfo)
	}
	if msgData.SendID != "send-user" || msgData.RecvID != "recv-user" || msgData.GroupID != "group-1" {
		t.Fatalf("routing identity must stay original: send=%q recv=%q group=%q", msgData.SendID, msgData.RecvID, msgData.GroupID)
	}
	if msgData.ClientMsgID != "client-msg-1" || msgData.ServerMsgID != "server-msg-1" {
		t.Fatalf("message identity must stay original: client=%q server=%q", msgData.ClientMsgID, msgData.ServerMsgID)
	}
	if msgData.SessionType != constant.SingleChatType || msgData.MsgFrom != constant.UserMsgType || msgData.ContentType != constant.Text {
		t.Fatalf("session/type metadata must stay original: session=%d msgFrom=%d contentType=%d", msgData.SessionType, msgData.MsgFrom, msgData.ContentType)
	}
	if msgData.SenderPlatformID != 2 || msgData.SenderNickname != "original-nickname" || msgData.SenderFaceURL != "original-face-url" || msgData.Status != 1 {
		t.Fatalf("sender/status metadata must stay original: platform=%d nickname=%q faceURL=%q status=%d",
			msgData.SenderPlatformID, msgData.SenderNickname, msgData.SenderFaceURL, msgData.Status)
	}
	if msgData.Seq != 42 || msgData.AcceptedTime != 1700000000123 {
		t.Fatalf("seq/acceptedTime must stay original: seq=%d acceptedTime=%d", msgData.Seq, msgData.AcceptedTime)
	}
	if msgData.E2EeEnvelope == nil || msgData.E2EeEnvelope.CipherSuite != "original-suite" {
		t.Fatalf("e2ee envelope must stay original, got %v", msgData.E2EeEnvelope)
	}
	if !reflect.DeepEqual(msgData.Options, map[string]bool{"original-option": true}) {
		t.Fatalf("options must stay original, got %v", msgData.Options)
	}
}

func assertRejectedAudit(t *testing.T, audits []msgModifyAuditRecord, wantFields []string, forbiddenValues ...string) {
	t.Helper()
	if len(audits) != 1 {
		t.Fatalf("want exactly one audit record, got %d", len(audits))
	}
	record := audits[0]
	if !reflect.DeepEqual(record.RejectedFields, wantFields) {
		t.Fatalf("audit rejected fields: want %v, got %v", wantFields, record.RejectedFields)
	}
	if record.OperationID != testMsgModifyOpID {
		t.Fatalf("audit operationID: want %q, got %q", testMsgModifyOpID, record.OperationID)
	}
	if record.SessionType != constant.SingleChatType {
		t.Fatalf("audit sessionType: want %d, got %d", constant.SingleChatType, record.SessionType)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal audit record: %v", err)
	}
	for _, forbidden := range append([]string{testSecretSentinel}, forbiddenValues...) {
		if forbidden == "" {
			continue
		}
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("audit record must not contain a field value %q, got %s", forbidden, raw)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal audit record: %v", err)
	}
	if len(decoded) != 3 {
		t.Fatalf("audit record must expose only rejectedFields, operationID and sessionType, got %s", raw)
	}
	for _, key := range []string{"rejectedFields", "operationID", "sessionType"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("audit record is missing %q: %s", key, raw)
		}
	}
}

func TestBeforeMsgModifyAppliesWhitelistedFieldsOnly(t *testing.T) {
	msgData := baselineModifyMsgData()
	before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
		"actionCode":      1,
		"content":         `{"content":"modified-body"}`,
		"ex":              "modified-ex",
		"attachedInfo":    "modified-attached",
		"offlinePushInfo": map[string]any{"title": "modified-push"},
		"atUserIDList":    []string{"at-2", "at-3"},
	}, msgData)
	if len(audits) != 0 {
		t.Fatalf("no audit record may be emitted on the allowed path, got %v", audits)
	}
	if before == nil {
		t.Fatalf("resp.Modify must be set when a whitelisted field changed")
	}
	if string(before.Content) != `{"content":"original-body"}` {
		t.Fatalf("the original snapshot must keep the pre-webhook content, got %q", string(before.Content))
	}
	if string(msgData.Content) != `{"content":"modified-body"}` {
		t.Fatalf("content must be rewritten by the webhook, got %q", string(msgData.Content))
	}
	if msgData.Ex != "modified-ex" {
		t.Fatalf("ex must be rewritten by the webhook, got %q", msgData.Ex)
	}
	if msgData.AttachedInfo != "modified-attached" {
		t.Fatalf("attachedInfo must be rewritten by the webhook, got %q", msgData.AttachedInfo)
	}
	if !reflect.DeepEqual(msgData.AtUserIDList, []string{"at-2", "at-3"}) {
		t.Fatalf("atUserIDList must be rewritten by the webhook, got %v", msgData.AtUserIDList)
	}
	if msgData.OfflinePushInfo == nil || msgData.OfflinePushInfo.Title != "modified-push" {
		t.Fatalf("offlinePushInfo must be rewritten by the webhook, got %v", msgData.OfflinePushInfo)
	}
	if msgData.SendID != "send-user" || msgData.RecvID != "recv-user" || msgData.GroupID != "group-1" ||
		msgData.ClientMsgID != "client-msg-1" || msgData.ServerMsgID != "server-msg-1" ||
		msgData.SessionType != constant.SingleChatType || msgData.MsgFrom != constant.UserMsgType ||
		msgData.ContentType != constant.Text {
		t.Fatalf("protected routing/identity fields must not change on the allowed path")
	}
	if msgData.Seq != 42 || msgData.AcceptedTime != 1700000000123 {
		t.Fatalf("seq/acceptedTime are not callback fields and must stay original: seq=%d acceptedTime=%d", msgData.Seq, msgData.AcceptedTime)
	}
	if msgData.E2EeEnvelope == nil || msgData.E2EeEnvelope.CipherSuite != "original-suite" {
		t.Fatalf("e2ee envelope is not a callback field and must stay original, got %v", msgData.E2EeEnvelope)
	}
}

func TestBeforeMsgModifyRejectsClientMsgIDAndDiscardsWholeModification(t *testing.T) {
	msgData := baselineModifyMsgData()
	before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
		"actionCode":  1,
		"clientMsgID": testSecretSentinel,
		"content":     `{"content":"hijacked-body"}`,
		"ex":          "hijacked-ex",
	}, msgData)
	if before != nil {
		t.Fatalf("resp.Modify source must not be set when the modification is rejected")
	}
	assertModifyMsgDataUnchanged(t, msgData)
	assertRejectedAudit(t, audits, []string{"clientMsgID"}, "hijacked-body", "hijacked-ex")
}

func TestBeforeMsgModifyRejectsServerMsgIDAndDiscardsWholeModification(t *testing.T) {
	msgData := baselineModifyMsgData()
	before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
		"actionCode":  1,
		"serverMsgID": testSecretSentinel,
		"content":     `{"content":"hijacked-body"}`,
		"ex":          "hijacked-ex",
	}, msgData)
	if before != nil {
		t.Fatalf("resp.Modify source must not be set when the modification is rejected")
	}
	assertModifyMsgDataUnchanged(t, msgData)
	assertRejectedAudit(t, audits, []string{"serverMsgID"}, "hijacked-body", "hijacked-ex")
}

func TestBeforeMsgModifyRejectsEveryProtectedCallbackField(t *testing.T) {
	msgDataListValue := base64.StdEncoding.EncodeToString([]byte(testSecretSentinel))
	cases := []struct {
		name             string
		jsonField        string
		value            any
		forbiddenInAudit string
	}{
		{"recvID", "recvID", testSecretSentinel, ""},
		{"groupID", "groupID", testSecretSentinel, ""},
		{"senderPlatformID", "senderPlatformID", 987654321, "987654321"},
		{"senderNickname", "senderNickname", testSecretSentinel, ""},
		{"senderFaceURL", "senderFaceURL", testSecretSentinel, ""},
		{"sessionType", "sessionType", 987654321, "987654321"},
		{"msgFrom", "msgFrom", 987654321, "987654321"},
		{"contentType", "contentType", 987654321, "987654321"},
		{"status", "status", 987654321, "987654321"},
		{"options", "options", map[string]bool{testSecretSentinel: true}, ""},
		{"msgDataList", "msgDataList", msgDataListValue, msgDataListValue},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msgData := baselineModifyMsgData()
			before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
				"actionCode": 1,
				"content":    `{"content":"hijacked-body"}`,
				"ex":         "hijacked-ex",
				c.jsonField:  c.value,
			}, msgData)
			if before != nil {
				t.Fatalf("resp.Modify source must not be set when %s is touched", c.jsonField)
			}
			assertModifyMsgDataUnchanged(t, msgData)
			assertRejectedAudit(t, audits, []string{c.jsonField}, "hijacked-body", "hijacked-ex", c.forbiddenInAudit)
		})
	}
}

func TestBeforeMsgModifyRejectsMixedAllowedAndProtectedFields(t *testing.T) {
	msgData := baselineModifyMsgData()
	before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
		"actionCode":  1,
		"content":     `{"content":"hijacked-body"}`,
		"ex":          "hijacked-ex",
		"clientMsgID": testSecretSentinel,
		"sessionType": 987654321,
		"options":     map[string]bool{testSecretSentinel: true},
	}, msgData)
	if before != nil {
		t.Fatalf("resp.Modify source must not be set for a mixed response")
	}
	assertModifyMsgDataUnchanged(t, msgData)
	assertRejectedAudit(t, audits, []string{"clientMsgID", "options", "sessionType"}, "hijacked-body", "hijacked-ex")
}

func TestBeforeMsgModifyRejectsProtectedFieldBeforeContentValidation(t *testing.T) {
	msgData := baselineModifyMsgData()
	before, audits := runBeforeMsgModifyWebhook(t, map[string]any{
		"actionCode":  1,
		"content":     "not-json",
		"clientMsgID": testSecretSentinel,
	}, msgData)
	if before != nil {
		t.Fatalf("resp.Modify source must not be set when the modification is rejected")
	}
	assertModifyMsgDataUnchanged(t, msgData)
	assertRejectedAudit(t, audits, []string{"clientMsgID"}, "not-json")
}

func TestScanProtectedMsgModifyFieldsRejectsUnknownFutureFields(t *testing.T) {
	type futureModifyResp struct {
		Content         *string `json:"content"`
		FutureProtected *string `json:"futureProtected"`
	}
	content := `{"content":"ok"}`
	future := testSecretSentinel
	got := scanProtectedMsgModifyFields(reflect.ValueOf(&futureModifyResp{
		Content:         &content,
		FutureProtected: &future,
	}).Elem())
	if !reflect.DeepEqual(got, []string{"futureProtected"}) {
		t.Fatalf("an unknown field must default to protected (fail closed), got %v", got)
	}
	onlyAllowed := scanProtectedMsgModifyFields(reflect.ValueOf(&futureModifyResp{Content: &content}).Elem())
	if len(onlyAllowed) != 0 {
		t.Fatalf("a whitelisted field alone must not be rejected, got %v", onlyAllowed)
	}
}
