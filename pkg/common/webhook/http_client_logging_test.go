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

package webhook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type loggingTestRequest struct {
	CallbackCommand string `json:"callbackCommand"`
	Content         string `json:"content"`
	Ex              string `json:"ex"`
	AttachedInfo    string `json:"attachedInfo"`
	OfflinePushInfo string `json:"offlinePushInfo"`
}

func requestBodyLen(t *testing.T, input any) int {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(input); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	return buf.Len()
}

func logFieldValue(t *testing.T, fields []any, key string) any {
	t.Helper()
	if len(fields)%2 != 0 {
		t.Fatalf("log fields must be key/value pairs, got %d elements", len(fields))
	}
	for i := 0; i < len(fields); i += 2 {
		k, ok := fields[i].(string)
		if !ok {
			t.Fatalf("log field key at index %d is not a string: %T", i, fields[i])
		}
		if k == key {
			return fields[i+1]
		}
	}
	t.Fatalf("log field %q not found in %v", key, fields)
	return nil
}

func requireLogField(t *testing.T, fields []any, key string, want any) {
	t.Helper()
	got := logFieldValue(t, fields, key)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("log field %q = %#v, want %#v", key, got, want)
	}
}

func TestWebhookLogFields_RequestOmitsSensitiveContent(t *testing.T) {
	req := loggingTestRequest{
		CallbackCommand: "callbackBeforeMsgModifyCommand",
		Content:         "SENTINEL-REQUEST-SECRET",
		Ex:              "SENTINEL-REQUEST-EX",
		AttachedInfo:    "SENTINEL-REQUEST-ATTACHED",
		OfflinePushInfo: "SENTINEL-REQUEST-PUSH",
	}

	fields := webhookLogFields("http://127.0.0.1/callback", req.CallbackCommand, req, 5, nil)
	rendered := fmt.Sprint(fields)

	for _, sentinel := range []string{
		"SENTINEL-REQUEST-SECRET",
		"SENTINEL-REQUEST-EX",
		"SENTINEL-REQUEST-ATTACHED",
		"SENTINEL-REQUEST-PUSH",
	} {
		if strings.Contains(rendered, sentinel) {
			t.Fatalf("request log fields leaked sentinel %q: %s", sentinel, rendered)
		}
	}
	for _, unexpected := range []string{"responseBytes", "responseKeys"} {
		if strings.Contains(rendered, unexpected) {
			t.Fatalf("request-only log fields unexpectedly contain %q: %s", unexpected, rendered)
		}
	}

	requireLogField(t, fields, "command", "callbackBeforeMsgModifyCommand")
	requireLogField(t, fields, "requestBytes", requestBodyLen(t, req))
	requireLogField(t, fields, "url", "http://127.0.0.1/callback")
	requireLogField(t, fields, "config", 5)
}

func TestWebhookLogFields_ResponseOmitsSensitiveValues(t *testing.T) {
	req := loggingTestRequest{
		CallbackCommand: "callbackBeforeMsgModifyCommand",
		Content:         "SENTINEL-REQUEST-SECRET",
	}
	responseBody := []byte(`{"callbackCommand":"callbackBeforeMsgModifyCommand","content":"SENTINEL-RESPONSE-SECRET","nested":{"secretDetailKey":"SENTINEL-NESTED-SECRET"},"actionCode":0,"errCode":0}`)

	fields := webhookLogFields("http://127.0.0.1/callback", req.CallbackCommand, req, 5, responseBody)
	rendered := fmt.Sprint(fields)

	for _, sentinel := range []string{
		"SENTINEL-REQUEST-SECRET",
		"SENTINEL-RESPONSE-SECRET",
		"SENTINEL-NESTED-SECRET",
		"secretDetailKey",
	} {
		if strings.Contains(rendered, sentinel) {
			t.Fatalf("response log fields leaked %q: %s", sentinel, rendered)
		}
	}

	requireLogField(t, fields, "command", "callbackBeforeMsgModifyCommand")
	requireLogField(t, fields, "requestBytes", requestBodyLen(t, req))
	requireLogField(t, fields, "responseBytes", len(responseBody))
	requireLogField(t, fields, "responseKeys", []string{
		"actionCode",
		"callbackCommand",
		"content",
		"errCode",
		"nested",
	})
}

func TestWebhookLogFields_NonObjectResponseHasNoKeys(t *testing.T) {
	responseBody := []byte(`["SENTINEL-ARRAY-SECRET"]`)
	fields := webhookLogFields("http://127.0.0.1/callback", "callbackCommand", map[string]string{"content": "SENTINEL-REQUEST-SECRET"}, 0, responseBody)
	rendered := fmt.Sprint(fields)

	if strings.Contains(rendered, "SENTINEL-ARRAY-SECRET") || strings.Contains(rendered, "SENTINEL-REQUEST-SECRET") {
		t.Fatalf("log fields leaked sentinel: %s", rendered)
	}
	requireLogField(t, fields, "responseBytes", len(responseBody))
	requireLogField(t, fields, "responseKeys", []string{})
}

func TestWebhookQueryLogFields_RequestOmitsQueryAndBodySecrets(t *testing.T) {
	req := loggingTestRequest{
		CallbackCommand: "callbackAfterSendSingleMsgCommand",
		Content:         "SENTINEL-QUERY-REQUEST-SECRET",
		Ex:              "SENTINEL-QUERY-REQUEST-EX",
	}
	fullURL := "http://127.0.0.1:8080/callback?key=SENTINEL-QUERY-VALUE-SECRET"

	fields := webhookQueryLogFields(fullURL, req.CallbackCommand, req, 5, nil)
	rendered := fmt.Sprint(fields)

	for _, sentinel := range []string{
		"SENTINEL-QUERY-REQUEST-SECRET",
		"SENTINEL-QUERY-REQUEST-EX",
		"SENTINEL-QUERY-VALUE-SECRET",
	} {
		if strings.Contains(rendered, sentinel) {
			t.Fatalf("postWithQuery request log fields leaked sentinel %q: %s", sentinel, rendered)
		}
	}
	for _, unexpected := range []string{"responseBytes", "responseKeys"} {
		if strings.Contains(rendered, unexpected) {
			t.Fatalf("postWithQuery request-only log fields unexpectedly contain %q: %s", unexpected, rendered)
		}
	}

	requireLogField(t, fields, "url", "http://127.0.0.1:8080/callback")
	requireLogField(t, fields, "command", "callbackAfterSendSingleMsgCommand")
	requireLogField(t, fields, "requestBytes", requestBodyLen(t, req))
	requireLogField(t, fields, "config", 5)
	requireLogField(t, fields, "queryKeys", []string{"key"})
	requireLogField(t, fields, "queryCount", 1)
}

func TestWebhookQueryLogFields_ResponseOmitsQueryAndBodySecrets(t *testing.T) {
	req := loggingTestRequest{
		CallbackCommand: "callbackAfterMsgSaveDBCommand",
		Content:         "SENTINEL-QUERY-REQUEST-SECRET",
	}
	responseBody := []byte(`{"callbackCommand":"callbackAfterMsgSaveDBCommand","content":"SENTINEL-QUERY-RESPONSE-SECRET","actionCode":0,"errCode":0}`)
	fullURL := "http://127.0.0.1:8080/callback?key=SENTINEL-QUERY-VALUE-SECRET&sendID=SENTINEL-QUERY-VALUE-SECRET"

	fields := webhookQueryLogFields(fullURL, req.CallbackCommand, req, 5, responseBody)
	rendered := fmt.Sprint(fields)

	for _, sentinel := range []string{
		"SENTINEL-QUERY-REQUEST-SECRET",
		"SENTINEL-QUERY-RESPONSE-SECRET",
		"SENTINEL-QUERY-VALUE-SECRET",
	} {
		if strings.Contains(rendered, sentinel) {
			t.Fatalf("postWithQuery log fields leaked sentinel %q: %s", sentinel, rendered)
		}
	}

	requireLogField(t, fields, "url", "http://127.0.0.1:8080/callback")
	requireLogField(t, fields, "command", "callbackAfterMsgSaveDBCommand")
	requireLogField(t, fields, "requestBytes", requestBodyLen(t, req))
	requireLogField(t, fields, "config", 5)
	requireLogField(t, fields, "responseBytes", len(responseBody))
	requireLogField(t, fields, "responseKeys", []string{
		"actionCode",
		"callbackCommand",
		"content",
		"errCode",
	})
	requireLogField(t, fields, "queryKeys", []string{"key", "sendID"})
	requireLogField(t, fields, "queryCount", 2)
}
