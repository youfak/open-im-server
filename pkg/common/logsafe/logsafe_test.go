package logsafe

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/openimsdk/protocol/group"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/push"
	"github.com/openimsdk/protocol/sdkws"
)

const (
	sentinelContent  = "SENTINEL-CONTENT"
	sentinelEx       = "SENTINEL-EX"
	sentinelAttached = "SENTINEL-ATTACHED"
	sentinelPush     = "SENTINEL-PUSH"
	sentinelUser     = "SENTINEL-USER"
	sentinelMarker   = "SENTINEL"
)

func sentinelMsg(clientMsgID string) *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:       "send-1",
		RecvID:       "recv-1",
		GroupID:      "group-1",
		ClientMsgID:  clientMsgID,
		ServerMsgID:  "server-1",
		Seq:          7,
		SessionType:  1,
		ContentType:  101,
		MsgFrom:      2,
		Status:       1,
		Content:      []byte(sentinelContent),
		Ex:           sentinelEx,
		AttachedInfo: sentinelAttached,
		AtUserIDList: []string{sentinelUser, sentinelUser + "-2"},
		OfflinePushInfo: &sdkws.OfflinePushInfo{
			Title:      sentinelPush + "-TITLE",
			Desc:       sentinelPush + "-DESC",
			Ex:         sentinelPush + "-EX",
			SignalInfo: sentinelPush + "-SIGNAL",
		},
	}
}

func fieldMap(t *testing.T, fields []any) map[string]any {
	t.Helper()
	if len(fields)%2 != 0 {
		t.Fatalf("key/value pairs must be even, got %d fields", len(fields))
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal fields: %v", err)
	}
	if strings.Contains(string(raw), sentinelMarker) {
		t.Fatalf("serialized fields leak a sentinel value: %s", string(raw))
	}
	var pairs []any
	if err := json.Unmarshal(raw, &pairs); err != nil {
		t.Fatalf("unmarshal fields: %v", err)
	}
	m := make(map[string]any, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		key, ok := pairs[i].(string)
		if !ok {
			t.Fatalf("log key at position %d is not a string: %v", i, pairs[i])
		}
		m[key] = pairs[i+1]
	}
	return m
}

func assertFieldKeys(t *testing.T, m map[string]any, wantKeys ...string) {
	t.Helper()
	want := make(map[string]struct{}, len(wantKeys))
	for _, key := range wantKeys {
		want[key] = struct{}{}
	}
	for key := range m {
		if _, ok := want[key]; !ok {
			t.Fatalf("unexpected log key %q", key)
		}
	}
	for key := range want {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing log key %q", key)
		}
	}
	if len(m) != len(want) {
		t.Fatalf("log key count = %d, want %d", len(m), len(want))
	}
}

func TestMsgDataFieldsDoesNotLeakSentinels(t *testing.T) {
	m := sentinelMsg("client-1")

	m2 := fieldMap(t, MsgDataFields(m))

	for _, key := range []string{
		"sendID", "recvID", "groupID", "clientMsgID", "serverMsgID", "seq",
		"sessionType", "contentType", "msgFrom", "status", "contentBytes",
		"exBytes", "attachedInfoBytes", "atUserCount", "hasOfflinePushInfo",
	} {
		if _, ok := m2[key]; !ok {
			t.Errorf("missing metadata key %q", key)
		}
	}

	if got, want := m2["clientMsgID"], "client-1"; got != want {
		t.Errorf("clientMsgID = %v, want %v", got, want)
	}
	if got, want := m2["serverMsgID"], "server-1"; got != want {
		t.Errorf("serverMsgID = %v, want %v", got, want)
	}
	if got, want := m2["contentBytes"], float64(len(sentinelContent)); got != want {
		t.Errorf("contentBytes = %v, want %v", got, want)
	}
	if got, want := m2["exBytes"], float64(len(sentinelEx)); got != want {
		t.Errorf("exBytes = %v, want %v", got, want)
	}
	if got, want := m2["attachedInfoBytes"], float64(len(sentinelAttached)); got != want {
		t.Errorf("attachedInfoBytes = %v, want %v", got, want)
	}
	if got, want := m2["atUserCount"], float64(2); got != want {
		t.Errorf("atUserCount = %v, want %v", got, want)
	}
	if got, want := m2["hasOfflinePushInfo"], true; got != want {
		t.Errorf("hasOfflinePushInfo = %v, want %v", got, want)
	}
	if len(m2) != 15 {
		t.Errorf("unexpected number of metadata keys: %d", len(m2))
	}
}

func TestMsgDataFieldsNil(t *testing.T) {
	fields := MsgDataFields(nil)
	m := fieldMap(t, fields)
	if len(m) != 15 {
		t.Fatalf("nil message must still return the full metadata key set, got %d", len(m))
	}
	if got := m["contentBytes"]; got != float64(0) {
		t.Errorf("contentBytes = %v, want 0", got)
	}
	if got := m["hasOfflinePushInfo"]; got != false {
		t.Errorf("hasOfflinePushInfo = %v, want false", got)
	}
}

func TestMsgDataListFieldsTruncatesClientMsgIDs(t *testing.T) {
	msgs := make([]*sdkws.MsgData, 0, 60)
	for i := 0; i < 60; i++ {
		msgs = append(msgs, sentinelMsg(fmt.Sprintf("client-%02d", i)))
	}

	m := fieldMap(t, MsgDataListFields(msgs))
	assertFieldKeys(t, m, "msgCount", "clientMsgIDs", "clientMsgIDsTruncated")

	if got, want := m["msgCount"], float64(60); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	ids, ok := m["clientMsgIDs"].([]any)
	if !ok {
		t.Fatalf("clientMsgIDs is not a list: %T", m["clientMsgIDs"])
	}
	if len(ids) != MaxLoggedClientMsgIDs {
		t.Errorf("len(clientMsgIDs) = %d, want %d", len(ids), MaxLoggedClientMsgIDs)
	}
	if got, want := ids[0], "client-00"; got != want {
		t.Errorf("clientMsgIDs[0] = %v, want %v", got, want)
	}
	if got, want := ids[len(ids)-1], "client-49"; got != want {
		t.Errorf("clientMsgIDs[last] = %v, want %v", got, want)
	}
	if got, want := m["clientMsgIDsTruncated"], true; got != want {
		t.Errorf("clientMsgIDsTruncated = %v, want %v", got, want)
	}
}

func TestMsgDataListFieldsShortBatchIsNotTruncated(t *testing.T) {
	msgs := []*sdkws.MsgData{nil, sentinelMsg("client-a"), sentinelMsg("client-b")}

	m := fieldMap(t, MsgDataListFields(msgs))

	if got, want := m["msgCount"], float64(3); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	ids, ok := m["clientMsgIDs"].([]any)
	if !ok {
		t.Fatalf("clientMsgIDs is not a list: %T", m["clientMsgIDs"])
	}
	if len(ids) != 3 {
		t.Errorf("len(clientMsgIDs) = %d, want 3", len(ids))
	}
	if got, want := m["clientMsgIDsTruncated"], false; got != want {
		t.Errorf("clientMsgIDsTruncated = %v, want %v", got, want)
	}
}

func TestMsgDataListFieldsEmpty(t *testing.T) {
	m := fieldMap(t, MsgDataListFields(nil))
	assertFieldKeys(t, m, "msgCount", "clientMsgIDs", "clientMsgIDsTruncated")
	if got, want := m["msgCount"], float64(0); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	if got, want := m["clientMsgIDsTruncated"], false; got != want {
		t.Errorf("clientMsgIDsTruncated = %v, want %v", got, want)
	}
}

func TestBytesLenFieldsReturnsLengthOnly(t *testing.T) {
	fields := BytesLenFields("contentBytes", []byte(sentinelContent))

	if len(fields) != 2 {
		t.Fatalf("BytesLenFields returned %d fields, want 2", len(fields))
	}
	if fields[0] != "contentBytes" {
		t.Errorf("key = %v, want contentBytes", fields[0])
	}
	if got, want := fields[1], len(sentinelContent); got != want {
		t.Errorf("length = %v, want %v", got, want)
	}
	m := fieldMap(t, fields)
	if got, want := m["contentBytes"], float64(len(sentinelContent)); got != want {
		t.Errorf("contentBytes = %v, want %v", got, want)
	}
}

func TestBytesLenFieldsNilPayload(t *testing.T) {
	fields := BytesLenFields("msgBytes", nil)
	if len(fields) != 2 || fields[1] != 0 {
		t.Fatalf("nil payload must report length 0, got %v", fields)
	}
}

func TestMsgDataToMongoByMQFieldsDoesNotLeakSentinels(t *testing.T) {
	batch := &msg.MsgDataToMongoByMQ{
		ConversationID: "si_send-1_recv-1",
		MsgData:        []*sdkws.MsgData{sentinelMsg("client-1"), sentinelMsg("client-2")},
	}

	m := fieldMap(t, MsgDataToMongoByMQFields(batch))
	assertFieldKeys(t, m, "conversationID", "msgCount", "clientMsgIDs", "clientMsgIDsTruncated")

	if got, want := m["conversationID"], "si_send-1_recv-1"; got != want {
		t.Errorf("conversationID = %v, want %v", got, want)
	}
	if got, want := m["msgCount"], float64(2); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	nilFields := MsgDataToMongoByMQFields(nil)
	if len(nilFields) == 0 {
		t.Error("nil batch must still return a safe field set")
	}
	assertFieldKeys(t, fieldMap(t, nilFields), "conversationID", "msgCount", "clientMsgIDs", "clientMsgIDsTruncated")
}

func TestPushMsgReqFieldsDoesNotLeakSentinels(t *testing.T) {
	req := &push.PushMsgReq{
		ConversationID: "si_send-1_recv-1",
		UserIDs:        []string{sentinelUser},
		MsgData:        sentinelMsg("client-1"),
	}

	m := fieldMap(t, PushMsgReqFields(req))
	assertFieldKeys(t, m,
		"conversationID", "userCount",
		"sendID", "recvID", "groupID", "clientMsgID", "serverMsgID", "seq",
		"sessionType", "contentType", "msgFrom", "status",
		"contentBytes", "exBytes", "attachedInfoBytes", "atUserCount", "hasOfflinePushInfo",
	)

	if got, want := m["conversationID"], "si_send-1_recv-1"; got != want {
		t.Errorf("conversationID = %v, want %v", got, want)
	}
	if got, want := m["userCount"], float64(1); got != want {
		t.Errorf("userCount = %v, want %v", got, want)
	}
	if got, want := m["clientMsgID"], "client-1"; got != want {
		t.Errorf("clientMsgID = %v, want %v", got, want)
	}
	if _, ok := m[sentinelMarker]; ok {
		t.Error("push request fields must not carry sentinel keys")
	}
	if got := PushMsgReqFields(nil); len(got) == 0 {
		t.Error("nil push request must still return a safe field set")
	}
}

func TestProtoMessageFieldsDoesNotLeakSentinels(t *testing.T) {
	tips := &sdkws.ModifyMsgTips{
		ConversationID: "si_send-1_recv-1",
		ClientMsgID:    "client-1",
		NewContent:     sentinelContent,
		Seq:            7,
	}

	m := fieldMap(t, ProtoMessageFields(tips))
	assertFieldKeys(t, m, "msgType", "msgBytes")

	if got, want := m["msgType"], "*sdkws.ModifyMsgTips"; got != want {
		t.Errorf("msgType = %v, want %v", got, want)
	}
	if got, ok := m["msgBytes"].(float64); !ok || got <= 0 {
		t.Errorf("msgBytes = %v, want a positive byte length", m["msgBytes"])
	}

	nilFields := fieldMap(t, ProtoMessageFields(nil))
	assertFieldKeys(t, nilFields, "msgType", "msgBytes")
	if got := nilFields["msgBytes"]; got != float64(0) {
		t.Errorf("nil message msgBytes = %v, want 0", got)
	}
}

func TestJoinConcatenatesFieldGroups(t *testing.T) {
	joined := Join([]any{"sendID", "send-1"}, MsgDataFields(sentinelMsg("client-1")))
	if len(joined) != 2+2*15 {
		t.Fatalf("len(Join) = %d, want %d", len(joined), 2+2*15)
	}
	m := fieldMap(t, joined)
	if got, want := m["sendID"], "send-1"; got != want {
		t.Errorf("sendID = %v, want %v", got, want)
	}
	if got, want := m["clientMsgID"], "client-1"; got != want {
		t.Errorf("clientMsgID = %v, want %v", got, want)
	}
	if got := Join(); len(got) != 0 {
		t.Errorf("Join() = %v, want empty", got)
	}
}

func TestURLFieldsStripsQueryUserinfoAndFragment(t *testing.T) {
	raw := "https://" + sentinelUser + ":" + sentinelEx + "@push.example.com" +
		"/push/single/alias?token=" + sentinelPush + "#" + sentinelContent

	m := fieldMap(t, URLFields("url", raw))
	assertFieldKeys(t, m, "url", "urlParsed")

	if got, want := m["url"], "https://push.example.com/push/single/alias"; got != want {
		t.Errorf("url = %v, want %v", got, want)
	}
	if got, want := m["urlParsed"], true; got != want {
		t.Errorf("urlParsed = %v, want %v", got, want)
	}

	// An unparsable URL must not be echoed back.
	bad := fieldMap(t, URLFields("url", "http://[::1]:"+sentinelPush+"/x"))
	assertFieldKeys(t, bad, "url", "urlParsed")
	if got, want := bad["url"], ""; got != want {
		t.Errorf("unparsable url = %v, want empty", got)
	}
	if got, want := bad["urlParsed"], false; got != want {
		t.Errorf("urlParsed = %v, want %v", got, want)
	}
}

func TestValueBytesFieldsReturnsLengthOnly(t *testing.T) {
	m := fieldMap(t, ValueBytesFields("inputBytes", map[string]string{"body": sentinelContent}))
	if got, ok := m["inputBytes"].(float64); !ok || got <= 0 {
		t.Errorf("inputBytes = %v, want a positive byte length", m["inputBytes"])
	}
	nilFields := fieldMap(t, ValueBytesFields("inputBytes", nil))
	if got := nilFields["inputBytes"]; got != float64(0) {
		t.Errorf("nil value inputBytes = %v, want 0", got)
	}
}

func TestHTTPExchangeFieldsDoesNotLeakSentinels(t *testing.T) {
	input := map[string]string{"title": sentinelPush, "body": sentinelContent}
	output := map[string]string{"data": sentinelEx}

	m := fieldMap(t, HTTPExchangeFields("https://push.example.com/auth?token="+sentinelPush, input, output, 3))
	assertFieldKeys(t, m, "url", "urlParsed", "inputBytes", "outputBytes", "timeout")

	if got, want := m["url"], "https://push.example.com/auth"; got != want {
		t.Errorf("url = %v, want %v", got, want)
	}
	if got, want := m["timeout"], float64(3); got != want {
		t.Errorf("timeout = %v, want %v", got, want)
	}
	for _, key := range []string{"inputBytes", "outputBytes"} {
		if got, ok := m[key].(float64); !ok || got <= 0 {
			t.Errorf("%s = %v, want a positive byte length", key, m[key])
		}
	}
	if _, ok := m["header"]; ok {
		t.Error("headers must never be logged")
	}
}

func TestSecretFieldsReturnsPresenceOnly(t *testing.T) {
	m := fieldMap(t, SecretFields("token", sentinelPush))
	assertFieldKeys(t, m, "tokenPresent")
	if len(m) != 1 {
		t.Fatalf("SecretFields returned %d keys, want 1", len(m))
	}
	if got, want := m["tokenPresent"], true; got != want {
		t.Errorf("tokenPresent = %v, want %v", got, want)
	}

	empty := fieldMap(t, SecretFields("token", ""))
	if got, want := empty["tokenPresent"], false; got != want {
		t.Errorf("empty tokenPresent = %v, want %v", got, want)
	}

	unnamed := fieldMap(t, SecretFields("", sentinelUser))
	assertFieldKeys(t, unnamed, "secretPresent")
	if got, want := unnamed["secretPresent"], true; got != want {
		t.Errorf("unnamed secretPresent = %v, want %v", got, want)
	}
}

func TestPushMessagesFieldsDoesNotLeakSentinels(t *testing.T) {
	pushMessages := &sdkws.PushMessages{
		Msgs: map[string]*sdkws.PullMsgs{
			"si_send-1_recv-1": {Msgs: []*sdkws.MsgData{sentinelMsg("client-1"), sentinelMsg("client-2")}},
		},
		NotificationMsgs: map[string]*sdkws.PullMsgs{
			"notification-1": {Msgs: []*sdkws.MsgData{sentinelMsg("client-3")}},
		},
	}

	m := fieldMap(t, PushMessagesFields(pushMessages))
	assertFieldKeys(t, m,
		"conversationCount", "conversationIDs", "conversationIDsTruncated",
		"msgCount", "clientMsgIDs", "clientMsgIDsTruncated",
	)

	if got, want := m["conversationCount"], float64(2); got != want {
		t.Errorf("conversationCount = %v, want %v", got, want)
	}
	ids, ok := m["conversationIDs"].([]any)
	if !ok {
		t.Fatalf("conversationIDs is not a list: %T", m["conversationIDs"])
	}
	if len(ids) != 2 || ids[0] != "notification-1" || ids[1] != "si_send-1_recv-1" {
		t.Errorf("conversationIDs = %v, want sorted list of both conversations", ids)
	}
	if got, want := m["msgCount"], float64(3); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	clientIDs, ok := m["clientMsgIDs"].([]any)
	if !ok {
		t.Fatalf("clientMsgIDs is not a list: %T", m["clientMsgIDs"])
	}
	if len(clientIDs) != 3 || clientIDs[0] != "client-3" || clientIDs[1] != "client-1" || clientIDs[2] != "client-2" {
		t.Errorf("clientMsgIDs = %v, want conversation-grouped IDs", clientIDs)
	}
	if got, want := m["conversationIDsTruncated"], false; got != want {
		t.Errorf("conversationIDsTruncated = %v, want %v", got, want)
	}
	if got, want := m["clientMsgIDsTruncated"], false; got != want {
		t.Errorf("clientMsgIDsTruncated = %v, want %v", got, want)
	}

	nilFields := fieldMap(t, PushMessagesFields(nil))
	assertFieldKeys(t, nilFields,
		"conversationCount", "conversationIDs", "conversationIDsTruncated",
		"msgCount", "clientMsgIDs", "clientMsgIDsTruncated",
	)
	if got := nilFields["msgCount"]; got != float64(0) {
		t.Errorf("nil msgCount = %v, want 0", got)
	}
	if got := nilFields["conversationCount"]; got != float64(0) {
		t.Errorf("nil conversationCount = %v, want 0", got)
	}
}

func TestPushMessagesFieldsTruncatesClientMsgIDs(t *testing.T) {
	msgs := make([]*sdkws.MsgData, 0, 60)
	for i := 0; i < 60; i++ {
		msgs = append(msgs, sentinelMsg(fmt.Sprintf("client-%02d", i)))
	}
	pushMessages := &sdkws.PushMessages{
		Msgs: map[string]*sdkws.PullMsgs{
			"si_send-1_recv-1": {Msgs: msgs},
		},
	}
	m := fieldMap(t, PushMessagesFields(pushMessages))
	if got, want := m["msgCount"], float64(60); got != want {
		t.Errorf("msgCount = %v, want %v", got, want)
	}
	clientIDs, ok := m["clientMsgIDs"].([]any)
	if !ok {
		t.Fatalf("clientMsgIDs is not a list: %T", m["clientMsgIDs"])
	}
	if len(clientIDs) != MaxLoggedClientMsgIDs {
		t.Errorf("len(clientMsgIDs) = %d, want %d", len(clientIDs), MaxLoggedClientMsgIDs)
	}
	if got, want := m["clientMsgIDsTruncated"], true; got != want {
		t.Errorf("clientMsgIDsTruncated = %v, want %v", got, want)
	}
}

func TestGroupApplicationResponseReqFieldsDoesNotLeakSentinels(t *testing.T) {
	req := &group.GroupApplicationResponseReq{
		GroupID:      "group-1",
		FromUserID:   "user-1",
		HandledMsg:   sentinelContent,
		HandleResult: 1,
	}

	m := fieldMap(t, GroupApplicationResponseReqFields(req))
	assertFieldKeys(t, m, "reqType", "groupID", "fromUserID", "handleResult", "handledMsgBytes")

	if got, want := m["reqType"], "*group.GroupApplicationResponseReq"; got != want {
		t.Errorf("reqType = %v, want %v", got, want)
	}
	if got, want := m["groupID"], "group-1"; got != want {
		t.Errorf("groupID = %v, want %v", got, want)
	}
	if got, want := m["fromUserID"], "user-1"; got != want {
		t.Errorf("fromUserID = %v, want %v", got, want)
	}
	if got, want := m["handleResult"], float64(1); got != want {
		t.Errorf("handleResult = %v, want %v", got, want)
	}
	if got, want := m["handledMsgBytes"], float64(len(sentinelContent)); got != want {
		t.Errorf("handledMsgBytes = %v, want %v", got, want)
	}

	nilFields := fieldMap(t, GroupApplicationResponseReqFields(nil))
	assertFieldKeys(t, nilFields, "reqType", "groupID", "fromUserID", "handleResult", "handledMsgBytes")
	if got := nilFields["handledMsgBytes"]; got != float64(0) {
		t.Errorf("nil handledMsgBytes = %v, want 0", got)
	}
}
