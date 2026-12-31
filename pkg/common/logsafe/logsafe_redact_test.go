package logsafe

import (
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/protocol/sdkws"
)

func TestProtoMessageFieldsAsUsesCallerKeys(t *testing.T) {
	m := &sdkws.MsgData{SendID: "send-1", Content: []byte(sentinelContent)}

	reqFields := ProtoMessageFieldsAs("reqType", "reqBytes", m)
	reqMap := fieldMap(t, reqFields)
	assertFieldKeys(t, reqMap, "reqType", "reqBytes")
	if got := reqMap["reqType"].(string); !strings.Contains(got, "MsgData") {
		t.Fatalf("reqType = %q, want the Go type name", got)
	}
	if reqMap["reqBytes"].(float64) <= 0 {
		t.Fatalf("reqBytes = %v, want the serialized size", reqMap["reqBytes"])
	}

	respFields := ProtoMessageFieldsAs("respType", "respBytes", nil)
	respMap := fieldMap(t, respFields)
	assertFieldKeys(t, respMap, "respType", "respBytes")
	if respMap["respType"].(string) != "" || respMap["respBytes"].(float64) != 0 {
		t.Fatalf("nil descriptor = %v, want empty type and zero size", respMap)
	}

	defaults := ProtoMessageFields(m)
	defaultMap := fieldMap(t, defaults)
	assertFieldKeys(t, defaultMap, "msgType", "msgBytes")
}

func TestRedactedErrorMasksCredentials(t *testing.T) {
	if RedactedError(nil) != nil {
		t.Fatal("RedactedError(nil) must stay nil")
	}

	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySUQiOiJ1LTEifQ.SENTINEL-SIGNATURE"
	raw := errors.New("jwt parse error, token=" + jwt + ", secret=" + sentinelContent + ", password: " + sentinelPush)
	redacted := RedactedError(raw)

	if redacted == raw {
		t.Fatal("RedactedError must not return the original error")
	}
	got := redacted.Error()
	for _, sentinel := range []string{jwt, sentinelContent, sentinelPush, "SENTINEL-SIGNATURE"} {
		if strings.Contains(got, sentinel) {
			t.Fatalf("redacted error still leaks %q: %s", sentinel, got)
		}
	}
	if !strings.Contains(got, "jwt parse error") {
		t.Fatalf("redacted error lost its diagnostic text: %s", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("redacted error has no redaction marker: %s", got)
	}
}

func TestRedactSecretsKeepsNonSecretText(t *testing.T) {
	in := "rpc server response error, method=/openim/auth/ParseToken, cost=12ms, tokenMapCount=3"
	got := RedactSecrets(in)
	if got != in {
		t.Fatalf("RedactSecrets changed non-secret text: %q -> %q", in, got)
	}
}
