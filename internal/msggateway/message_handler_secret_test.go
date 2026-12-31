package msggateway

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// TestReqStringOmitsTokenAndPayload guards the desensitised diagnostic form of
// (*Req).String(): the connection-close error path logs this string, so it must
// never carry the session token or the request payload. The payload is checked
// through the parsed JSON field as well as through its Base64 form, because a
// []byte field is JSON-encoded as Base64 and a plain substring check on the
// sentinel would not see it.
func TestReqStringOmitsTokenAndPayload(t *testing.T) {
	const tokenSentinel = "SENTINEL-TOKEN-VALUE"
	const payloadSentinel = "SENTINEL-PAYLOAD-VALUE"

	req := &Req{
		ReqIdentifier: 7,
		Token:         tokenSentinel,
		SendID:        "send-id",
		OperationID:   "operation-id",
		MsgIncr:       "msg-incr",
		Data:          []byte(payloadSentinel),
	}

	got := req.String()

	if strings.Contains(got, tokenSentinel) {
		t.Fatalf("(*Req).String() leaked the session token: %s", got)
	}
	if strings.Contains(got, payloadSentinel) {
		t.Fatalf("(*Req).String() leaked the request payload: %s", got)
	}
	if b64 := base64.StdEncoding.EncodeToString([]byte(payloadSentinel)); strings.Contains(got, b64) {
		t.Fatalf("(*Req).String() leaked the Base64 request payload: %s", got)
	}

	var fields map[string]any
	if err := json.Unmarshal([]byte(got), &fields); err != nil {
		t.Fatalf("(*Req).String() is not valid JSON: %v (%s)", err, got)
	}
	if v, ok := fields["token"]; ok {
		if s, isString := v.(string); !isString || s != "" {
			t.Fatalf("token field must be empty, got %v", v)
		}
	}
	if v, ok := fields["data"]; ok && v != nil {
		if s, isString := v.(string); !isString || s != "" {
			t.Fatalf("data field must be empty, got %v", v)
		}
	}
	for _, want := range []string{"reqIdentifier", "sendID", "operationID", "msgIncr"} {
		if _, ok := fields[want]; !ok {
			t.Fatalf("(*Req).String() lost diagnostic field %q: %s", want, got)
		}
	}
}
