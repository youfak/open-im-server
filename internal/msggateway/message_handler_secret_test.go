package msggateway

import (
	"strings"
	"testing"
)

// TestReqStringOmitsTokenAndPayload guards the desensitised diagnostic form of
// (*Req).String(): the connection-close error path logs this string, so it must
// never carry the session token or the request payload.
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
	for _, want := range []string{"reqIdentifier", "sendID", "operationID", "msgIncr"} {
		if !strings.Contains(got, want) {
			t.Fatalf("(*Req).String() lost diagnostic field %q: %s", want, got)
		}
	}
}
