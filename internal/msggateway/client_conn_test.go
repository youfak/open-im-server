package msggateway

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The gateway logs the error returned by ReadMessage, so the default branch of
// onReadTextMessage must never echo the peer-controlled message type. Only the
// byte length is reported, which cannot be used to reconstruct the value.
func TestOnReadTextMessageUnknownTypeDoesNotEchoTheType(t *testing.T) {
	cases := []struct {
		name string
		typ  string
	}{
		{name: "plain", typ: "SENTINEL-UNKNOWN-TYPE"},
		{name: "with newlines", typ: "SENTINEL-LINE-ONE\nSENTINEL-LINE-TWO\r\ninjected"},
		{name: "oversized", typ: strings.Repeat("S", 4096)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf, err := json.Marshal(map[string]string{"type": tc.typ})
			if err != nil {
				t.Fatalf("marshal frame: %v", err)
			}

			c := &websocketClientConn{}
			err = c.onReadTextMessage(buf)

			if err == nil {
				t.Fatal("an unknown text message type must be rejected")
			}
			if got := err.Error(); strings.Contains(got, tc.typ) {
				t.Fatalf("error echoes the peer-controlled type: %q", got)
			}
			for e := errors.Unwrap(err); e != nil; e = errors.Unwrap(e) {
				if strings.Contains(e.Error(), tc.typ) {
					t.Fatalf("error chain echoes the peer-controlled type: %q", e.Error())
				}
			}
			if len(err.Error()) > 128 {
				t.Fatalf("error text is unbounded (%d bytes): %q", len(err.Error()), err.Error())
			}
		})
	}
}
