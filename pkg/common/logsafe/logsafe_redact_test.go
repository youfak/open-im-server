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

// A "Bearer <token>" credential must lose its token, whether or not the
// Authorization key name is present.
func TestRedactSecretsMasksBearerTokens(t *testing.T) {
	const opaque = "opaque-TOKEN-xyz"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "authorization header",
			in:   "401 unauthorized, Authorization: Bearer " + opaque,
			want: "401 unauthorized, Authorization: [REDACTED]",
		},
		{
			name: "lower case key and quoted value",
			in:   `x, authorization="Bearer ` + opaque + `"`,
			want: `x, authorization=[REDACTED]`,
		},
		{
			name: "bare bearer without a key name",
			in:   "sent with Bearer " + opaque + " upstream",
			want: "sent with Bearer [REDACTED] upstream",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecrets(tc.in)
			if strings.Contains(got, opaque) {
				t.Fatalf("RedactSecrets leaked the bearer token: %q", got)
			}
			if got != tc.want {
				t.Fatalf("RedactSecrets = %q, want %q", got, tc.want)
			}
		})
	}
}

// Credential keys with a prefix or a suffix must be masked too, while a
// counter such as tokenMapCount stays readable.
func TestRedactSecretsMasksPrefixedAndSuffixedCredentialKeys(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"refresh token", "refreshToken=REFRESH-SENTINEL", "refreshToken=[REDACTED]"},
		{"access token", "accessToken: ACCESS-SENTINEL", "accessToken: [REDACTED]"},
		{"session token", "sessionToken=SESSION-SENTINEL", "sessionToken=[REDACTED]"},
		{"token map", "tokenMap=MAP-SENTINEL", "tokenMap=[REDACTED]"},
		{"api key", "x-api-key=APIKEY-SENTINEL", "x-api-key=[REDACTED]"},
		{"plural secret", "clientSecrets=PLURAL-SENTINEL", "clientSecrets=[REDACTED]"},
		{"quoted json key", `{"refreshToken":"JSON-SENTINEL"}`, `{"refreshToken":[REDACTED]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSecrets(tc.in)
			if strings.Contains(got, "SENTINEL") {
				t.Fatalf("RedactSecrets leaked the credential: %q", got)
			}
			if got != tc.want {
				t.Fatalf("RedactSecrets = %q, want %q", got, tc.want)
			}
		})
	}
}

// A JWT-shaped value without the "eyJ" header prefix must still be masked.
func TestRedactSecretsMasksJWTsWithoutTheEyJHeader(t *testing.T) {
	const token = "AbCdEfGhIjKlMnOpQrStUvWx.1234567890abcdefghij.QwErTyUiOpAsDfGhJkL"
	got := RedactSecrets("gateway rejected " + token)
	for _, part := range strings.Split(token, ".") {
		if strings.Contains(got, part) {
			t.Fatalf("RedactSecrets leaked a non-eyJ JWT segment %q: %q", part, got)
		}
	}
	if got != "gateway rejected [REDACTED_JWT]" {
		t.Fatalf("RedactSecrets = %q, want the JWT replaced", got)
	}
}

// A credential key followed by a JWT must end up as a single redaction marker
// with no stray bracket from the JWT placeholder.
func TestRedactSecretsLeavesNoRedactionResidue(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySUQiOiJ1LTEifQ.SENTINEL-SIGNATURE"
	got := RedactSecrets("token=" + jwt)
	if got != "token=[REDACTED]" {
		t.Fatalf("RedactSecrets = %q, want token=[REDACTED] with no residue", got)
	}
	if strings.Contains(got, "]]") || strings.Contains(got, "SENTINEL") {
		t.Fatalf("RedactSecrets left redaction residue: %q", got)
	}
}

// Short dotted text such as host names, version numbers and package paths is
// not JWT-shaped and must survive redaction unchanged.
func TestRedactSecretsKeepsShortDottedText(t *testing.T) {
	in := "target push.example.com:443 v1.2.3, method=auth.ParseToken, a.b.c, tokenMapCount=3"
	got := RedactSecrets(in)
	if got != in {
		t.Fatalf("RedactSecrets changed non-secret text: %q -> %q", in, got)
	}
}

// The non-eyJ JWT rule requires all three base64url segments to be at least 16
// characters, so a Go package path or dotted identifier whose segments are
// shorter than that must survive redaction unchanged.
func TestRedactSecretsKeepsDottedGoPackagePath(t *testing.T) {
	in := "openimsdk.protocol.constant.PlatformID"
	got := RedactSecrets(in)
	if got != in {
		t.Fatalf("RedactSecrets changed a dotted Go package path: %q -> %q", in, got)
	}
}

// The bare Bearer rule requires at least 16 token characters, so ordinary
// English prose that merely contains the word "bearer" must survive redaction
// unchanged.
func TestRedactSecretsKeepsProseMentioningBearer(t *testing.T) {
	in := "the bearer this message"
	got := RedactSecrets(in)
	if got != in {
		t.Fatalf("RedactSecrets changed English prose: %q -> %q", in, got)
	}
}

// A non-eyJ JWT whose three base64url segments are each at least 16 characters
// must still be masked as a single marker.
func TestRedactSecretsMasksLongNonEyJJWT(t *testing.T) {
	const token = "SENTINEL-HEADER-Abc1234567890.SENTINEL-PAYLOAD-XyZ1234567890.SENTINEL-SIGNATURE-QwErTy1234"
	got := RedactSecrets("gateway rejected " + token)
	if strings.Contains(got, "SENTINEL") {
		t.Fatalf("RedactSecrets leaked a non-eyJ JWT segment: %q", got)
	}
	if got != "gateway rejected [REDACTED_JWT]" {
		t.Fatalf("RedactSecrets = %q, want the JWT replaced", got)
	}
}

// A keyed "Authorization: Bearer <x>" value is matched by kvSecretPattern
// through bearerValuePattern, which carries no minimum token length, so a short
// token is still fully redacted.
func TestRedactSecretsKeyedBearerHasNoLengthFloor(t *testing.T) {
	got := RedactSecrets("Authorization: Bearer short")
	if got != "Authorization: [REDACTED]" {
		t.Fatalf("RedactSecrets = %q, want Authorization: [REDACTED]", got)
	}
}

// A bare "Bearer <token>" credential whose token is at least 16 characters is
// still masked when no key name is present.
func TestRedactSecretsMasksLongBareBearer(t *testing.T) {
	const opaque = "SENTINEL-BEARER-TOKEN-1"
	got := RedactSecrets("sent with Bearer " + opaque + " upstream")
	if strings.Contains(got, opaque) || strings.Contains(got, "SENTINEL") {
		t.Fatalf("RedactSecrets leaked the bare bearer token: %q", got)
	}
	if got != "sent with Bearer [REDACTED] upstream" {
		t.Fatalf("RedactSecrets = %q, want the bearer token replaced", got)
	}
}
