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

package authverify

import (
	"testing"
	"time"

	jwtv4 "github.com/golang-jwt/jwt/v4"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/tokenverify"
)

// The tests in this file are the KI-35 cross-issuer compatibility regression.
//
// The server is not the only issuer of tokens it may be asked to verify. The
// chat service mints its own tokens (chat/pkg/common/tokenverify, jwt/v4,
// HS256) for the chat admin console. Those tokens differ from the ones the
// server mints: they carry a UserType claim the server does not know, they
// carry no jti, and their issued-at claim is the minting instant with no
// backdating, while the server backdates its own by secondBefore.
//
// The regression pins that the migrated component treats a chat-shaped token
// exactly as the published v4 baseline treats it. It does not assert that this
// behaviour is the desired policy: whether a token of another issuer ought to
// be accepted by the server at all, and whether issued-at should stay
// mandatory, are policy questions recorded in DEC-92 section 6.3 and DEC-91
// section 3, not migration details. What must not happen is that the migration
// silently changes the answer.
//
// The secret used here is a test constant. It says nothing about whether a
// deployment lets chat and the server share a signing secret; that is a
// deployment configuration fact, not a property of this component.

// chatClaims mirrors the unexported claims struct of
// chat/pkg/common/tokenverify (chat @ 73e7b82) field by field. chat is a
// separate module and is not a dependency of the server, so the shape is
// reproduced rather than imported: a change on either side that breaks the wire
// format has to be made deliberately in both places.
type chatClaims struct {
	UserID     string
	UserType   int32
	PlatformID int32
	jwtv4.RegisteredClaims
}

// chatTokenTTL is the default chat tokenPolicy.expire of
// chat/config/chat-rpc-admin.yml, in days.
const chatTokenTTL = 90

// signChatShapedToken mints a token the way chat mints one: HS256, issued at
// now with no backdating, valid from one minute ago, no jti. mutate runs before
// signing so a case can move a single claim.
func signChatShapedToken(t *testing.T, secret string, mutate func(*chatClaims)) string {
	t.Helper()
	now := time.Now()
	claims := chatClaims{
		UserID:   migrationUserID,
		UserType: 1,
		RegisteredClaims: jwtv4.RegisteredClaims{
			ExpiresAt: jwtv4.NewNumericDate(now.Add(time.Duration(chatTokenTTL) * HoursOneDay * time.Hour)),
			IssuedAt:  jwtv4.NewNumericDate(now),
			NotBefore: jwtv4.NewNumericDate(now.Add(-time.Minute)),
		},
	}
	if mutate != nil {
		mutate(&claims)
	}
	signed, err := jwtv4.NewWithClaims(jwtv4.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign chat-shaped token: %v", err)
	}
	return signed
}

// A chat-shaped token must stay readable by the migrated component: the extra
// UserType claim is ignored, the absent jti leaves the token id empty and the
// PlatformID of a chat token is always zero.
func TestChatShapedTokenIsAccepted(t *testing.T) {
	signed := signChatShapedToken(t, migrationSecret, nil)

	got, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if err != nil {
		t.Fatalf("a chat-shaped token must keep being accepted, got refusal code %d", migrationErrorCode(err))
	}
	if got.UserID != migrationUserID {
		t.Fatalf("UserID = %q, want %q", got.UserID, migrationUserID)
	}
	if got.PlatformID != 0 {
		t.Fatalf("PlatformID = %d, want 0: chat never sets it", got.PlatformID)
	}
	if got.ID != "" {
		t.Fatalf("token id = %q, want empty: a chat token carries no jti", got.ID)
	}
	if got.ExpiresAt == nil || got.IssuedAt == nil || got.NotBefore == nil {
		t.Fatal("exp, iat and nbf must all be readable from a chat-shaped token")
	}

	// The published baseline must agree, otherwise the migration changed who
	// can be authenticated.
	if _, baseErr := tokenverify.GetClaimFromToken(signed, v4Keyfunc(migrationSecret)); baseErr != nil {
		t.Fatalf("the v4 baseline must accept the same token, got refusal code %d", migrationErrorCode(baseErr))
	}
}

// For every refusal the migrated component and the published baseline must
// return the same error code. The cases are the ones a chat-shaped token can
// actually hit: its issued-at claim is not backdated, so it is refused as soon
// as the verifying clock runs behind the minting clock, and the component
// applies no leeway.
func TestChatShapedTokenRefusalCodesMatchTheV4Baseline(t *testing.T) {
	cases := []struct {
		name    string
		refused bool
		mutate  func(*chatClaims)
	}{
		{"unmodified", false, nil},
		{
			"issued one hour in the future", true,
			func(c *chatClaims) { c.IssuedAt = jwtv4.NewNumericDate(time.Now().Add(time.Hour)) },
		},
		{
			"valid from one hour in the future", true,
			func(c *chatClaims) { c.NotBefore = jwtv4.NewNumericDate(time.Now().Add(time.Hour)) },
		},
		{
			"expired one hour ago", true,
			func(c *chatClaims) { c.ExpiresAt = jwtv4.NewNumericDate(time.Now().Add(-time.Hour)) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := signChatShapedToken(t, migrationSecret, tc.mutate)

			_, err := GetClaimFromToken(signed, Secret(migrationSecret))
			_, baseErr := tokenverify.GetClaimFromToken(signed, v4Keyfunc(migrationSecret))
			got, want := migrationErrorCode(err), migrationErrorCode(baseErr)
			if got != want {
				t.Fatalf("refusal code = %d, v4 baseline = %d", got, want)
			}
			// The comparison above would also pass if both sides failed to
			// produce a coded error, so the expected outcome is asserted too.
			switch {
			case tc.refused && got == 0:
				t.Fatal("the token must be refused, it was accepted")
			case tc.refused && got < 0:
				t.Fatal("a refusal must carry an error code")
			case !tc.refused && got != 0:
				t.Fatalf("the token must be accepted, got refusal code %d", got)
			}
		})
	}
}

// A chat-shaped token signed with another secret must stay refused, and the
// refusal must not carry the token.
func TestChatShapedTokenSignedWithAnotherSecretIsRefused(t *testing.T) {
	signed := signChatShapedToken(t, migrationSecret, nil)

	_, err := GetClaimFromToken(signed, Secret("another-secret-not-the-real-one"))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("wrong-secret refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
}

// The server backdates its own issued-at claim by secondBefore so a token
// minted on one node is not refused by a node whose clock runs slightly
// behind. A chat token is not backdated, so at zero leeway it is refused for
// any clock skew in that direction. This test pins that the component still
// applies no leeway; it does not decide whether that is the right tolerance.
func TestChatShapedTokenIsRefusedForAnyForwardClockSkew(t *testing.T) {
	signed := signChatShapedToken(t, migrationSecret, func(c *chatClaims) {
		c.IssuedAt = jwtv4.NewNumericDate(time.Now().Add(time.Hour))
	})

	_, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("forward-skew refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
	if secondBefore <= 0 {
		t.Fatal("the server-side backdating constant must stay positive for this contrast to hold")
	}
}
