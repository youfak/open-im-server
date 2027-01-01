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
	"encoding/base64"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	jwtv4 "github.com/golang-jwt/jwt/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/tokenverify"
)

// The tests in this file are the KI-35 compatibility regression. They pin the
// server-internal verification component against the published baseline
// (tools/tokenverify v0.0.50-alpha.126, golang-jwt/jwt/v4):
//
//   - a token issued before the migration keeps being accepted,
//   - a token issued after it keeps being accepted by the v4 baseline,
//   - every refusal keeps its error code, and
//   - no refusal carries the raw token.
//
// The v4 baseline is exercised through the real published package rather than
// a copy, so a drift in either direction fails here.

const (
	migrationSecret = "authverify-ki35-migration-test-secret-not-a-real-credential"
	migrationUserID = "user-migration"
	migrationPlatID = 5
)

func v4Keyfunc(secret string) jwtv4.Keyfunc {
	return func(*jwtv4.Token) (any, error) { return []byte(secret), nil }
}

// migrationErrorCode returns the OpenIM error code of a coded error, 0 for a
// nil error and -1 for an error that carries no code. It never formats the
// error text.
func migrationErrorCode(err error) int {
	if err == nil {
		return 0
	}
	if codeErr, ok := errs.Unwrap(err).(errs.CodeError); ok {
		return codeErr.Code()
	}
	return -1
}

func signV5(t *testing.T, claims Claims, method jwt.SigningMethod, secret string) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(method, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign v5 token: %v", err)
	}
	return signed
}

func signV4Baseline(t *testing.T, userID string, platformID int, ttlDays int64, secret string) string {
	t.Helper()
	claims := tokenverify.BuildClaims(userID, platformID, ttlDays)
	signed, err := jwtv4.NewWithClaims(jwtv4.SigningMethodHS256, claims).SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("sign v4 baseline token: %v", err)
	}
	return signed
}

func rawToken(headerJSON, claimsJSON, signature string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(headerJSON)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(claimsJSON)) + "." +
		signature
}

func TestBuildClaimsRoundTrip(t *testing.T) {
	claims := BuildClaims(migrationUserID, migrationPlatID, 7)
	signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)

	got, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if err != nil {
		t.Fatalf("a freshly issued token must be accepted, got refusal code %d", migrationErrorCode(err))
	}
	if got.UserID != migrationUserID || got.PlatformID != migrationPlatID {
		t.Fatalf("claims = (%s, %d), want (%s, %d)", got.UserID, got.PlatformID, migrationUserID, migrationPlatID)
	}
	if got.ID == "" || got.ID != claims.ID {
		t.Fatalf("token id = %q, want %q", got.ID, claims.ID)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(claims.ExpiresAt.Time) {
		t.Fatalf("exp = %v, want %v", got.ExpiresAt, claims.ExpiresAt)
	}
	if got.IssuedAt == nil || !got.IssuedAt.Equal(claims.IssuedAt.Time) {
		t.Fatalf("iat = %v, want %v", got.IssuedAt, claims.IssuedAt)
	}
	if delta := time.Since(got.IssuedAt.Time); delta < 2*time.Second || delta > time.Minute {
		t.Fatalf("iat is %v in the past, want about %ds", delta, secondBefore)
	}
}

func TestAcceptsTokenIssuedByV4Baseline(t *testing.T) {
	signed := signV4Baseline(t, migrationUserID, migrationPlatID, 7, migrationSecret)

	got, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if err != nil {
		t.Fatalf("a token issued before the migration must keep being accepted, got refusal code %d", migrationErrorCode(err))
	}
	if got.UserID != migrationUserID || got.PlatformID != migrationPlatID {
		t.Fatalf("claims = (%s, %d), want (%s, %d)", got.UserID, got.PlatformID, migrationUserID, migrationPlatID)
	}
	if got.ID == "" {
		t.Fatal("the token id must survive the migration: device binding is keyed on it")
	}
	if got.ExpiresAt == nil || got.IssuedAt == nil {
		t.Fatal("exp and iat must be readable from a token issued before the migration")
	}
}

func TestV4BaselineAcceptsTokenIssuedAfterTheMigration(t *testing.T) {
	claims := BuildClaims(migrationUserID, migrationPlatID, 7)
	signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)

	got, err := tokenverify.GetClaimFromToken(signed, v4Keyfunc(migrationSecret))
	if err != nil {
		t.Fatalf("the v4 baseline must keep accepting a token issued after the migration, got refusal code %d", migrationErrorCode(err))
	}
	if got.UserID != migrationUserID || got.PlatformID != migrationPlatID {
		t.Fatalf("claims = (%s, %d), want (%s, %d)", got.UserID, got.PlatformID, migrationUserID, migrationPlatID)
	}
	if got.ID != claims.ID {
		t.Fatalf("token id = %q, want %q", got.ID, claims.ID)
	}
}

func TestWireFormatIsUnchanged(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, 7), jwt.SigningMethodHS256, migrationSecret)
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		t.Fatalf("a token must keep three segments, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode claims: %v", err)
	}
	if decoded["UserID"] != migrationUserID {
		t.Fatalf("UserID claim = %v, want %q", decoded["UserID"], migrationUserID)
	}
	platform, ok := decoded["PlatformID"].(float64)
	if !ok || int(platform) != migrationPlatID {
		t.Fatalf("PlatformID claim = %v, want %d", decoded["PlatformID"], migrationPlatID)
	}
	for _, key := range []string{"exp", "iat"} {
		value, ok := decoded[key].(float64)
		if !ok {
			t.Fatalf("claim %s must stay a JSON number, got %T", key, decoded[key])
		}
		if value != math.Trunc(value) {
			t.Fatalf("claim %s = %v must stay a whole number of seconds", key, value)
		}
	}
	if _, ok := decoded["jti"].(string); !ok {
		t.Fatalf("jti claim = %v, want a string", decoded["jti"])
	}
}

func TestExpiredTokenIsRefused(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, -1), jwt.SigningMethodHS256, migrationSecret)

	_, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenExpiredError {
		t.Fatalf("expired token refusal code = %d, want %d", got, errs.TokenExpiredError)
	}
}

func TestNotYetValidTokenIsRefused(t *testing.T) {
	claims := BuildClaims(migrationUserID, migrationPlatID, 7)
	claims.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour))
	signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)

	_, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenNotValidYetError {
		t.Fatalf("not-yet-valid token refusal code = %d, want %d", got, errs.TokenNotValidYetError)
	}
}

func TestTokenIssuedInTheFutureIsTokenUnknown(t *testing.T) {
	claims := BuildClaims(migrationUserID, migrationPlatID, 7)
	claims.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)

	_, err := GetClaimFromToken(signed, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("future-iat refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
	// The baseline never mapped an issued-at failure to a dedicated code.
	_, baseErr := tokenverify.GetClaimFromToken(signed, v4Keyfunc(migrationSecret))
	if got := migrationErrorCode(baseErr); got != errs.TokenUnknownError {
		t.Fatalf("v4 baseline future-iat refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
}

func TestMalformedTokenIsRefused(t *testing.T) {
	for _, raw := range []string{"", "not-a-jwt", "a.b", "a.b.c.d"} {
		_, err := GetClaimFromToken(raw, Secret(migrationSecret))
		if got := migrationErrorCode(err); got != errs.TokenMalformedError {
			t.Fatalf("malformed token %q refusal code = %d, want %d", raw, got, errs.TokenMalformedError)
		}
	}
}

func TestTokenSignedWithAnotherSecretIsTokenUnknown(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, 7), jwt.SigningMethodHS256, migrationSecret)

	_, err := GetClaimFromToken(signed, Secret("another-secret-not-the-real-one"))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("wrong-secret refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
}

// v4 leaves the signature segment undecoded until the signing method verifies
// it, so a signature segment that is not base64url was reported as an invalid
// signature (token unknown). v5 decodes it while parsing and reports a
// malformed token. Both refuse; the migration must not move the error code
// callers already branch on.
func TestUndecodableSignatureSegmentStaysTokenUnknown(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, 7), jwt.SigningMethodHS256, migrationSecret)
	parts := strings.Split(signed, ".")
	tampered := parts[0] + "." + parts[1] + ".!!!"

	_, err := GetClaimFromToken(tampered, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("undecodable signature refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
	_, baseErr := tokenverify.GetClaimFromToken(tampered, v4Keyfunc(migrationSecret))
	if got := migrationErrorCode(baseErr); got != errs.TokenUnknownError {
		t.Fatalf("v4 baseline undecodable signature refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
}

func TestUnavailableAlgorithmIsTokenUnknown(t *testing.T) {
	raw := rawToken(`{"alg":"HS999","typ":"JWT"}`, `{"UserID":"u","PlatformID":1,"exp":4102444800}`,
		base64.RawURLEncoding.EncodeToString([]byte("signature")))

	_, err := GetClaimFromToken(raw, Secret(migrationSecret))
	if got := migrationErrorCode(err); got != errs.TokenUnknownError {
		t.Fatalf("unavailable-alg refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
	_, baseErr := tokenverify.GetClaimFromToken(raw, v4Keyfunc(migrationSecret))
	if got := migrationErrorCode(baseErr); got != errs.TokenUnknownError {
		t.Fatalf("v4 baseline unavailable-alg refusal code = %d, want %d", got, errs.TokenUnknownError)
	}
}

// The "none" algorithm and a header without an algorithm must never produce
// an accepted token, whichever library version parses them.
func TestNoneAndMissingAlgorithmAreRefused(t *testing.T) {
	payload := `{"UserID":"u","PlatformID":1,"exp":4102444800}`
	for name, raw := range map[string]string{
		"none algorithm":    rawToken(`{"alg":"none","typ":"JWT"}`, payload, ""),
		"missing algorithm": rawToken(`{"typ":"JWT"}`, payload, ""),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := GetClaimFromToken(raw, Secret(migrationSecret))
			if got := migrationErrorCode(err); got != errs.TokenUnknownError {
				t.Fatalf("%s refusal code = %d, want %d", name, got, errs.TokenUnknownError)
			}
			_, baseErr := tokenverify.GetClaimFromToken(raw, v4Keyfunc(migrationSecret))
			if got := migrationErrorCode(baseErr); got != errs.TokenUnknownError {
				t.Fatalf("v4 baseline %s refusal code = %d, want %d", name, got, errs.TokenUnknownError)
			}
		})
	}
}

func TestOptionalTimeClaimsStayOptional(t *testing.T) {
	t.Run("without exp", func(t *testing.T) {
		claims := BuildClaims(migrationUserID, migrationPlatID, 7)
		claims.ExpiresAt = nil
		signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)
		if _, err := GetClaimFromToken(signed, Secret(migrationSecret)); err != nil {
			t.Fatalf("a token without exp must keep being accepted, got refusal code %d", migrationErrorCode(err))
		}
	})
	t.Run("without iat", func(t *testing.T) {
		claims := BuildClaims(migrationUserID, migrationPlatID, 7)
		claims.IssuedAt = nil
		signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)
		if _, err := GetClaimFromToken(signed, Secret(migrationSecret)); err != nil {
			t.Fatalf("a token without iat must keep being accepted, got refusal code %d", migrationErrorCode(err))
		}
	})
}

// The baseline applies no algorithm whitelist, so a token signed with another
// HMAC variant of the same secret is accepted. Adding a whitelist would
// invalidate existing tokens and is a policy change, not a migration detail.
func TestNoAlgorithmWhitelistIsApplied(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, 7), jwt.SigningMethodHS384, migrationSecret)

	if _, err := GetClaimFromToken(signed, Secret(migrationSecret)); err != nil {
		t.Fatalf("no algorithm whitelist may be introduced by the migration, got refusal code %d", migrationErrorCode(err))
	}
}

func TestRefusalNeverCarriesTheToken(t *testing.T) {
	signed := signV5(t, BuildClaims(migrationUserID, migrationPlatID, 7), jwt.SigningMethodHS256, migrationSecret)
	parts := strings.Split(signed, ".")
	tampered := parts[0] + "." + parts[1] + ".!!!"

	expired := signV5(t, BuildClaims(migrationUserID, migrationPlatID, -1), jwt.SigningMethodHS256, migrationSecret)
	fourSegments := signed + ".extra"

	for name, err := range map[string]error{
		"wrong secret":          mustFail(GetClaimFromToken(signed, Secret("another-secret-not-the-real-one"))),
		"undecodable signature": mustFail(GetClaimFromToken(tampered, Secret(migrationSecret))),
		"expired":               mustFail(GetClaimFromToken(expired, Secret(migrationSecret))),
		"malformed":             mustFail(GetClaimFromToken(fourSegments, Secret(migrationSecret))),
	} {
		if err == nil {
			t.Fatalf("%s: the token was accepted, want a refusal", name)
		}
		for _, raw := range []string{signed, tampered, expired, fourSegments} {
			if strings.Contains(err.Error(), raw) {
				t.Fatalf("%s: the refusal carries the raw token", name)
			}
		}
	}
}

func mustFail(_ *Claims, err error) error { return err }

// The time checks must not be weakened by the migration: for every case the
// new component and the v4 baseline must agree on the refusal code.
func TestTimeValidationMatchesTheV4Baseline(t *testing.T) {
	cases := []struct {
		name    string
		refused bool
		mutate  func(*Claims)
	}{
		{"expired two seconds ago", true, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-2 * time.Second)) }},
		{"expires in one hour", false, func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
		{"not before two seconds ago", false, func(c *Claims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(-2 * time.Second)) }},
		{"not before in one hour", true, func(c *Claims) { c.NotBefore = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
		{"issued two seconds ago", false, func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(-2 * time.Second)) }},
		{"issued in one hour", true, func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := BuildClaims(migrationUserID, migrationPlatID, 7)
			tc.mutate(&claims)
			signed := signV5(t, claims, jwt.SigningMethodHS256, migrationSecret)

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
