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
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/openimsdk/tools/errs"
)

// This file is the server-internal JWT component (KI-35). It replaces the
// published tools/tokenverify helpers for everything the server issues and
// verifies, on golang-jwt/jwt/v5, without changing the published tools module
// and without a workspace replace directive.
//
// What must not change with the library: the signing algorithm (HS256 with
// the shared secret), the claim names and their JSON keys, the time checks and
// the error codes callers branch on. What deliberately changes: a refusal no
// longer carries the raw token in its error detail.

const (
	// HoursOneDay is the unit of the token TTL: BuildClaims takes whole days,
	// exactly as the published baseline does.
	HoursOneDay = 24
	// secondBefore backdates the issued-at claim, so a token minted on one
	// node is not refused by a node whose clock runs slightly behind.
	secondBefore = 5
)

// Claims is the claim set the server issues and verifies. The field names and
// JSON keys are those of the published baseline, so a token issued before the
// migration stays readable and a token issued after it stays readable by the
// baseline.
type Claims struct {
	UserID     string
	PlatformID int // login platform
	jwt.RegisteredClaims
}

// BuildClaims builds the claim set of a token for userID on platformID that
// expires ttl days from now. It mirrors the published baseline field by field.
func BuildClaims(uid string, platformID int, ttl int64) Claims {
	now := time.Now()
	before := now.Add(-time.Second * time.Duration(secondBefore))
	return Claims{
		UserID:     uid,
		PlatformID: platformID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Duration(ttl*HoursOneDay) * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(before),
			ID:        uuid.New().String(),
		},
	}
}

// Secret returns the key function that verifies a token with the shared
// access secret.
func Secret(secret string) jwt.Keyfunc {
	return func(token *jwt.Token) (any, error) {
		return []byte(secret), nil
	}
}

// GetClaimFromToken parses and verifies a token and returns its claims.
//
// The parser options are the ones that keep v5 equivalent to the v4 baseline
// token by token: WithIssuedAt enables the issued-at check v4 always ran, and
// WithLeeway(0) keeps the clock-skew tolerance at zero. exp and nbf stay
// optional and no algorithm whitelist is applied, because requiring a claim or
// restricting the algorithm would invalidate tokens that exist today; both are
// policy changes, not migration details.
func GetClaimFromToken(tokensString string, secretFunc jwt.Keyfunc) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokensString, &Claims{}, secretFunc, jwt.WithIssuedAt(), jwt.WithLeeway(0))
	if err == nil {
		if claims, ok := token.Claims.(*Claims); ok && token.Valid {
			return claims, nil
		}
		return nil, errs.WrapMsg(errs.ErrTokenUnknown, "claims unknown")
	}
	return nil, errs.WrapMsg(mapParseError(tokensString, err), "jwt parse error")
}

// mapParseError maps a parse failure to the error code the published baseline
// produced for the same input, in the same priority order: malformed, then
// expired, then not-yet-valid, then token unknown. An issued-at failure has
// never had a code of its own and stays token unknown.
func mapParseError(tokensString string, err error) error {
	switch {
	case errors.Is(err, jwt.ErrTokenMalformed):
		if undecodableSignatureSegment(tokensString) {
			// v4 decoded the signature inside the signing method and reported
			// an invalid signature, which the baseline mapped to token
			// unknown. Keep that classification.
			return errs.NewCodeError(errs.TokenUnknownError, err.Error())
		}
		return errs.ErrTokenMalformed
	case errors.Is(err, jwt.ErrTokenExpired):
		return errs.ErrTokenExpired
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return errs.ErrTokenNotValidYet
	default:
		return errs.NewCodeError(errs.TokenUnknownError, err.Error())
	}
}

// undecodableSignatureSegment reports whether the signature segment is the
// only part of the token that cannot be decoded. v5 decodes that segment while
// parsing and calls the token malformed; v4 left it to the signing method,
// which reported an invalid signature. The earlier stages are re-checked here
// in the order both parsers use, because a token that fails one of them was
// malformed under v4 as well and must stay malformed.
func undecodableSignatureSegment(tokensString string) bool {
	parts, ok := splitThreeSegments(tokensString)
	if !ok {
		return false
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !json.Valid(header) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	_, err = base64.RawURLEncoding.DecodeString(parts[2])
	return err != nil
}

// splitThreeSegments splits a token into header, claims and signature. It
// returns false unless the token holds exactly two delimiters, which is the
// rule both parsers apply.
func splitThreeSegments(token string) ([3]string, bool) {
	var parts [3]string
	header, remain, ok := strings.Cut(token, ".")
	if !ok {
		return parts, false
	}
	parts[0] = header
	claims, remain, ok := strings.Cut(remain, ".")
	if !ok {
		return parts, false
	}
	parts[1] = claims
	signature, _, unexpected := strings.Cut(remain, ".")
	if unexpected {
		return parts, false
	}
	parts[2] = signature
	return parts, true
}
