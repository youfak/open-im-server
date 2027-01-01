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

package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
)

// The tests in this file cover the two claim sets that the token verifier
// accepts but the auth RPC cannot serve safely:
//
//   - a token without exp, which ParseToken used to dereference, and
//   - a token without a token id, which is the key of the device binding.
//
// Neither shape is produced by any issuer in this workspace: every issuance
// path writes exp and a token id. They are reachable only through a token that
// some other issuer signed with the shared secret and that found its way into
// the token map. The guards keep that token from crashing the RPC or from
// borrowing another token's device binding.

// seedTokenState puts a token into the token map the way the auth database
// holds it, so ParseToken finds it and reaches the code under test.
func seedTokenState(t *testing.T, env *authChainEnv, token string) {
	t.Helper()
	err := env.db.SetTokenMapByUidPid(context.Background(), chainUserID, int(constant.AndroidPlatformID),
		map[string]int{token: constant.NormalToken})
	if err != nil {
		t.Fatalf("seed the token map: %v", err)
	}
}

// A token without exp must be refused, not dereferenced. Before the guard the
// response construction read claims.ExpiresAt unconditionally, so this input
// panicked inside the RPC.
func TestParseTokenRefusesATokenWithoutExpiry(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())

	claims := authverify.BuildClaims(chainUserID, int(constant.AndroidPlatformID), 7)
	claims.ExpiresAt = nil
	token := env.signClaims(claims)
	seedTokenState(t, env, token)

	// The verifier still accepts this token: requiring exp is a policy
	// decision recorded in DEC-92 section 6.3, not a migration detail.
	if _, err := authverify.GetClaimFromToken(token, authverify.Secret(chainSecret)); err != nil {
		t.Fatalf("precondition failed: the verifier must accept a token without exp (code %d)", chainErrorCode(err))
	}

	_, err := env.parseToken(token)
	requireChainErrorCode(t, err, servererrs.TokenUnknownError, "ParseToken of a token without exp")
}

// A binding stored under the empty token id must never be returned for a token
// that carries none, even though the key matches exactly.
func TestParseTokenNeverResolvesABindingWithoutATokenID(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-guard", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)

	if err := env.store.BindToken(context.Background(), &e2eestore.TokenBinding{
		UserID:     chainUserID,
		PlatformID: constant.AndroidPlatformID,
		TokenID:    "",
		Token:      "a token that is not the one under test",
		DeviceID:   dev.deviceID,
		BoundAt:    time.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("seed a binding under the empty token id: %v", err)
	}

	claims := authverify.BuildClaims(chainUserID, int(constant.AndroidPlatformID), 7)
	claims.ID = ""
	token := env.signClaims(claims)
	seedTokenState(t, env, token)

	resp, err := env.parseToken(token)
	if err != nil {
		t.Fatalf("ParseToken refused a token without a token id (code %d)", chainErrorCode(err))
	}
	if resp.DeviceBound {
		t.Fatal("a token without a token id must never be reported as device bound")
	}
	if resp.DeviceID != "" {
		t.Fatalf("a token without a token id reported deviceID=%s, want empty", resp.DeviceID)
	}
}

// Issuance must refuse to write a binding for a token that carries no token id,
// because that binding would be shared by every other such token of the same
// user and platform.
func TestGetUserTokenRefusesToBindATokenWithoutATokenID(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-nobind", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)

	env.db.issueOverride = func(userID string, platformID int) authverify.Claims {
		claims := authverify.BuildClaims(userID, platformID, 7)
		claims.ID = ""
		return claims
	}

	_, err := env.getUserTokenRaw(env.signedTokenRequest(dev, constant.AndroidPlatformID))
	requireChainErrorCode(t, err, servererrs.TokenUnknownError, "GetUserToken of a token without a token id")

	if _, lookupErr := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, ""); !errors.Is(lookupErr, e2eestore.ErrNotFound) {
		t.Fatalf("no binding may be written under the empty token id, got %v", lookupErr)
	}
}
