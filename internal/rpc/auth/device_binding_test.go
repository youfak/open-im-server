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
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	pbauth "github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/tools/errs"
)

// These tests cover the issuing half of the AGENTS.md section 35 acceptance
// item "a revoked device must fail to reconnect with an unexpired token".
// verifyDeviceForToken is the single place a device-bound token is granted, so
// it must refuse every device that may no longer act and every proof that is
// not a fresh signature by the stored device signing key.
//
// The device state comes from the in-memory e2eestore implementation, which
// enforces the same rules as the Mongo one (see internal/e2eestore).

const (
	bindingTestTenantID = "tenant-auth-binding-test"
	bindingTestUserID   = "user-1"
	bindingTestDeviceID = "device-1"
	bindingTestPlatform = int32(2)
)

func newBindingTestKey(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	seedBytes := make([]byte, ed25519.SeedSize)
	for i := range seedBytes {
		seedBytes[i] = seed + byte(i)
	}
	return ed25519.NewKeyFromSeed(seedBytes)
}

func bindingTestPublicKey(key ed25519.PrivateKey) []byte {
	return key.Public().(ed25519.PublicKey)
}

func newBindingTestServer(store e2eestore.Store) *authServer {
	return &authServer{
		config:      &Config{Share: config.Share{TenantID: bindingTestTenantID}},
		deviceStore: store,
	}
}

func newBindingTestDevice(deviceID string, state e2eestore.TrustState, key ed25519.PrivateKey, keyVersion int64) *e2eestore.Device {
	return &e2eestore.Device{
		UserID:           bindingTestUserID,
		DeviceID:         deviceID,
		Platform:         1,
		SigningPublicKey: bindingTestPublicKey(key),
		KeyVersion:       keyVersion,
		TrustState:       state,
		TrustVersion:     1,
	}
}

// bindingTestRequest builds a token request whose proof is a fresh Ed25519
// signature over the canonical CBOR token binding input.
func bindingTestRequest(t *testing.T, serverTenantID, deviceID string, key ed25519.PrivateKey, keyVersion int64, platformID int32, now int64) *pbauth.GetUserTokenReq {
	t.Helper()
	req := &pbauth.GetUserTokenReq{
		UserID:                      bindingTestUserID,
		PlatformID:                  platformID,
		DeviceID:                    deviceID,
		DeviceProofIssuedAt:         now,
		DeviceProofExpiresAt:        now + 60_000,
		DeviceKeyVersion:            keyVersion,
		DeviceSignatureInputVersion: e2eesig.SignatureInputVersion,
		OperationID:                 "op-token",
	}
	input, err := e2eesig.TokenBindingSigningInput(e2eesig.Header{
		TenantID:    serverTenantID,
		UserID:      bindingTestUserID,
		OperationID: req.OperationID,
		IssuedAt:    req.DeviceProofIssuedAt,
		ExpiresAt:   req.DeviceProofExpiresAt,
	}, deviceID, int64(platformID), keyVersion)
	if err != nil {
		t.Fatalf("build token binding input: %v", err)
	}
	req.DeviceProof = ed25519.Sign(key, input)
	return req
}

// requireBindingErrorCode asserts a refusal and its error code. It never prints
// the wrapped error text, so no credential material can reach the test log.
func requireBindingErrorCode(t *testing.T, err error, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatal("request was accepted, want a refusal")
	}
	codeErr, ok := errs.Unwrap(err).(errs.CodeError)
	if !ok {
		t.Fatalf("refusal is not a coded error, type %T", errs.Unwrap(err))
	}
	if codeErr.Code() != wantCode {
		t.Fatalf("refusal code = %d (%s), want %d", codeErr.Code(), codeErr.Msg(), wantCode)
	}
}

// TestVerifyDeviceForTokenAcceptsOnlyDevicesThatMayAct pins the trust-state
// gate: PENDING, SUSPENDED, REVOKED and EXPIRED devices may not obtain a token,
// while TRUSTED, ACTIVE and INACTIVE devices may.
func TestVerifyDeviceForTokenAcceptsOnlyDevicesThatMayAct(t *testing.T) {
	cases := []struct {
		name    string
		state   e2eestore.TrustState
		allowed bool
	}{
		{"trusted", e2eestore.TrustStateTrusted, true},
		{"active", e2eestore.TrustStateActive, true},
		{"inactive", e2eestore.TrustStateInactive, true},
		{"pending", e2eestore.TrustStatePending, false},
		{"suspended", e2eestore.TrustStateSuspended, false},
		{"revoked", e2eestore.TrustStateRevoked, false},
		{"expired", e2eestore.TrustStateExpired, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := e2eestore.NewMemory()
			key := newBindingTestKey(t, 1)
			if err := store.InsertDevice(context.Background(), newBindingTestDevice(bindingTestDeviceID, tc.state, key, 1)); err != nil {
				t.Fatalf("InsertDevice: %v", err)
			}
			req := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, key, 1, bindingTestPlatform, time.Now().UnixMilli())

			device, err := newBindingTestServer(store).verifyDeviceForToken(context.Background(), req)
			if !tc.allowed {
				requireBindingErrorCode(t, err, servererrs.NoPermissionError)
				if device != nil {
					t.Fatal("a refused token request must not return a device")
				}
				return
			}
			if err != nil {
				t.Fatalf("verifyDeviceForToken refused a device that may act (code %d)", mustBindingCode(err))
			}
			if device == nil || device.DeviceID != bindingTestDeviceID {
				t.Fatalf("returned device = %+v, want %s", device, bindingTestDeviceID)
			}
		})
	}
}

func mustBindingCode(err error) int {
	if codeErr, ok := errs.Unwrap(err).(errs.CodeError); ok {
		return codeErr.Code()
	}
	return -1
}

func TestVerifyDeviceForTokenRefusesUnknownDeviceAndMissingStore(t *testing.T) {
	store := e2eestore.NewMemory()
	key := newBindingTestKey(t, 2)
	now := time.Now().UnixMilli()

	t.Run("unknown device", func(t *testing.T) {
		req := bindingTestRequest(t, bindingTestTenantID, "device-not-registered", key, 1, bindingTestPlatform, now)
		_, err := newBindingTestServer(store).verifyDeviceForToken(context.Background(), req)
		requireBindingErrorCode(t, err, servererrs.NoPermissionError)
	})

	t.Run("no device store", func(t *testing.T) {
		req := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, key, 1, bindingTestPlatform, now)
		_, err := newBindingTestServer(nil).verifyDeviceForToken(context.Background(), req)
		requireBindingErrorCode(t, err, servererrs.NoPermissionError)
	})
}

// TestVerifyDeviceForTokenRefusesForgedOrStaleProof pins that only a fresh
// signature by the stored device signing key, bound to this tenant, account,
// device, platform, key version and operation, is accepted.
func TestVerifyDeviceForTokenRefusesForgedOrStaleProof(t *testing.T) {
	store := e2eestore.NewMemory()
	registeredKey := newBindingTestKey(t, 3)
	impostorKey := newBindingTestKey(t, 4)
	now := time.Now().UnixMilli()
	if err := store.InsertDevice(context.Background(), newBindingTestDevice(bindingTestDeviceID, e2eestore.TrustStateTrusted, registeredKey, 1)); err != nil {
		t.Fatalf("InsertDevice: %v", err)
	}
	server := newBindingTestServer(store)

	cases := []struct {
		name     string
		mutate   func(*pbauth.GetUserTokenReq)
		wantCode int
	}{
		{
			name:     "missing proof",
			mutate:   func(r *pbauth.GetUserTokenReq) { r.DeviceProof = nil },
			wantCode: servererrs.NoPermissionError,
		},
		{
			name:     "flipped signature bit",
			mutate:   func(r *pbauth.GetUserTokenReq) { r.DeviceProof[0] ^= 0x01 },
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "signed by another key",
			mutate: func(r *pbauth.GetUserTokenReq) {
				forged := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, impostorKey, 1, bindingTestPlatform, now)
				r.DeviceProof = forged.DeviceProof
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name:     "replayed into another operation",
			mutate:   func(r *pbauth.GetUserTokenReq) { r.OperationID = "op-other" },
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "signed for another tenant",
			mutate: func(r *pbauth.GetUserTokenReq) {
				other := bindingTestRequest(t, "tenant-other", bindingTestDeviceID, registeredKey, 1, bindingTestPlatform, now)
				r.DeviceProof = other.DeviceProof
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "signed for another platform",
			mutate: func(r *pbauth.GetUserTokenReq) {
				other := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, registeredKey, 1, bindingTestPlatform+1, now)
				r.DeviceProof = other.DeviceProof
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "expired proof window",
			mutate: func(r *pbauth.GetUserTokenReq) {
				expired := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, registeredKey, 1, bindingTestPlatform, now-120_000)
				r.DeviceProof = expired.DeviceProof
				r.DeviceProofIssuedAt = expired.DeviceProofIssuedAt
				r.DeviceProofExpiresAt = expired.DeviceProofExpiresAt
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "proof issued too far in the future",
			mutate: func(r *pbauth.GetUserTokenReq) {
				future := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, registeredKey, 1, bindingTestPlatform, now+600_000)
				r.DeviceProof = future.DeviceProof
				r.DeviceProofIssuedAt = future.DeviceProofIssuedAt
				r.DeviceProofExpiresAt = future.DeviceProofExpiresAt
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name:     "key version mismatch",
			mutate:   func(r *pbauth.GetUserTokenReq) { r.DeviceKeyVersion = 2 },
			wantCode: servererrs.ArgsError,
		},
		{
			name:     "unsupported signature input version",
			mutate:   func(r *pbauth.GetUserTokenReq) { r.DeviceSignatureInputVersion = "openim.device.sig.v0" },
			wantCode: servererrs.ArgsError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := bindingTestRequest(t, bindingTestTenantID, bindingTestDeviceID, registeredKey, 1, bindingTestPlatform, now)
			tc.mutate(req)
			device, err := server.verifyDeviceForToken(context.Background(), req)
			requireBindingErrorCode(t, err, tc.wantCode)
			if device != nil {
				t.Fatal("a refused token request must not return a device")
			}
		})
	}
}
