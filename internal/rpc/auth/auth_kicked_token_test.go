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
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
)

// TestKickedTokenOfRevokedDeviceIsRejectedByTokenMapNotByBinding pins the
// invariant that closes the revocation loop: once the kick succeeded and the
// binding is gone, the token must never fall back to a legacy unbound token
// that ParseToken would accept with deviceBound=false. With the device revoked
// and its binding removed the device gate has nothing left to resolve, so a
// refusal can only come from the auth token map check.
func TestKickedTokenOfRevokedDeviceIsRejectedByTokenMapNotByBinding(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	victim := newChainDevice(chainUserID, "device-victim", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(owner)
	env.registerTrusted(owner, victim)

	victimToken := env.getUserToken(victim, constant.AndroidPlatformID)
	claims := env.tokenClaims(victimToken)
	if before := env.mustParse(victimToken); !before.DeviceBound || before.DeviceID != victim.deviceID {
		t.Fatalf("precondition failed: token binding = (deviceBound=%v, deviceID=%s)", before.DeviceBound, before.DeviceID)
	}
	if !claims.ExpiresAt.Time.After(time.Now()) {
		t.Fatal("precondition failed: the token must still be unexpired")
	}

	if _, err := env.revoke(owner, victim.deviceID, true, "lost"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}

	// The kick succeeded, the device is terminal and the binding is gone.
	device, err := env.store.GetDevice(context.Background(), chainUserID, victim.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked || !device.TrustState.IsTerminal() {
		t.Fatalf("device state = %v, want terminal REVOKED", device.TrustState)
	}
	if _, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("the binding of the successfully kicked token must be gone, got %v", err)
	}
	if state, ok := env.db.tokenState(chainUserID, int(constant.AndroidPlatformID), victimToken); !ok || state != constant.KickedToken {
		t.Fatalf("token map state = (%d, %v), want (KickedToken, true)", state, ok)
	}

	// The token is still an unexpired JWT, so only the token map can refuse
	// it: the device gate is not reached, and no binding exists that could
	// classify it as device-bound. The refusal must be the token-map error,
	// never a success with deviceBound=false.
	resp, err := env.parseToken(victimToken)
	if err == nil {
		t.Fatalf("a kicked token must never be accepted, got deviceBound=%v deviceID=%q", resp.DeviceBound, resp.DeviceID)
	}
	requireChainErrorCode(t, err, servererrs.TokenKickedError, "ParseToken of a kicked token whose binding is gone")
	if code := chainErrorCode(err); code == servererrs.NoPermissionError {
		t.Fatal("the refusal must come from the token map check, not from the device binding gate")
	}
}
