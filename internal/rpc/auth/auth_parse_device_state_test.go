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
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
)

// TestParseTokenRefusesBoundTokenOfADeviceThatMayNotAct extends the device
// state gate past the terminal states: PENDING and SUSPENDED are not terminal,
// but a device in those states may not act, so a token bound to it must be
// refused as well. INACTIVE is the reverse control: an ordinary sign-out
// leaves the device able to act again, so its bound token stays accepted.
func TestParseTokenRefusesBoundTokenOfADeviceThatMayNotAct(t *testing.T) {
	cases := []struct {
		name    string
		state   e2eestore.TrustState
		allowed bool
	}{
		{"suspended", e2eestore.TrustStateSuspended, false},
		{"pending", e2eestore.TrustStatePending, false},
		{"inactive", e2eestore.TrustStateInactive, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newAuthChainEnv(t, e2eestore.NewMemory())
			owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
			target := newChainDevice(chainUserID, "device-target", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
			env.registerFirst(owner)
			env.registerTrusted(owner, target)

			targetToken := env.getUserToken(target, constant.AndroidPlatformID)
			claims := env.tokenClaims(targetToken)
			if before := env.mustParse(targetToken); !before.DeviceBound || before.DeviceID != target.deviceID {
				t.Fatalf("precondition failed: token binding = (deviceBound=%v, deviceID=%s)", before.DeviceBound, before.DeviceID)
			}

			// Move the stored device into the state without touching the
			// token binding or the token state, which is what isolates the
			// device-state gate.
			device, err := env.store.GetDevice(context.Background(), chainUserID, target.deviceID)
			if err != nil {
				t.Fatalf("GetDevice: %v", err)
			}
			device.TrustState = tc.state
			device.TrustVersion++
			device.TrustChangedAt = time.Now().UnixMilli()
			device.TrustReason = "test non-terminal transition"
			if err := env.store.UpdateDevice(context.Background(), device); err != nil {
				t.Fatalf("UpdateDevice to %v: %v", tc.state, err)
			}

			boundDevice, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID)
			if err != nil || boundDevice != target.deviceID {
				t.Fatalf("precondition failed: the binding must still be present, got (%s, %v)", boundDevice, err)
			}
			if state, ok := env.db.tokenState(chainUserID, int(constant.AndroidPlatformID), targetToken); !ok || state != constant.NormalToken {
				t.Fatalf("precondition failed: token state = (%d, %v), want (NormalToken, true)", state, ok)
			}
			if !claims.ExpiresAt.Time.After(time.Now()) {
				t.Fatal("precondition failed: the token must still be unexpired")
			}

			resp, err := env.parseToken(targetToken)
			if !tc.allowed {
				requireChainErrorCode(t, err, servererrs.NoPermissionError, "ParseToken of a device that may not act")
				return
			}
			if err != nil {
				t.Fatalf("ParseToken refused an inactive device token (code %d)", chainErrorCode(err))
			}
			if !resp.DeviceBound || resp.DeviceID != target.deviceID {
				t.Fatalf("ParseToken binding = (deviceBound=%v, deviceID=%s), want (true, %s)", resp.DeviceBound, resp.DeviceID, target.deviceID)
			}
		})
	}
}
