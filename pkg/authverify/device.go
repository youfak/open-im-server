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
	"context"

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
)

// DeviceAccessChecker reports whether a device may still act for an account.
//
// It is declared here, on the consumer side, so the auth domain does not have
// to depend on the E2EE RPC package. The implementation must come from the
// device store.
type DeviceAccessChecker interface {
	// CheckDeviceAccess returns nil only when the device exists, belongs to the
	// account and is not in a terminal state.
	CheckDeviceAccess(ctx context.Context, userID, deviceID string) error
}

// CheckDeviceAccess is the single gate every device-scoped operation goes
// through.
//
// An administrator is deliberately NOT an exception here. AGENTS.md section 11
// forbids an ordinary administrator from issuing a trusted device authorization
// on behalf of a user, and a device check that an administrator could bypass
// would make that rule unenforceable.
func CheckDeviceAccess(ctx context.Context, checker DeviceAccessChecker, userID, deviceID string) error {
	if checker == nil {
		return servererrs.ErrNoPermission.WrapMsg("device access check is not available")
	}
	if userID == "" || deviceID == "" {
		return servererrs.ErrArgs.WrapMsg("userID and deviceID are required")
	}
	if err := checker.CheckDeviceAccess(ctx, userID, deviceID); err != nil {
		return servererrs.ErrNoPermission.WrapMsg("device is not allowed to act", "deviceID", deviceID)
	}
	return nil
}
