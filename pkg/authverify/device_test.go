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
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/mcontext"
)

// These tests cover the single device access gate of AGENTS.md section 11 and
// the section 35 acceptance item "a revoked device fails to reconnect": every
// device-scoped operation must pass through CheckDeviceAccess, and no caller
// context may turn a refusal into a success.

type stubDeviceAccessChecker struct {
	calls    int
	userID   string
	deviceID string
	err      error
}

func (s *stubDeviceAccessChecker) CheckDeviceAccess(_ context.Context, userID, deviceID string) error {
	s.calls++
	s.userID = userID
	s.deviceID = deviceID
	return s.err
}

func requireAuthverifyCode(t *testing.T, err error, wantCode int) {
	t.Helper()
	if err == nil {
		t.Fatal("the check returned nil, want a refusal")
	}
	codeErr, ok := errs.Unwrap(err).(errs.CodeError)
	if !ok {
		t.Fatalf("refusal is not a coded error, type %T", errs.Unwrap(err))
	}
	if codeErr.Code() != wantCode {
		t.Fatalf("refusal code = %d (%s), want %d", codeErr.Code(), codeErr.Msg(), wantCode)
	}
}

func TestCheckDeviceAccessForwardsToTheStoreChecker(t *testing.T) {
	checker := &stubDeviceAccessChecker{}
	if err := CheckDeviceAccess(context.Background(), checker, "user-1", "device-1"); err != nil {
		t.Fatalf("a granting checker must allow the access: %v", err)
	}
	if checker.calls != 1 {
		t.Fatalf("checker calls = %d, want 1", checker.calls)
	}
	if checker.userID != "user-1" || checker.deviceID != "device-1" {
		t.Fatalf("checker received (%s, %s), want (user-1, device-1)", checker.userID, checker.deviceID)
	}
}

func TestCheckDeviceAccessFailsClosed(t *testing.T) {
	t.Run("missing checker", func(t *testing.T) {
		requireAuthverifyCode(t, CheckDeviceAccess(context.Background(), nil, "user-1", "device-1"), servererrs.NoPermissionError)
	})

	t.Run("missing userID", func(t *testing.T) {
		checker := &stubDeviceAccessChecker{}
		requireAuthverifyCode(t, CheckDeviceAccess(context.Background(), checker, "", "device-1"), servererrs.ArgsError)
		if checker.calls != 0 {
			t.Fatalf("the store checker must not be called for an invalid request, got %d calls", checker.calls)
		}
	})

	t.Run("missing deviceID", func(t *testing.T) {
		checker := &stubDeviceAccessChecker{}
		requireAuthverifyCode(t, CheckDeviceAccess(context.Background(), checker, "user-1", ""), servererrs.ArgsError)
		if checker.calls != 0 {
			t.Fatalf("the store checker must not be called for an invalid request, got %d calls", checker.calls)
		}
	})

	t.Run("refused by the store", func(t *testing.T) {
		checker := &stubDeviceAccessChecker{err: errors.New("device is REVOKED")}
		requireAuthverifyCode(t, CheckDeviceAccess(context.Background(), checker, "user-1", "device-1"), servererrs.NoPermissionError)
		if checker.calls != 1 {
			t.Fatalf("checker calls = %d, want 1", checker.calls)
		}
	})

	t.Run("an administrator is not an exception", func(t *testing.T) {
		checker := &stubDeviceAccessChecker{err: errors.New("device is REVOKED")}
		ctx := mcontext.WithOpUserIDContext(context.Background(), "admin-1")
		ctx = WithIMAdminUserIDs(ctx, []string{"admin-1"})
		ctx = WithTempAdmin(ctx)
		if !IsAdmin(ctx) {
			t.Fatal("precondition: the context must carry administrator status")
		}
		requireAuthverifyCode(t, CheckDeviceAccess(ctx, checker, "user-1", "device-1"), servererrs.NoPermissionError)
		if checker.calls != 1 {
			t.Fatalf("checker calls = %d, want 1", checker.calls)
		}
	})
}

// TestUnknownAdminContextIsNotAdmin guards the premise the previous test relies
// on: an ordinary authenticated account does not carry administrator status.
func TestUnknownAdminContextIsNotAdmin(t *testing.T) {
	ctx := mcontext.WithOpUserIDContext(context.Background(), "user-1")
	if IsAdmin(ctx) {
		t.Fatal("an ordinary account must not be an administrator")
	}
	if GetIMAdminUserIDs(ctx) != nil {
		t.Fatal("no administrator list may be present by default")
	}
}
