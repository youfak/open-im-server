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

package e2ee

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// TestDeviceLimitIsSurfacedWithoutEvictingATrustedDevice pins that a reached
// device limit is reported to the caller instead of being resolved by evicting
// a trusted device, that nothing is stored, and that the limit counts the
// devices that are not terminal.
func TestDeviceLimitIsSurfacedWithoutEvictingATrustedDevice(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxDevices = 2 })
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	third := newTestDevice(t, "user-1", "device-3", 3)

	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if pending.Challenge == nil {
		t.Fatal("the second device must receive an authorization challenge")
	}
	if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize the second device: %v", err)
	}
	firstBefore := acceptDeviceState(t, env, "user-1", first.deviceID)
	secondBefore := acceptDeviceState(t, env, "user-1", second.deviceID)

	resp := env.register(t, third, "op-4")
	if !resp.DeviceLimitReached {
		t.Fatalf("the third device must be refused with a surfaced limit: %+v", resp)
	}
	if resp.Device != nil {
		t.Fatal("a refused registration must not report a device")
	}
	if resp.Challenge != nil {
		t.Fatal("a refused registration must not issue an authorization challenge")
	}
	if resp.Policy == nil || resp.Policy.MaxDevices != 2 {
		t.Fatalf("the refusal must carry the policy it applied: %+v", resp.Policy)
	}
	if count, err := env.store.CountDevices(context.Background(), "user-1"); err != nil || count != 2 {
		t.Fatalf("device count = %d (err %v), want 2", count, err)
	}
	if _, err := env.store.GetDevice(context.Background(), "user-1", third.deviceID); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("a device refused by the limit must not be stored, got %v", err)
	}
	firstAfter := acceptDeviceState(t, env, "user-1", first.deviceID)
	secondAfter := acceptDeviceState(t, env, "user-1", second.deviceID)
	if firstAfter.TrustState != e2eestore.TrustStateTrusted || firstAfter.TrustVersion != firstBefore.TrustVersion {
		t.Fatalf("the first device must be untouched by a refused registration: %+v", firstAfter)
	}
	if secondAfter.TrustState != e2eestore.TrustStateTrusted || secondAfter.TrustVersion != secondBefore.TrustVersion {
		t.Fatalf("the second device must not be evicted by a refused registration: %+v", secondAfter)
	}

	// The limit counts the devices that are not terminal: a trust revocation
	// frees a slot again and the refused device is admitted.
	if _, err := env.revoke(t, first, second.deviceID, "lost", true, "op-5"); err != nil {
		t.Fatalf("revoke the second device: %v", err)
	}
	if count, err := env.store.CountDevices(context.Background(), "user-1"); err != nil || count != 1 {
		t.Fatalf("device count after a trust revocation = %d (err %v), want 1", count, err)
	}
	admitted := env.register(t, third, "op-6")
	if admitted.DeviceLimitReached || admitted.Device == nil || admitted.Challenge == nil {
		t.Fatalf("a device must be admitted once the account is below the limit: %+v", admitted)
	}
}

// TestTemporaryGuestMayNeitherAuthorizeNorRevoke pins that a temporary guest
// never approves another device and never revokes one, and that neither attempt
// changes anything.
func TestTemporaryGuestMayNeitherAuthorizeNorRevoke(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if pending.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}

	// This build has no guest issuance surface, so the guest trust level is
	// written into the store directly, as a future issuance path would.
	guest := acceptDeviceState(t, env, "user-1", first.deviceID)
	guest.TrustLevel = int32(pbdevice.DeviceTrustLevel_DEVICE_TRUST_LEVEL_TEMPORARY_GUEST)
	if err := env.store.UpdateDevice(context.Background(), guest); err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}

	resp, err := env.authorize(t, first, pending.Challenge, "op-3")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if resp.Result == nil || resp.Result.Approved {
		t.Fatalf("a temporary guest must never authorize a device: %+v", resp.Result)
	}
	if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE {
		t.Fatalf("outcome = %v, want NOT_AUTHORIZED_TO_APPROVE", resp.Result.Outcome)
	}
	if resp.Result.Reason != "the authorizing device may not authorize other devices" {
		t.Fatalf("reason = %q, want %q", resp.Result.Reason,
			"the authorizing device may not authorize other devices")
	}
	if stored, err := env.store.GetChallenge(context.Background(), pending.Challenge.ChallengeID); err != nil || stored.Consumed {
		t.Fatalf("a guest attempt must not consume the challenge (err %v)", err)
	}
	if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
		t.Fatalf("trust state = %v, want PENDING", device.TrustState)
	}

	_, err = env.revoke(t, first, second.deviceID, "lost", true, "op-4")
	acceptRequireCode(t, "a revocation by a temporary guest", err, errs.ErrNoPermission,
		"the revoking device may not revoke")
	if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
		t.Fatalf("trust state after a refused revocation = %v, want PENDING", device.TrustState)
	}
}

// TestAuthorizeRefusesAnAuthorizingDeviceThatDoesNotBelongToTheAccount pins
// that an authorization naming a device the account does not have is rejected,
// not treated as a server fault.
func TestAuthorizeRefusesAnAuthorizingDeviceThatDoesNotBelongToTheAccount(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if pending.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}

	stranger := newTestDevice(t, "user-1", "device-9", 9)
	resp, err := env.authorize(t, stranger, pending.Challenge, "op-3")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if resp.Result == nil || resp.Result.Approved {
		t.Fatalf("an unregistered authorizing device must never authorize anything: %+v", resp.Result)
	}
	if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE {
		t.Fatalf("outcome = %v, want NOT_AUTHORIZED_TO_APPROVE", resp.Result.Outcome)
	}
	if resp.Result.Reason != "the authorizing device does not belong to this account" {
		t.Fatalf("reason = %q, want %q", resp.Result.Reason,
			"the authorizing device does not belong to this account")
	}
	if stored, err := env.store.GetChallenge(context.Background(), pending.Challenge.ChallengeID); err != nil || stored.Consumed {
		t.Fatalf("the refusal must not consume the challenge (err %v)", err)
	}
	if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
		t.Fatalf("trust state = %v, want PENDING", device.TrustState)
	}
}

// TestAuthorizeRefusesATargetThatIsNoLongerAwaitingAuthorization pins that only
// a pending target can be authorized. The single-use challenge is consumed
// before the target state is inspected, so the same scan cannot be replayed
// into an approval afterwards either.
func TestAuthorizeRefusesATargetThatIsNoLongerAwaitingAuthorization(t *testing.T) {
	cases := []struct {
		name  string
		state e2eestore.TrustState
	}{
		{name: "the target is inactive", state: e2eestore.TrustStateInactive},
		{name: "the target is revoked", state: e2eestore.TrustStateRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			first := newTestDevice(t, "user-1", "device-1", 1)
			second := newTestDevice(t, "user-1", "device-2", 2)
			env.register(t, first, "op-1")
			pending := env.register(t, second, "op-2")
			if pending.Challenge == nil {
				t.Fatal("a later device must receive an authorization challenge")
			}

			target := acceptDeviceState(t, env, "user-1", second.deviceID)
			target.TrustState = tc.state
			if err := env.store.UpdateDevice(context.Background(), target); err != nil {
				t.Fatalf("UpdateDevice: %v", err)
			}

			resp, err := env.authorize(t, first, pending.Challenge, "op-3")
			if err != nil {
				t.Fatalf("AuthorizeDevice: %v", err)
			}
			if resp.Result == nil || resp.Result.Approved {
				t.Fatalf("a device that is not pending must never be authorized: %+v", resp.Result)
			}
			if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED {
				t.Fatalf("outcome = %v, want REJECTED", resp.Result.Outcome)
			}
			if resp.Result.Reason != "the device is not awaiting authorization" {
				t.Fatalf("reason = %q, want %q", resp.Result.Reason, "the device is not awaiting authorization")
			}
			if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != tc.state {
				t.Fatalf("the target state must not change, got %v, want %v", device.TrustState, tc.state)
			}

			replay, err := env.authorize(t, first, pending.Challenge, "op-4")
			if err != nil {
				t.Fatalf("replay: %v", err)
			}
			if replay.Result == nil || replay.Result.Approved {
				t.Fatalf("a replayed scan must never authorize the device: %+v", replay.Result)
			}
			if replay.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED {
				t.Fatalf("outcome = %v, want ALREADY_USED", replay.Result.Outcome)
			}
		})
	}
}

// TestRevokeRefusesARevokingDeviceThatDoesNotBelongToTheAccount pins that a
// revocation naming an unregistered device is refused and changes nothing.
func TestRevokeRefusesARevokingDeviceThatDoesNotBelongToTheAccount(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if pending.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}
	if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize the second device: %v", err)
	}

	stranger := newTestDevice(t, "user-1", "device-9", 9)
	_, err := env.revoke(t, stranger, second.deviceID, "lost", true, "op-4")
	acceptRequireCode(t, "a revocation by a device the account does not have", err, errs.ErrNoPermission,
		"the revoking device does not belong to this account")
	if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStateTrusted {
		t.Fatalf("trust state = %v, want TRUSTED", device.TrustState)
	}
}

// TestRevokeAllOtherDevicesKeepsOnlyTheCaller pins that a revocation of every
// other device spares the revoking device itself, revokes all the others and
// reports it.
func TestRevokeAllOtherDevicesKeepsOnlyTheCaller(t *testing.T) {
	env := newTestEnv(t)
	first, second, third := acceptThreeTrustedDevices(t, env)

	version, err := env.store.DirectoryVersion(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("DirectoryVersion: %v", err)
	}
	const reason = "every other device is lost"
	const opID = "op-revoke-all"
	input, err := e2eesig.RevokeSigningInput(env.header("user-1", opID),
		first.deviceID, second.deviceID, version, true, true, reason)
	if err != nil {
		t.Fatalf("build revocation input: %v", err)
	}

	resp, err := env.server.RevokeDevice(ctxFor("user-1"), &pbdevice.RevokeDeviceReq{
		DeviceID:                 second.deviceID,
		Reason:                   reason,
		RevokeAllOtherDevices:    true,
		OperationID:              opID,
		RevocationSignature:      ed25519.Sign(first.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: version,
		RevokesTrust:             true,
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
		AuthorizingDeviceID:      first.deviceID,
	})
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if resp.Notice == nil {
		t.Fatal("a revocation must return a notice")
	}
	if !resp.Notice.RevokeAllOtherDevices {
		t.Fatalf("the notice must report that every other device was revoked: %+v", resp.Notice)
	}
	if resp.Notice.RevokedByDeviceID != first.deviceID {
		t.Fatalf("revokedBy = %q, want %q", resp.Notice.RevokedByDeviceID, first.deviceID)
	}
	if resp.Notice.DirectoryVersion <= version {
		t.Fatalf("directory version = %d, want > %d", resp.Notice.DirectoryVersion, version)
	}

	if caller := acceptDeviceState(t, env, "user-1", first.deviceID); caller.TrustState != e2eestore.TrustStateTrusted {
		t.Fatalf("the caller must stay trusted, got %v", caller.TrustState)
	}
	for _, deviceID := range []string{second.deviceID, third.deviceID} {
		device := acceptDeviceState(t, env, "user-1", deviceID)
		if device.TrustState != e2eestore.TrustStateRevoked {
			t.Fatalf("%s trust state = %v, want REVOKED", deviceID, device.TrustState)
		}
		if device.TrustChangedBy != first.deviceID {
			t.Fatalf("%s was revoked by %q, want %q", deviceID, device.TrustChangedBy, first.deviceID)
		}
	}
	if calls := env.push.snapshot(); len(calls) != 2 {
		t.Fatalf("push invalidations = %d, want 2 (one per revoked device): %+v", len(calls), calls)
	}
	if count, err := env.store.CountDevices(context.Background(), "user-1"); err != nil || count != 1 {
		t.Fatalf("device count = %d (err %v), want 1", count, err)
	}
}

// TestRenameDeviceAppliesTheLocalRules pins the rename surface: a rename
// changes the name only, missing arguments are refused, another account cannot
// rename the device and a terminal device cannot be renamed at all.
func TestRenameDeviceAppliesTheLocalRules(t *testing.T) {
	env := newTestEnv(t)
	first, second := twoTrustedDevices(t, env)

	before := acceptDeviceState(t, env, "user-1", first.deviceID)
	resp, err := env.server.RenameDevice(ctxFor("user-1"), &pbdevice.RenameDeviceReq{
		DeviceID: first.deviceID, DeviceName: "renamed", OperationID: "op-4",
	})
	if err != nil {
		t.Fatalf("RenameDevice: %v", err)
	}
	if resp.Device == nil || resp.Device.DeviceName != "renamed" {
		t.Fatalf("rename result = %+v", resp.Device)
	}
	after := acceptDeviceState(t, env, "user-1", first.deviceID)
	if after.DeviceName != "renamed" {
		t.Fatalf("stored name = %q, want %q", after.DeviceName, "renamed")
	}
	if after.TrustState != before.TrustState || after.TrustVersion != before.TrustVersion || after.KeyVersion != before.KeyVersion {
		t.Fatalf("a rename must not change trust or key material: before %+v after %+v", before, after)
	}

	for _, req := range []*pbdevice.RenameDeviceReq{
		{DeviceID: "", DeviceName: "unnamed", OperationID: "op-5"},
		{DeviceID: first.deviceID, DeviceName: "", OperationID: "op-6"},
	} {
		_, err := env.server.RenameDevice(ctxFor("user-1"), req)
		acceptRequireCode(t, "a rename with a missing argument", err, errs.ErrArgs,
			"deviceID and deviceName are required")
	}

	// Another account can never rename a device it does not own.
	_, err = env.server.RenameDevice(ctxFor("user-2"), &pbdevice.RenameDeviceReq{
		DeviceID: first.deviceID, DeviceName: "stolen", OperationID: "op-7",
	})
	if !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("a rename from another account must not find the device, got %v", err)
	}
	if still := acceptDeviceState(t, env, "user-1", first.deviceID); still.DeviceName != "renamed" {
		t.Fatalf("another account must not rename the device, got %q", still.DeviceName)
	}

	// A terminal device cannot be renamed.
	if _, err := env.revoke(t, first, second.deviceID, "lost", true, "op-8"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_, err = env.server.RenameDevice(ctxFor("user-1"), &pbdevice.RenameDeviceReq{
		DeviceID: second.deviceID, DeviceName: "again", OperationID: "op-9",
	})
	acceptRequireCode(t, "a rename of a revoked device", err, errs.ErrNoPermission,
		"a revoked device cannot be renamed")
	if still := acceptDeviceState(t, env, "user-1", second.deviceID); still.DeviceName == "again" {
		t.Fatal("a refused rename must not change the stored name")
	}
}

// TestGetDevicePolicyReportsThePolicyAndTheDeviceCount pins the account policy
// surface and that its device count follows the registered devices.
func TestGetDevicePolicyReportsThePolicyAndTheDeviceCount(t *testing.T) {
	const idleMs = int64(24 * 60 * 60 * 1000)
	env := acceptEnv(t, func(cfg *config.E2EE) {
		cfg.MaxDevices = 5
		cfg.IdleExpiryMs = idleMs
		cfg.TemporaryGuestAllowed = true
	})

	resp, err := env.server.GetDevicePolicy(ctxFor("user-1"), &pbdevice.GetDevicePolicyReq{})
	if err != nil {
		t.Fatalf("GetDevicePolicy: %v", err)
	}
	if resp.Policy == nil {
		t.Fatal("the policy must be reported")
	}
	if resp.Policy.MaxDevices != 5 || resp.Policy.IdleExpiryMs != idleMs ||
		!resp.Policy.TemporaryGuestAllowed || resp.Policy.PolicyVersion != 1 {
		t.Fatalf("policy = %+v", resp.Policy)
	}
	if resp.CurrentDevices != 0 {
		t.Fatalf("current devices = %d, want 0", resp.CurrentDevices)
	}

	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	if resp, err = env.server.GetDevicePolicy(ctxFor("user-1"), &pbdevice.GetDevicePolicyReq{UserID: "user-1"}); err != nil {
		t.Fatalf("GetDevicePolicy: %v", err)
	}
	if resp.CurrentDevices != 1 {
		t.Fatalf("current devices = %d, want 1", resp.CurrentDevices)
	}
	env.register(t, second, "op-2")
	if resp, err = env.server.GetDevicePolicy(ctxFor("user-1"), &pbdevice.GetDevicePolicyReq{}); err != nil {
		t.Fatalf("GetDevicePolicy: %v", err)
	}
	if resp.CurrentDevices != 2 {
		t.Fatalf("current devices = %d, want 2", resp.CurrentDevices)
	}

	// Another account can neither read this policy nor learn its device count.
	_, err = env.server.GetDevicePolicy(ctxFor("user-2"), &pbdevice.GetDevicePolicyReq{UserID: "user-1"})
	acceptRequireCode(t, "a device policy read for another account", err, errs.ErrNoPermission,
		"the device policy belongs to its own account only")
	foreign, err := env.server.GetDevicePolicy(ctxFor("user-2"), &pbdevice.GetDevicePolicyReq{})
	if err != nil {
		t.Fatalf("GetDevicePolicy for another account: %v", err)
	}
	if foreign.CurrentDevices != 0 {
		t.Fatalf("another account must not see this account's devices, got %d", foreign.CurrentDevices)
	}
}

// TestListDeviceLoginRecordsPagesNewestFirstAndAppliesTheLimits pins the device
// centre history: newest first, the default page size, the maximum page size,
// the since cursor, the required device identifier and account isolation.
func TestListDeviceLoginRecordsPagesNewestFirstAndAppliesTheLimits(t *testing.T) {
	env := newTestEnv(t)
	const total = 505
	const step = int64(1000)
	base := testNow - int64(total)*step
	for i := 0; i < total; i++ {
		record := &e2eestore.LoginRecord{
			UserID:            "user-1",
			DeviceID:          "device-1",
			LoggedInAt:        base + int64(i)*step,
			ApproximateRegion: "test-region",
			Platform:          int32(pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID),
			Anomaly:           i%2 == 0,
			AnomalyReason:     "test-anomaly",
		}
		if err := env.store.AppendLoginRecord(context.Background(), record); err != nil {
			t.Fatalf("AppendLoginRecord %d: %v", i, err)
		}
	}
	newest := base + int64(total-1)*step

	// An unspecified limit uses the default page size of 100.
	page, err := env.server.ListDeviceLoginRecords(ctxFor("user-1"), &pbdevice.ListDeviceLoginRecordsReq{DeviceID: "device-1"})
	if err != nil {
		t.Fatalf("ListDeviceLoginRecords: %v", err)
	}
	if len(page.Records) != 100 {
		t.Fatalf("default page size = %d, want 100", len(page.Records))
	}
	if !page.HasMore {
		t.Fatal("the records beyond the default page must be reported as remaining")
	}
	for i := 1; i < len(page.Records); i++ {
		if page.Records[i-1].LoggedInAt < page.Records[i].LoggedInAt {
			t.Fatalf("records must be newest first: %d before %d",
				page.Records[i-1].LoggedInAt, page.Records[i].LoggedInAt)
		}
	}
	if page.Records[0].LoggedInAt != newest {
		t.Fatalf("newest record = %d, want %d", page.Records[0].LoggedInAt, newest)
	}
	if page.Records[0].DeviceID != "device-1" ||
		page.Records[0].Platform != pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID ||
		!page.Records[0].Anomaly || page.Records[0].AnomalyReason != "test-anomaly" {
		t.Fatalf("record = %+v", page.Records[0])
	}

	// A limit above the maximum page size is clamped to 500.
	capped, err := env.server.ListDeviceLoginRecords(ctxFor("user-1"), &pbdevice.ListDeviceLoginRecordsReq{
		DeviceID: "device-1", Limit: 100000,
	})
	if err != nil {
		t.Fatalf("ListDeviceLoginRecords: %v", err)
	}
	if len(capped.Records) != 500 {
		t.Fatalf("the page limit must be clamped to 500, got %d records", len(capped.Records))
	}
	if !capped.HasMore {
		t.Fatal("the records past the clamp must be reported as remaining")
	}
	if capped.Records[0].LoggedInAt != newest || capped.Records[499].LoggedInAt != base+int64(total-500)*step {
		t.Fatalf("clamped page = %d..%d, want %d..%d",
			capped.Records[0].LoggedInAt, capped.Records[499].LoggedInAt,
			newest, base+int64(total-500)*step)
	}

	// A small page returns exactly what was asked for.
	small, err := env.server.ListDeviceLoginRecords(ctxFor("user-1"), &pbdevice.ListDeviceLoginRecordsReq{
		DeviceID: "device-1", Limit: 2,
	})
	if err != nil {
		t.Fatalf("ListDeviceLoginRecords: %v", err)
	}
	if len(small.Records) != 2 || !small.HasMore {
		t.Fatalf("small page = %d records, hasMore=%v", len(small.Records), small.HasMore)
	}
	if small.Records[0].LoggedInAt != newest || small.Records[1].LoggedInAt != newest-step {
		t.Fatalf("small page = %d, %d", small.Records[0].LoggedInAt, small.Records[1].LoggedInAt)
	}

	// The since cursor returns only the records at or after it.
	from := base + int64(total-4)*step
	tail, err := env.server.ListDeviceLoginRecords(ctxFor("user-1"), &pbdevice.ListDeviceLoginRecordsReq{
		DeviceID: "device-1", Since: from, Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListDeviceLoginRecords: %v", err)
	}
	if len(tail.Records) != 4 || tail.HasMore {
		t.Fatalf("tail page = %d records, hasMore=%v, want 4 and false", len(tail.Records), tail.HasMore)
	}
	if tail.Records[3].LoggedInAt != from {
		t.Fatalf("oldest record of the tail = %d, want %d", tail.Records[3].LoggedInAt, from)
	}

	// The device identifier is required.
	_, err = env.server.ListDeviceLoginRecords(ctxFor("user-1"), &pbdevice.ListDeviceLoginRecordsReq{})
	acceptRequireCode(t, "a login record read without a device", err, errs.ErrArgs, "deviceID is required")

	// Another account sees none of this device's history.
	foreign, err := env.server.ListDeviceLoginRecords(ctxFor("user-2"), &pbdevice.ListDeviceLoginRecordsReq{
		DeviceID: "device-1", Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListDeviceLoginRecords for another account: %v", err)
	}
	if len(foreign.Records) != 0 || foreign.HasMore {
		t.Fatalf("another account must not see this device's history: %d records, hasMore=%v",
			len(foreign.Records), foreign.HasMore)
	}
}

// TestGetDeviceRefusesAnotherAccount pins that a device record belongs to its
// own account only, whether the account is named in the request or implied by
// the authenticated caller.
func TestGetDeviceRefusesAnotherAccount(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, first, "op-1")

	_, err := env.server.GetDevice(ctxFor("user-1"), &pbdevice.GetDeviceReq{
		UserID: "user-2", DeviceID: first.deviceID,
	})
	acceptRequireCode(t, "a device read that names another account", err, errs.ErrNoPermission,
		"a device record belongs to its own account only")

	_, err = env.server.GetDevice(ctxFor("user-2"), &pbdevice.GetDeviceReq{DeviceID: first.deviceID})
	if !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("another account must not find the device, got %v", err)
	}
}

// TestRevokeDeviceRequiresItsArguments pins that a revocation without a target
// or without a revoking device is refused as an argument error.
func TestRevokeDeviceRequiresItsArguments(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, first, "op-1")

	for _, req := range []*pbdevice.RevokeDeviceReq{
		{DeviceID: "", AuthorizingDeviceID: first.deviceID, OperationID: "op-2"},
		{DeviceID: first.deviceID, AuthorizingDeviceID: "", OperationID: "op-3"},
	} {
		_, err := env.server.RevokeDevice(ctxFor("user-1"), req)
		acceptRequireCode(t, "a revocation with a missing argument", err, errs.ErrArgs,
			"deviceID and authorizingDeviceID are required")
	}
	if device := acceptDeviceState(t, env, "user-1", first.deviceID); device.TrustState != e2eestore.TrustStateTrusted {
		t.Fatalf("trust state = %v, want TRUSTED", device.TrustState)
	}
}

// TestRotateDeviceKeysRefusesATerminalDevice pins that a revoked device can no
// longer rotate its key material and that its stored key version stays put.
func TestRotateDeviceKeysRefusesATerminalDevice(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, first, "op-1")
	if _, err := env.revoke(t, first, first.deviceID, "lost", true, "op-2"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	newSigning := bytesOf(0x77, ed25519.PublicKeySize)
	newIdentity := bytesOf(0x78, 32)
	newMLS := bytesOf(0x79, 32)
	input, err := e2eesig.RotateSigningInput(env.header("user-1", "op-3"),
		first.deviceID, 1, 2, newSigning, newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build rotation input: %v", err)
	}
	_, err = env.server.RotateDeviceKeys(ctxFor("user-1"), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 first.deviceID,
		NewSigningPublicKey:      newSigning,
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            1,
		NewKeyVersion:            2,
		RotationSignature:        ed25519.Sign(first.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-3",
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
	})
	acceptRequireCode(t, "a key rotation by a revoked device", err, errs.ErrNoPermission,
		"the device may not rotate its keys")
	if device := acceptDeviceState(t, env, "user-1", first.deviceID); device.KeyVersion != 1 {
		t.Fatalf("a refused rotation must not change the key version, got %d", device.KeyVersion)
	}
}

// TestIdleExpiryDeadlineIsRecordedOnRegistration pins the only idle expiry
// behaviour this build has: the deadline is recorded at registration and no
// deadline is recorded when the policy disables it. It deliberately asserts
// nothing about reclaiming an idle device, because no reclaim path exists yet.
func TestIdleExpiryDeadlineIsRecordedOnRegistration(t *testing.T) {
	const idleMs = int64(6 * 60 * 60 * 1000)
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.IdleExpiryMs = idleMs })
	first := newTestDevice(t, "user-1", "device-1", 1)

	resp := env.register(t, first, "op-1")
	if resp.Device == nil {
		t.Fatal("a registration must report the device")
	}
	if resp.Device.IdleExpiresAt != env.now+idleMs {
		t.Fatalf("idleExpiresAt = %d, want %d", resp.Device.IdleExpiresAt, env.now+idleMs)
	}
	if stored := acceptDeviceState(t, env, "user-1", first.deviceID); stored.IdleExpiresAt != env.now+idleMs {
		t.Fatalf("stored idleExpiresAt = %d, want %d", stored.IdleExpiresAt, env.now+idleMs)
	}

	// A deployment that disables idle expiry records no deadline at all.
	disabled := newTestEnv(t)
	other := newTestDevice(t, "user-1", "device-1", 1)
	plain := disabled.register(t, other, "op-1")
	if plain.Device == nil || plain.Device.IdleExpiresAt != 0 {
		t.Fatalf("a disabled idle expiry must record no deadline: %+v", plain.Device)
	}

	// Recorded, not enforced: this build has no reclaim path, so passing the
	// recorded deadline leaves the device trusted. This assertion records the
	// current behaviour; it does not claim idle expiry is enforced.
	env.now += idleMs + 1000
	if after := acceptDeviceState(t, env, "user-1", first.deviceID); after.TrustState != e2eestore.TrustStateTrusted {
		t.Fatalf("trust state = %v, want TRUSTED (this build does not reclaim idle devices)", after.TrustState)
	}
}
