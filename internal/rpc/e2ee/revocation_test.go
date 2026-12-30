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
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbcapability "github.com/openimsdk/protocol/capability"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
)

type fakePushCall struct {
	userID     string
	platformID int32
}

// fakePushInvalidator records the push targets a revocation asked to remove.
type fakePushInvalidator struct {
	mu    sync.Mutex
	calls []fakePushCall
}

func (f *fakePushInvalidator) InvalidatePushToken(ctx context.Context, userID string, platformID int32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakePushCall{userID: userID, platformID: platformID})
	return nil
}

func (f *fakePushInvalidator) snapshot() []fakePushCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakePushCall(nil), f.calls...)
}

func twoTrustedDevices(t *testing.T, env *testEnv) (*testDevice, *testDevice) {
	t.Helper()
	owner := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, owner, "op-1")
	pending := env.register(t, second, "op-2")
	if _, err := env.authorize(t, owner, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	return owner, second
}

func latestTrustRecord(t *testing.T, store e2eestore.Store, userID, deviceID string) *e2eestore.TrustRecord {
	t.Helper()
	records, err := store.ListTrustRecords(context.Background(), userID)
	if err != nil {
		t.Fatalf("ListTrustRecords: %v", err)
	}
	var latest *e2eestore.TrustRecord
	for _, r := range records {
		if r.DeviceID != deviceID {
			continue
		}
		if latest == nil || r.Version > latest.Version {
			latest = r
		}
	}
	if latest == nil {
		t.Fatalf("no trust record for device %s", deviceID)
	}
	return latest
}

// TestInactiveRevocationDiffersFromTrustRevocation pins the strength boundary:
// an ordinary inactivation (sign-out / offline) must not get revocation effects,
// and a trust revocation must not degrade to an ordinary inactivation.
func TestInactiveRevocationDiffersFromTrustRevocation(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)

	if err := env.store.BindToken(context.Background(), &e2eestore.TokenBinding{
		UserID: "user-1", PlatformID: 1, TokenID: "jti-1", Token: "token-1", DeviceID: second.deviceID, BoundAt: env.now,
	}); err != nil {
		t.Fatalf("BindToken: %v", err)
	}
	if _, err := env.upload(t, second, "op-up-1",
		env.signedPackage(t, second, "op-up-1", "kp-1", true, bytesOf(0x91, 32), env.now+60000)); err != nil {
		t.Fatalf("upload: %v", err)
	}
	capRecord := &e2eestore.CapabilityRecord{
		UserID: "user-1", DeviceID: second.deviceID, CapabilityVersion: 3,
		SdkVersion: "3.8.0", ProtocolVersion: "1", MinSecureVersion: "1", MaxSecureVersion: "2",
		CipherSuite: testSuite, Capabilities: []int32{int32(pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE)},
		IssuedAt: env.now, ExpiresAt: env.now + 60000, KeyVersion: second.keyVersion, StoredAt: env.now,
	}
	if err := env.store.UpsertCapabilities(context.Background(), capRecord); err != nil {
		t.Fatalf("UpsertCapabilities: %v", err)
	}

	// Ordinary inactivation: non-terminal, able to return, key material kept,
	// push target untouched. Session access still ends.
	offlineNotice, err := env.revoke(t, owner, second.deviceID, "signed out", false, "op-offline")
	if err != nil {
		t.Fatalf("inactive revoke: %v", err)
	}
	if offlineNotice.Notice.RevokesTrust {
		t.Fatal("an ordinary inactivation must not report a trust revocation")
	}
	device, err := env.store.GetDevice(context.Background(), "user-1", second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateInactive {
		t.Fatalf("state = %v, want INACTIVE", device.TrustState)
	}
	if device.TrustState.IsTerminal() || !device.TrustState.CanAct() {
		t.Fatal("an ordinary inactivation must leave the device able to act again")
	}
	remaining, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", second.deviceID, env.now)
	if err != nil {
		t.Fatalf("CountAvailableKeyPackages: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("an ordinary inactivation must keep key material, %d left", remaining)
	}
	if calls := env.push.snapshot(); len(calls) != 0 {
		t.Fatalf("an ordinary inactivation must not invalidate the push target, got %v", calls)
	}
	if _, err := env.store.DeviceForToken(context.Background(), "user-1", 1, "jti-1"); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("the token binding of an inactivated device must be gone, got %v", err)
	}
	if kicked := env.kicker.snapshot(); len(kicked) != 1 || kicked[0] != "token-1" {
		t.Fatalf("kicked tokens = %v, want [token-1]", kicked)
	}
	if record := latestTrustRecord(t, env.store, "user-1", second.deviceID); record.TrustState != e2eestore.TrustStateInactive {
		t.Fatalf("trust record state = %v, want INACTIVE", record.TrustState)
	}

	// Trust revocation: terminal, key material and push target removed, the
	// cached capability declaration kept so its monotonic watermark survives.
	revokeNotice, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke")
	if err != nil {
		t.Fatalf("trust revoke: %v", err)
	}
	if !revokeNotice.Notice.RevokesTrust {
		t.Fatal("the notice must report a loss of trust")
	}
	if revokeNotice.Notice.DirectoryVersion <= offlineNotice.Notice.DirectoryVersion {
		t.Fatal("a trust revocation must advance the directory version")
	}
	device, err = env.store.GetDevice(context.Background(), "user-1", second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked || !device.TrustState.IsTerminal() || device.TrustState.CanAct() {
		t.Fatalf("state = %v, want terminal REVOKED", device.TrustState)
	}
	remaining, err = env.store.CountAvailableKeyPackages(context.Background(), "user-1", second.deviceID, env.now)
	if err != nil {
		t.Fatalf("CountAvailableKeyPackages: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("a trust revocation must remove key material, %d left", remaining)
	}
	calls := env.push.snapshot()
	if len(calls) != 1 {
		t.Fatalf("push invalidations = %d, want 1: %v", len(calls), calls)
	}
	if calls[0].userID != "user-1" || calls[0].platformID != int32(constant.AndroidPlatformID) {
		t.Fatalf("push invalidation = %+v, want user-1 platform %d", calls[0], constant.AndroidPlatformID)
	}
	if _, err := env.store.GetCapabilities(context.Background(), "user-1", second.deviceID); err != nil {
		t.Fatalf("the capability declaration and its watermark must be kept: %v", err)
	}

	// The revoked device may no longer act: no capability declaration and no
	// directory entry publication.
	capSrv := &capabilityServer{
		config: env.server.config,
		store:  env.store,
		now:    func() int64 { return env.now },
	}
	_, err = capSrv.ReportCapabilities(ctxFor("user-1"), &pbcapability.ReportCapabilitiesReq{
		OperationID: "op-cap",
		Capabilities: &pbcapability.ClientCapabilities{
			DeviceID: second.deviceID, UserID: "user-1",
			SdkVersion: "3.8.0", ProtocolVersion: "1", MinSecureVersion: "1", MaxSecureVersion: "2",
			CipherSuite:  testSuite,
			Capabilities: []pbcapability.Capability{pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE},
			IssuedAt:     env.now, ExpiresAt: env.now + 60000,
			CapabilityVersion: 4, KeyVersion: second.keyVersion,
			SignatureAlgorithm:    e2eesig.SignatureAlgorithmEd25519,
			SignatureInputVersion: e2eesig.SignatureInputVersion,
			TenantID:              "tenant-1",
		},
	})
	if err == nil {
		t.Fatal("a revoked device must not be able to declare capabilities")
	}
	if _, err := env.publish(t, second, "op-dir", nil); err == nil {
		t.Fatal("a revoked device must not be able to publish a directory entry")
	}
	record := latestTrustRecord(t, env.store, "user-1", second.deviceID)
	if record.TrustState != e2eestore.TrustStateRevoked || record.ChangedByDeviceID != owner.deviceID {
		t.Fatalf("latest trust record = %+v", record)
	}
}

// TestRevocationIsVisibleToOtherDevicesAndThroughTheDirectoryVersion pins that
// a revocation leaves a queryable record and a signed directory version other
// devices of the same account can observe.
func TestRevocationIsVisibleToOtherDevicesAndThroughTheDirectoryVersion(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)

	before, err := env.store.DirectoryVersion(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("DirectoryVersion: %v", err)
	}
	notice, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if notice.Notice.DirectoryVersion <= before {
		t.Fatalf("directory version = %d, want > %d", notice.Notice.DirectoryVersion, before)
	}

	resp, err := env.server.ListDevices(ctxFor(owner.userID), &pbdevice.ListDevicesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if resp.DirectoryVersion != notice.Notice.DirectoryVersion {
		t.Fatalf("ListDevices directoryVersion = %d, want %d", resp.DirectoryVersion, notice.Notice.DirectoryVersion)
	}
	if resp.Checkpoint == nil || resp.Checkpoint.DirectoryVersion != resp.DirectoryVersion || len(resp.Checkpoint.Signature) == 0 {
		t.Fatal("ListDevices must return a signed checkpoint at the current directory version")
	}
	var found bool
	for _, d := range resp.Devices {
		if d.DeviceID == second.deviceID {
			found = true
			if d.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED {
				t.Fatalf("listed trust state = %v, want REVOKED", d.TrustState)
			}
		}
	}
	if !found {
		t.Fatal("the revoked device must remain listed with its terminal state")
	}
	var recordFound bool
	for _, r := range resp.Trusts {
		if r.DeviceID == second.deviceID && r.Version == notice.Notice.TrustVersion {
			recordFound = true
			if r.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED ||
				r.ChangedByDeviceID != owner.deviceID || r.Reason != "lost" {
				t.Fatalf("trust record = %+v", r)
			}
		}
	}
	if !recordFound {
		t.Fatal("the revocation trust record must be visible to the account")
	}

	one, err := env.server.GetDevice(ctxFor(owner.userID), &pbdevice.GetDeviceReq{DeviceID: second.deviceID})
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if one.Trust == nil || one.Trust.Version != notice.Notice.TrustVersion ||
		one.Trust.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_REVOKED {
		t.Fatalf("GetDevice trust = %+v", one.Trust)
	}
	if _, err := env.server.ListDevices(ctxFor("user-2"), &pbdevice.ListDevicesReq{UserID: "user-1"}); err == nil {
		t.Fatal("device trust history must stay inside its own account")
	}
}

// TestPushPlatformMappingNeverCastsDevicePlatform pins that the two platform
// enumerations are mapped explicitly, not cast: their values differ.
func TestPushPlatformMappingNeverCastsDevicePlatform(t *testing.T) {
	cases := []struct {
		platform pbdevice.DevicePlatform
		want     int32
	}{
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_IOS, constant.IOSPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_WEB, constant.WebPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS, constant.WindowsPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_MACOS, constant.OSXPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_LINUX, constant.LinuxPlatformID},
		{pbdevice.DevicePlatform_DEVICE_PLATFORM_HARMONYOS, constant.HarmonyOSPlatformID},
	}
	for _, tc := range cases {
		got, ok := pushPlatformID(tc.platform)
		if !ok || got != tc.want {
			t.Fatalf("pushPlatformID(%v) = (%d, %v), want %d", tc.platform, got, ok, tc.want)
		}
	}
	for _, platform := range []pbdevice.DevicePlatform{
		pbdevice.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED,
		pbdevice.DevicePlatform_DEVICE_PLATFORM_OTHER,
	} {
		if _, ok := pushPlatformID(platform); ok {
			t.Fatalf("platform %v has no push platform and must not map", platform)
		}
	}
}

// TestTrustRevocationCannotBeDowngradedToOrdinaryInactivation pins that a
// terminal REVOKED device is never turned back into INACTIVE.
func TestTrustRevocationCannotBeDowngradedToOrdinaryInactivation(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)
	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("trust revoke: %v", err)
	}
	if _, err := env.revoke(t, owner, second.deviceID, "signed out", false, "op-offline"); err != nil {
		t.Fatalf("second revocation call: %v", err)
	}
	device, err := env.store.GetDevice(context.Background(), "user-1", second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("a terminal revocation must not become %v", device.TrustState)
	}
	if record := latestTrustRecord(t, env.store, "user-1", second.deviceID); record.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("latest trust record state = %v, want REVOKED", record.TrustState)
	}
	if calls := env.push.snapshot(); len(calls) != 1 {
		t.Fatalf("an already revoked target must not be invalidated twice, got %v", calls)
	}
}
