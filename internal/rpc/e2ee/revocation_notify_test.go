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
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
)

// notifyCall is one trigger the device service handed to the notifier.
type notifyCall struct {
	userID  string
	notices []*pbdevice.DeviceRevocationNotice
	// evidence is the number of revocation records the store already held when
	// the trigger was handed over. A trigger that announces a revocation whose
	// evidence is not readable yet would let a device act on a claim the
	// server cannot back.
	evidence int
}

// fakeRevocationNotifier records the triggers it was asked to deliver.
type fakeRevocationNotifier struct {
	mu    sync.Mutex
	store e2eestore.Store
	calls []notifyCall
	err   error
}

func (f *fakeRevocationNotifier) NotifyDeviceRevocation(ctx context.Context, userID string, notices []*pbdevice.DeviceRevocationNotice) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	evidence := -1
	if f.store != nil {
		records, _, err := f.store.Revocations(ctx, userID, 0, 0)
		if err != nil {
			return err
		}
		evidence = len(records)
	}
	f.calls = append(f.calls, notifyCall{userID: userID, notices: notices, evidence: evidence})
	return f.err
}

func (f *fakeRevocationNotifier) snapshot() []notifyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]notifyCall(nil), f.calls...)
}

// withNotifier attaches a recording notifier to the environment.
func withNotifier(t *testing.T, env *testEnv) *fakeRevocationNotifier {
	t.Helper()
	notifier := &fakeRevocationNotifier{store: env.store}
	env.server.notify = notifier
	return notifier
}

// failingEvidenceStore refuses to write revocation evidence, so a test can pin
// that no trigger is handed over for an operation whose evidence is missing.
type failingEvidenceStore struct {
	e2eestore.Store
}

func (failingEvidenceStore) AppendRevocation(context.Context, *e2eestore.Revocation) error {
	return errors.New("the evidence store is unavailable")
}

// revokeAllOtherDevices signs a revocation of every device of the account
// except the revoker.
func revokeAllOtherDevices(t *testing.T, env *testEnv, revoker *testDevice, targetDeviceID, reason string, revokesTrust bool, operationID string) (*pbdevice.RevokeDeviceResp, error) {
	t.Helper()
	version, err := env.store.DirectoryVersion(context.Background(), revoker.userID)
	if err != nil {
		t.Fatalf("directory version: %v", err)
	}
	input, err := e2eesig.RevokeSigningInput(env.header(revoker.userID, operationID),
		revoker.deviceID, targetDeviceID, version, revokesTrust, true, reason)
	if err != nil {
		t.Fatalf("build revocation input: %v", err)
	}
	return env.server.RevokeDevice(ctxFor(revoker.userID), &pbdevice.RevokeDeviceReq{
		DeviceID:                 targetDeviceID,
		Reason:                   reason,
		OperationID:              operationID,
		RevocationSignature:      ed25519.Sign(revoker.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: version,
		RevokesTrust:             revokesTrust,
		RevokeAllOtherDevices:    true,
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
		AuthorizingDeviceID:      revoker.deviceID,
	})
}

// TestARevocationNotifiesTheDevicesOfTheAccount pins that an applied
// revocation hands one trigger to the account, and only after its evidence is
// readable.
func TestARevocationNotifiesTheDevicesOfTheAccount(t *testing.T) {
	env := newTestEnv(t)
	notifier := withNotifier(t, env)
	owner, second := twoTrustedDevices(t, env)

	resp, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}

	calls := notifier.snapshot()
	if len(calls) != 1 {
		t.Fatalf("triggers = %d, want 1: %+v", len(calls), calls)
	}
	call := calls[0]
	if call.userID != owner.userID {
		t.Fatalf("the trigger must go to the account, got %q", call.userID)
	}
	if call.evidence != 1 {
		t.Fatalf("the trigger must follow the evidence, %d records were readable", call.evidence)
	}
	if len(call.notices) != 1 {
		t.Fatalf("notices = %d, want one per changed device", len(call.notices))
	}
	notice := call.notices[0]
	if notice.RevokedDeviceID != second.deviceID {
		t.Fatalf("the notice must name the revoked device, got %q", notice.RevokedDeviceID)
	}
	if notice.RevokedByDeviceID != owner.deviceID {
		t.Fatalf("the notice must name the revoking device, got %q", notice.RevokedByDeviceID)
	}
	if !notice.RevokesTrust {
		t.Fatal("a trust revocation must be announced as one")
	}
	if notice.DirectoryVersion != resp.Notice.DirectoryVersion {
		t.Fatalf("the notice carries directory version %d, the response reports %d",
			notice.DirectoryVersion, resp.Notice.DirectoryVersion)
	}
}

// TestARevocationThatChangedNothingSendsNoNotification pins that an operation
// that changed no device announces nothing: a trigger for a revocation that
// did not happen would make a device reconcile against a claim the evidence
// does not support.
func TestARevocationThatChangedNothingSendsNoNotification(t *testing.T) {
	env := newTestEnv(t)
	notifier := withNotifier(t, env)
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("trust revoke: %v", err)
	}
	if calls := notifier.snapshot(); len(calls) != 1 {
		t.Fatalf("the first revocation must announce itself, got %d triggers", len(calls))
	}

	if _, err := env.revoke(t, owner, second.deviceID, "signed out", false, "op-offline"); err != nil {
		t.Fatalf("second revocation call: %v", err)
	}
	if calls := notifier.snapshot(); len(calls) != 1 {
		t.Fatalf("an operation that changed nothing must announce nothing, got %d triggers", len(calls))
	}
}

// TestARevocationWhoseEvidenceCannotBeWrittenSendsNoNotification pins that a
// failed evidence write announces nothing, while a healthy one does.
func TestARevocationWhoseEvidenceCannotBeWrittenSendsNoNotification(t *testing.T) {
	control := newTestEnv(t)
	controlNotifier := withNotifier(t, control)
	controlOwner, controlSecond := twoTrustedDevices(t, control)
	if _, err := control.revoke(t, controlOwner, controlSecond.deviceID, "lost", true, "op-control"); err != nil {
		t.Fatalf("control revoke: %v", err)
	}
	if calls := controlNotifier.snapshot(); len(calls) != 1 {
		t.Fatalf("a healthy revocation must announce itself, got %d triggers", len(calls))
	}

	env := newTestEnvWithStore(t, failingEvidenceStore{Store: e2eestore.NewMemory()})
	notifier := withNotifier(t, env)
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err == nil {
		t.Fatal("a revocation whose evidence cannot be written must fail")
	}
	if calls := notifier.snapshot(); len(calls) != 0 {
		t.Fatalf("an operation without evidence must announce nothing, got %d triggers", len(calls))
	}
}

// TestRevokingEveryOtherDeviceNotifiesOncePerChangedDevice pins that one
// operation that changed several devices hands over one trigger carrying one
// notice per device that actually changed.
func TestRevokingEveryOtherDeviceNotifiesOncePerChangedDevice(t *testing.T) {
	env := newTestEnv(t)
	notifier := withNotifier(t, env)
	first, second, third := acceptThreeTrustedDevices(t, env)

	if _, err := revokeAllOtherDevices(t, env, first, second.deviceID, "lost", true, "op-revoke-all"); err != nil {
		t.Fatalf("revoke every other device: %v", err)
	}

	calls := notifier.snapshot()
	if len(calls) != 1 {
		t.Fatalf("triggers = %d, want 1: %+v", len(calls), calls)
	}
	changed := map[string]bool{}
	for _, notice := range calls[0].notices {
		changed[notice.RevokedDeviceID] = true
		if notice.RevokedDeviceID == first.deviceID {
			t.Fatal("the revoking device must not be announced as revoked")
		}
	}
	if len(calls[0].notices) != 2 || !changed[second.deviceID] || !changed[third.deviceID] {
		t.Fatalf("the trigger must name both revoked devices, got %+v", changed)
	}
}

// TestAFailingTriggerNeverFailsAnAppliedRevocation pins that a trigger that
// cannot be handed over is recorded and does not undo a revocation that
// already took effect: the devices fall back to the reconnect and the periodic
// round.
func TestAFailingTriggerNeverFailsAnAppliedRevocation(t *testing.T) {
	env := newTestEnv(t)
	notifier := withNotifier(t, env)
	notifier.err = errors.New("the message service is unavailable")
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("a trigger that cannot be delivered must not fail the revocation: %v", err)
	}
	device, err := env.store.GetDevice(context.Background(), owner.userID, second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("state = %v, want terminal REVOKED", device.TrustState)
	}
}
