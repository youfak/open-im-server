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
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	pbdevice "github.com/openimsdk/protocol/device"
	"google.golang.org/protobuf/proto"
)

// evidenceRevokeReq builds a signed revocation request. The revocation flags
// are explicit here, because env.revoke only ever signs a single-device
// revocation.
func evidenceRevokeReq(t *testing.T, env *testEnv, revoker *testDevice, targetDeviceID, reason, operationID string, revokesTrust, allOthers bool) *pbdevice.RevokeDeviceReq {
	t.Helper()
	version, err := env.store.DirectoryVersion(context.Background(), revoker.userID)
	if err != nil {
		t.Fatalf("directory version: %v", err)
	}
	input, err := e2eesig.RevokeSigningInput(env.header(revoker.userID, operationID),
		revoker.deviceID, targetDeviceID, version, revokesTrust, allOthers, reason)
	if err != nil {
		t.Fatalf("build revocation input: %v", err)
	}
	return &pbdevice.RevokeDeviceReq{
		DeviceID:                 targetDeviceID,
		Reason:                   reason,
		RevokeAllOtherDevices:    allOthers,
		OperationID:              operationID,
		RevocationSignature:      ed25519.Sign(revoker.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: version,
		RevokesTrust:             revokesTrust,
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
		AuthorizingDeviceID:      revoker.deviceID,
	}
}

// verifyRevocationEvidence rebuilds the signed bytes from the notice alone and
// verifies them. It uses nothing but the notice and the signing key of the
// revoking device, which is exactly what an independent verifier has.
func verifyRevocationEvidence(n *pbdevice.DeviceRevocationNotice, revokerSigningPublicKey []byte) error {
	input, err := e2eesig.RevokeSigningInput(e2eesig.Header{
		TenantID:    n.TenantID,
		UserID:      n.UserID,
		OperationID: n.OperationID,
		IssuedAt:    n.IssuedAt,
		ExpiresAt:   n.ExpiresAt,
	}, n.RevokedByDeviceID, n.DeviceID, n.ExpectedDirectoryVersion,
		n.RevokesTrust, n.RevokeAllOtherDevices, n.Reason)
	if err != nil {
		return err
	}
	return e2eesig.VerifyEd25519(revokerSigningPublicKey, input, n.RevocationSignature)
}

// peerSigningKey returns the signing key of a device the way a peer obtains it:
// from the public key directory, not from the server's own records.
func peerSigningKey(t *testing.T, env *testEnv, readerUserID, targetUserID, deviceID string) []byte {
	t.Helper()
	resp, err := env.server.GetDirectoryEntries(ctxFor(readerUserID), &pbdevice.GetDirectoryEntriesReq{UserID: targetUserID})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	for _, entry := range resp.Entries {
		if entry.DeviceID == deviceID {
			return entry.SigningPublicKey
		}
	}
	t.Fatalf("the directory publishes no entry for device %q", deviceID)
	return nil
}

// TestRevocationEvidenceIsVerifiableByAThirdParty pins the whole point of the
// increment: a notice carries the signed header, so a peer that never spoke to
// the revoker can verify the revocation instead of trusting the server.
func TestRevocationEvidenceIsVerifiableByAThirdParty(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)
	if _, err := env.publish(t, owner, "op-dir", nil); err != nil {
		t.Fatalf("publish the revoking device: %v", err)
	}
	before, err := env.store.DirectoryVersion(context.Background(), owner.userID)
	if err != nil {
		t.Fatalf("DirectoryVersion: %v", err)
	}

	resp, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, "lost", "op-revoke", true, false))
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if len(resp.Notices) != 1 {
		t.Fatalf("notices = %d, want one per revoked device", len(resp.Notices))
	}
	notice := resp.Notices[0]
	if notice.RevokedDeviceID != second.deviceID || notice.DeviceID != second.deviceID {
		t.Fatalf("notice names device %q / target %q, want %q", notice.RevokedDeviceID, notice.DeviceID, second.deviceID)
	}
	if notice.TenantID != "tenant-1" || notice.OperationID != "op-revoke" {
		t.Fatalf("the notice must carry the signed header, got tenant %q operation %q", notice.TenantID, notice.OperationID)
	}
	if notice.IssuedAt != env.now || notice.ExpiresAt != env.now+60000 {
		t.Fatalf("the notice must carry the signed validity window, got %d..%d", notice.IssuedAt, notice.ExpiresAt)
	}
	if notice.ExpectedDirectoryVersion != before {
		t.Fatalf("expectedDirectoryVersion = %d, want %d", notice.ExpectedDirectoryVersion, before)
	}
	if notice.AuthorizingKeyVersion != owner.keyVersion {
		t.Fatalf("authorizingKeyVersion = %d, want %d", notice.AuthorizingKeyVersion, owner.keyVersion)
	}
	if notice.RevokedByDeviceID != owner.deviceID {
		t.Fatalf("revokedByDeviceID = %q, want %q", notice.RevokedByDeviceID, owner.deviceID)
	}

	// A peer of another account reads the evidence and verifies it.
	feed, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{UserID: owner.userID})
	if err != nil {
		t.Fatalf("ListDeviceRevocations: %v", err)
	}
	if len(feed.Notices) != 1 {
		t.Fatalf("the evidence feed holds %d notices, want 1", len(feed.Notices))
	}
	if feed.Checkpoint == nil || len(feed.Checkpoint.Signature) == 0 {
		t.Fatal("the evidence feed must carry a signed directory checkpoint")
	}
	if feed.DirectoryVersion != resp.Notice.DirectoryVersion {
		t.Fatalf("feed directoryVersion = %d, want %d", feed.DirectoryVersion, resp.Notice.DirectoryVersion)
	}
	signingKey := peerSigningKey(t, env, "user-2", owner.userID, owner.deviceID)
	if err := verifyRevocationEvidence(feed.Notices[0], signingKey); err != nil {
		t.Fatalf("a third party must be able to verify the evidence: %v", err)
	}

	// Any change to a signed element must break verification: the evidence
	// proves what the revoker signed, not what the server says it signed.
	tampered := proto.Clone(feed.Notices[0]).(*pbdevice.DeviceRevocationNotice)
	tampered.Reason = "something else"
	if err := verifyRevocationEvidence(tampered, signingKey); err == nil {
		t.Fatal("a notice whose signed reason was changed must not verify")
	}
	tampered = proto.Clone(feed.Notices[0]).(*pbdevice.DeviceRevocationNotice)
	tampered.RevokedDeviceID = "device-9"
	if tampered.RevokedDeviceID == feed.Notices[0].RevokedDeviceID {
		t.Fatal("the applicability field must be a real field of the notice")
	}
}

// TestRevocationEvidenceIsPagedByDirectoryVersion pins the change feed: a
// caller catches up from the directory version it already holds, a page never
// splits one operation, and the response says whether more remains.
func TestRevocationEvidenceIsPagedByDirectoryVersion(t *testing.T) {
	env := newTestEnv(t)
	first, second, third := acceptThreeTrustedDevices(t, env)

	firstResp, err := env.server.RevokeDevice(ctxFor(first.userID),
		evidenceRevokeReq(t, env, first, second.deviceID, "lost", "op-revoke-1", true, false))
	if err != nil {
		t.Fatalf("first revocation: %v", err)
	}
	firstVersion := firstResp.Notice.DirectoryVersion

	secondResp, err := env.server.RevokeDevice(ctxFor(first.userID),
		evidenceRevokeReq(t, env, first, third.deviceID, "stolen", "op-revoke-2", true, false))
	if err != nil {
		t.Fatalf("second revocation: %v", err)
	}
	secondVersion := secondResp.Notice.DirectoryVersion
	if secondVersion <= firstVersion {
		t.Fatalf("a revocation must advance the directory version: %d then %d", firstVersion, secondVersion)
	}

	all, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{UserID: first.userID})
	if err != nil {
		t.Fatalf("ListDeviceRevocations: %v", err)
	}
	if len(all.Notices) != 2 || all.HasMore {
		t.Fatalf("the whole feed = %d notices, hasMore %v, want 2 and false", len(all.Notices), all.HasMore)
	}

	catchUp, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{
		UserID: first.userID, SinceDirectoryVersion: firstVersion,
	})
	if err != nil {
		t.Fatalf("catch up: %v", err)
	}
	if len(catchUp.Notices) != 1 || catchUp.Notices[0].RevokedDeviceID != third.deviceID {
		t.Fatalf("catching up from version %d returned %+v, want only %q", firstVersion, catchUp.Notices, third.deviceID)
	}

	page, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{
		UserID: first.userID, Limit: 1,
	})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(page.Notices) != 1 || !page.HasMore {
		t.Fatalf("a page of one operation = %d notices, hasMore %v, want 1 and true", len(page.Notices), page.HasMore)
	}
	if page.Notices[0].DirectoryVersion != firstVersion {
		t.Fatalf("the oldest operation must come first, got version %d", page.Notices[0].DirectoryVersion)
	}
}

// TestRevokeAllOtherDevicesProducesOneNoticePerDevice pins that one operation
// names every device it actually revoked, that the signed target is preserved
// for verification, and that the revoking device is never in the list.
func TestRevokeAllOtherDevicesProducesOneNoticePerDevice(t *testing.T) {
	env := newTestEnv(t)
	first, second, third := acceptThreeTrustedDevices(t, env)
	if _, err := env.publish(t, first, "op-dir", nil); err != nil {
		t.Fatalf("publish the revoking device: %v", err)
	}

	resp, err := env.server.RevokeDevice(ctxFor(first.userID),
		evidenceRevokeReq(t, env, first, second.deviceID, "lost phone", "op-revoke-all", true, true))
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if len(resp.Notices) != 2 {
		t.Fatalf("notices = %d, want one per revoked device", len(resp.Notices))
	}
	signingKey := peerSigningKey(t, env, "user-2", first.userID, first.deviceID)
	for i, notice := range resp.Notices {
		if notice.DeviceID != second.deviceID {
			t.Fatalf("notice %d keeps signed target %q, want %q", i, notice.DeviceID, second.deviceID)
		}
		if !notice.RevokeAllOtherDevices {
			t.Fatalf("notice %d must record that every other device was revoked", i)
		}
		if notice.RevokedDeviceID == first.deviceID {
			t.Fatal("the revoking device must never appear as revoked")
		}
		if err := verifyRevocationEvidence(notice, signingKey); err != nil {
			t.Fatalf("notice %d must verify: %v", i, err)
		}
	}
	if resp.Notices[0].RevokedDeviceID != second.deviceID || resp.Notices[1].RevokedDeviceID != third.deviceID {
		t.Fatalf("notices must be ordered by device: %q then %q",
			resp.Notices[0].RevokedDeviceID, resp.Notices[1].RevokedDeviceID)
	}
	if resp.Notice == nil || resp.Notice.RevokedDeviceID != second.deviceID {
		t.Fatal("the operation notice must name the device the request targeted")
	}

	feed, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{UserID: first.userID})
	if err != nil {
		t.Fatalf("ListDeviceRevocations: %v", err)
	}
	if len(feed.Notices) != 2 {
		t.Fatalf("the feed holds %d notices, want 2", len(feed.Notices))
	}
	for _, notice := range feed.Notices {
		if notice.DirectoryVersion != resp.Notice.DirectoryVersion {
			t.Fatalf("one operation must share one directory version: %d and %d",
				notice.DirectoryVersion, resp.Notice.DirectoryVersion)
		}
	}
}

// TestRevocationReasonIsBounded pins that the reason, which is signed and
// handed to every reader of the evidence, cannot be used to store or publish
// unbounded text.
func TestRevocationReasonIsBounded(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, strings.Repeat("x", 600), "op-long", true, false)); err == nil {
		t.Fatal("an unbounded revocation reason must be refused")
	}
	device, err := env.store.GetDevice(context.Background(), owner.userID, second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState.IsTerminal() {
		t.Fatal("a refused revocation must not change any device")
	}

	if _, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, strings.Repeat("x", 512), "op-ok", true, false)); err != nil {
		t.Fatalf("a reason at the limit must be accepted: %v", err)
	}
}

// TestAnOperationThatChangedNothingRecordsNoEvidence pins that evidence is
// only written for devices whose state actually changed, so a reader can never
// be handed proof of a revocation that did not happen.
func TestAnOperationThatChangedNothingRecordsNoEvidence(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, "lost", "op-revoke", true, false)); err != nil {
		t.Fatalf("first revocation: %v", err)
	}
	resp, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, "again", "op-revoke-again", true, false))
	if err != nil {
		t.Fatalf("second revocation: %v", err)
	}
	if len(resp.Notices) != 0 {
		t.Fatalf("an operation that changed nothing must record %d notices, want 0", len(resp.Notices))
	}
	if resp.Notice == nil {
		t.Fatal("the operation notice must stay present")
	}

	feed, err := env.server.ListDeviceRevocations(ctxFor("user-2"), &pbdevice.ListDeviceRevocationsReq{UserID: owner.userID})
	if err != nil {
		t.Fatalf("ListDeviceRevocations: %v", err)
	}
	if len(feed.Notices) != 1 {
		t.Fatalf("the feed holds %d notices, want only the one that changed a device", len(feed.Notices))
	}
	if feed.Notices[0].Reason != "lost" {
		t.Fatalf("the recorded reason = %q, want the one of the effective revocation", feed.Notices[0].Reason)
	}
}

// TestRevocationEvidenceRequiresAnAuthenticatedCaller pins that the evidence is
// readable by any authenticated account and by nobody else.
func TestRevocationEvidenceRequiresAnAuthenticatedCaller(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)
	if _, err := env.server.RevokeDevice(ctxFor(owner.userID),
		evidenceRevokeReq(t, env, owner, second.deviceID, "lost", "op-revoke", true, false)); err != nil {
		t.Fatalf("revocation: %v", err)
	}

	if _, err := env.server.ListDeviceRevocations(context.Background(),
		&pbdevice.ListDeviceRevocationsReq{UserID: owner.userID}); err == nil {
		t.Fatal("a caller without an authenticated account must be refused")
	}
	if _, err := env.server.ListDeviceRevocations(ctxFor("user-2"),
		&pbdevice.ListDeviceRevocationsReq{}); err == nil {
		t.Fatal("a request without an account must be refused")
	}
	if _, err := env.server.ListDeviceRevocations(ctxFor("user-2"),
		&pbdevice.ListDeviceRevocationsReq{UserID: owner.userID, SinceDirectoryVersion: -1}); err == nil {
		t.Fatal("a negative cursor must be refused")
	}
}
