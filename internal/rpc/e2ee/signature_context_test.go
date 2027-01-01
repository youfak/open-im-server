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
	"crypto/ed25519"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// acceptEntryInput rebuilds the signing input of a directory entry from the
// material a reader received, exactly as an independent client would.
func acceptEntryInput(t *testing.T, entry *pbdevice.PublicKeyDirectoryEntry) []byte {
	t.Helper()
	input, err := e2eesig.DirectoryEntrySigningInput(e2eesig.Header{
		TenantID:    entry.TenantID,
		UserID:      entry.UserID,
		OperationID: entry.OperationID,
		IssuedAt:    entry.IssuedAt,
		ExpiresAt:   entry.ExpiresAt,
	}, entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion)
	if err != nil {
		t.Fatalf("build directory entry input from the returned entry: %v", err)
	}
	return input
}

// acceptPackageInput rebuilds the signing input of a key package from the
// material a requester received.
func acceptPackageInput(t *testing.T, pkg *pbdevice.KeyPackage, uploaderUserID string) []byte {
	t.Helper()
	input, err := e2eesig.KeyPackageSigningInput(e2eesig.Header{
		TenantID:    pkg.TenantID,
		UserID:      uploaderUserID,
		OperationID: pkg.OperationID,
		IssuedAt:    pkg.IssuedAt,
		ExpiresAt:   pkg.ExpiresAt,
	}, pkg.DeviceID, pkg.KeyPackageID, pkg.Protocol, pkg.CipherSuite,
		pkg.OneTime, pkg.KeyPackage, pkg.KeyVersion)
	if err != nil {
		t.Fatalf("build key package input from the returned package: %v", err)
	}
	return input
}

// TestDirectoryEntryCarriesBackTheSignedHeader pins that a reader can rebuild
// the signed bytes of a directory entry from what the server returns, and
// verify it without trusting the server.
func TestDirectoryEntryCarriesBackTheSignedHeader(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	if _, err := env.publish(t, d, "op-pub", nil); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}

	read, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(read.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(read.Entries))
	}
	entry := read.Entries[0]

	if entry.IssuedAt != env.now {
		t.Fatalf("issuedAt = %d, want the signed issue time %d", entry.IssuedAt, env.now)
	}
	if entry.OperationID != "op-pub" {
		t.Fatalf("operationID = %q, want the operation the entry was signed for", entry.OperationID)
	}

	input := acceptEntryInput(t, entry)
	if err := e2eesig.VerifyEd25519(d.signingPublicKey(), input, entry.Signature); err != nil {
		t.Fatalf("the returned entry must verify independently: %v", err)
	}

	// A reader that is given another operation must not be able to verify.
	signedOperation := entry.OperationID
	entry.OperationID = "op-other"
	if err := e2eesig.VerifyEd25519(d.signingPublicKey(), acceptEntryInput(t, entry), entry.Signature); err == nil {
		t.Fatal("an entry presented under another operation must not verify")
	}
	entry.OperationID = signedOperation

	// Nor under another issue time.
	signedIssuedAt := entry.IssuedAt
	entry.IssuedAt = env.now + 1
	if err := e2eesig.VerifyEd25519(d.signingPublicKey(), acceptEntryInput(t, entry), entry.Signature); err == nil {
		t.Fatal("an entry presented under another issue time must not verify")
	}
	entry.IssuedAt = signedIssuedAt
}

// TestDirectoryEntryRefusesAnOperationItWasNotSignedFor pins that an entry
// naming another operation is refused instead of being stored, so the server
// can never hand out a value the publisher did not sign.
func TestDirectoryEntryRefusesAnOperationItWasNotSignedFor(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	_, err := env.publish(t, d, "op-pub", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.OperationID = "op-other"
	})
	acceptRequireCode(t, "a directory entry naming another operation", err, errs.ErrArgs,
		"the entry operation does not match the publish operation")

	// The same operation on both sides is accepted and is what gets stored.
	if _, err := env.publish(t, d, "op-pub", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.OperationID = "op-pub"
	}); err != nil {
		t.Fatalf("an entry naming the publish operation must be accepted: %v", err)
	}
	read, err := env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(read.Entries) != 1 || read.Entries[0].OperationID != "op-pub" {
		t.Fatalf("only the accepted entry must be stored, got %+v", read.Entries)
	}
}

// TestFetchedKeyPackageCarriesBackTheSignedHeader pins that a requester can
// rebuild the signed bytes of a fetched key package and verify it against the
// signing key of the target device.
func TestFetchedKeyPackageCarriesBackTheSignedHeader(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	if _, err := env.upload(t, owner, "op-up",
		env.signedPackage(t, owner, "op-up", "kp-1", true, bytesOf(0x11, 32), env.now+60000),
	); err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}

	fetched, err := env.fetch(t, peer, "user-1", "device-1", "op-fetch", true)
	if err != nil {
		t.Fatalf("FetchKeyPackage: %v", err)
	}
	pkg := fetched.KeyPackage
	if pkg == nil {
		t.Fatal("a package must be handed out")
	}
	if pkg.OperationID != "op-up" {
		t.Fatalf("operationID = %q, want the upload operation %q", pkg.OperationID, "op-up")
	}
	if pkg.OperationID == "op-fetch" {
		t.Fatal("the package must never carry the operation of the fetch that claimed it")
	}
	if pkg.IssuedAt != env.now {
		t.Fatalf("issuedAt = %d, want the signed issue time %d", pkg.IssuedAt, env.now)
	}

	input := acceptPackageInput(t, pkg, "user-1")
	if err := e2eesig.VerifyEd25519(owner.signingPublicKey(), input, pkg.Signature); err != nil {
		t.Fatalf("the returned package must verify independently: %v", err)
	}

	originalMaterial := pkg.KeyPackage[0]
	pkg.KeyPackage[0] ^= 0xff
	if err := e2eesig.VerifyEd25519(owner.signingPublicKey(), acceptPackageInput(t, pkg, "user-1"), pkg.Signature); err == nil {
		t.Fatal("tampered material must not verify")
	}
	pkg.KeyPackage[0] = originalMaterial

	if err := e2eesig.VerifyEd25519(owner.signingPublicKey(), acceptPackageInput(t, pkg, "user-2"), pkg.Signature); err == nil {
		t.Fatal("a package presented under another account must not verify")
	}

	otherKey := ed25519.NewKeyFromSeed(bytesOf(0x7a, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if err := e2eesig.VerifyEd25519(otherKey, input, pkg.Signature); err == nil {
		t.Fatal("a package must not verify under another signing key")
	}
}

// TestUploadedPackageRefusesAnOperationItWasNotSignedFor pins that a package
// naming another operation is rejected, so the value handed out later is always
// the one the uploader signed.
func TestUploadedPackageRefusesAnOperationItWasNotSignedFor(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	pkg := env.signedPackage(t, owner, "op-up", "kp-1", true, bytesOf(0x11, 32), env.now+60000)
	pkg.OperationID = "op-other"
	resp, err := env.upload(t, owner, "op-up", pkg)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 0 || resp.Rejected != 1 {
		t.Fatalf("the package must be rejected, got %+v", resp)
	}
	if len(resp.Rejections) != 1 || resp.Rejections[0].Reason != "the package operation does not match the upload operation" {
		t.Fatalf("unexpected rejection: %+v", resp.Rejections)
	}
	if resp.Remaining != 0 {
		t.Fatalf("nothing must be stored, remaining = %d", resp.Remaining)
	}

	// The same operation on both sides is accepted.
	consistent := env.signedPackage(t, owner, "op-up", "kp-2", true, bytesOf(0x12, 32), env.now+60000)
	consistent.OperationID = "op-up"
	resp, err = env.upload(t, owner, "op-up", consistent)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 1 {
		t.Fatalf("the consistent package must be accepted, got %+v", resp)
	}
}

// TestStoredSignatureContextSurvivesARepublish pins that a second publication
// of the same device replaces the whole signed context: an entry must never mix
// the signature of one publication with the header of another.
func TestStoredSignatureContextSurvivesARepublish(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-first", nil); err != nil {
		t.Fatalf("first publication: %v", err)
	}
	if _, err := env.publish(t, d, "op-second", nil); err != nil {
		t.Fatalf("second publication: %v", err)
	}

	read, err := env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(read.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(read.Entries))
	}
	entry := read.Entries[0]
	if entry.OperationID != "op-second" {
		t.Fatalf("operationID = %q, want the operation of the newest publication", entry.OperationID)
	}
	if err := e2eesig.VerifyEd25519(d.signingPublicKey(), acceptEntryInput(t, entry), entry.Signature); err != nil {
		t.Fatalf("the newest entry must verify as a whole: %v", err)
	}
}
