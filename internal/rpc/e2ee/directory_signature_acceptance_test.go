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
	"fmt"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// acceptVerifyCheckpoint recomputes the signing input of a directory
// checkpoint from the values the server published and verifies the signature
// under the deployment directory public key. It returns the input so a caller
// can build a negative control over the same bytes.
func acceptVerifyCheckpoint(t *testing.T, env *testEnv, userID string, cp *pbdevice.DirectoryCheckpoint) []byte {
	t.Helper()
	if cp == nil {
		t.Fatal("a directory read must carry a checkpoint")
	}
	if len(cp.Signature) != ed25519.SignatureSize {
		t.Fatalf("checkpoint signature length = %d, want %d", len(cp.Signature), ed25519.SignatureSize)
	}
	input, err := e2eesig.DirectoryCheckpointSigningInput(e2eesig.Header{
		TenantID:    env.server.tenantID(),
		UserID:      userID,
		OperationID: "",
		IssuedAt:    cp.IssuedAt,
		ExpiresAt:   0,
	}, cp.DirectoryVersion, cp.Sequence, cp.RootHash, cp.KeyID)
	if err != nil {
		t.Fatalf("build checkpoint signing input: %v", err)
	}
	public := env.server.dirKey.Public().(ed25519.PublicKey)
	if err := e2eesig.VerifyEd25519(public, input, cp.Signature); err != nil {
		t.Fatalf("the checkpoint signature must verify under the directory public key: %v", err)
	}
	return input
}

// TestDirectoryCheckpointSignatureVerifiesUnderTheDirectoryKey pins that the
// checkpoint really is signed by the independent directory signing key: the
// recomputed canonical input verifies, a one-bit change does not, another
// directory key does not verify it, and the signature is bound to the account.
func TestDirectoryCheckpointSignatureVerifiesUnderTheDirectoryKey(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}

	resp, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	cp := resp.Checkpoint
	input := acceptVerifyCheckpoint(t, env, "user-1", cp)
	public := env.server.dirKey.Public().(ed25519.PublicKey)

	tampered := append([]byte(nil), cp.Signature...)
	tampered[0] ^= 0x01
	if err := e2eesig.VerifyEd25519(public, input, tampered); err == nil {
		t.Fatal("a one-bit change in the checkpoint signature must not verify")
	}

	// Another deployment directory key must not verify this checkpoint.
	otherSeed := make([]byte, ed25519.SeedSize)
	for i := range otherSeed {
		otherSeed[i] = byte(100 + i)
	}
	otherPublic := ed25519.NewKeyFromSeed(otherSeed).Public().(ed25519.PublicKey)
	if err := e2eesig.VerifyEd25519(otherPublic, input, cp.Signature); err == nil {
		t.Fatal("a checkpoint of another directory key must not verify here")
	}

	// The signature is bound to the account it was issued for.
	foreign, err := e2eesig.DirectoryCheckpointSigningInput(e2eesig.Header{
		TenantID:    env.server.tenantID(),
		UserID:      "user-2",
		OperationID: "",
		IssuedAt:    cp.IssuedAt,
		ExpiresAt:   0,
	}, cp.DirectoryVersion, cp.Sequence, cp.RootHash, cp.KeyID)
	if err != nil {
		t.Fatalf("build foreign checkpoint input: %v", err)
	}
	if err := e2eesig.VerifyEd25519(public, foreign, cp.Signature); err == nil {
		t.Fatal("a checkpoint signature must not verify for another account")
	}
}

// TestDirectoryCheckpointCarriesTheSignedFieldsAndNoUnprovedProof pins the
// fields a checkpoint states and the proofs it must not claim while key
// transparency is not implemented.
func TestDirectoryCheckpointCarriesTheSignedFieldsAndNoUnprovedProof(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	published, err := env.publish(t, d, "op-2", nil)
	if err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}

	read, err := env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	cp := read.Checkpoint
	acceptVerifyCheckpoint(t, env, "user-1", cp)

	if cp.SignatureAlgorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		t.Fatalf("checkpoint algorithm = %v, want ED25519", cp.SignatureAlgorithm)
	}
	if cp.SignatureInputVersion != e2eesig.SignatureInputVersion {
		t.Fatalf("checkpoint input version = %q, want %q", cp.SignatureInputVersion, e2eesig.SignatureInputVersion)
	}
	if cp.KeyID != "dir-test" {
		t.Fatalf("checkpoint keyID = %q, want %q", cp.KeyID, "dir-test")
	}
	if len(cp.RootHash) != 0 {
		t.Fatalf("no Merkle root is computed yet, got %x", cp.RootHash)
	}
	if cp.Transparency != nil {
		t.Fatal("no transparency proof exists yet, so none may be claimed")
	}
	if cp.DirectoryVersion != read.DirectoryVersion {
		t.Fatalf("checkpoint directory version = %d, want %d", cp.DirectoryVersion, read.DirectoryVersion)
	}
	if cp.IssuedAt != env.now {
		t.Fatalf("checkpoint issuedAt = %d, want %d", cp.IssuedAt, env.now)
	}
	if cp.Sequence != published.Sequence {
		t.Fatalf("checkpoint sequence = %d, want the published sequence %d", cp.Sequence, published.Sequence)
	}
	if len(read.Entries) != 1 || read.Entries[0].Sequence != cp.Sequence {
		t.Fatalf("the checkpoint sequence must be the last entry sequence: checkpoint %d, entries %+v",
			cp.Sequence, read.Entries)
	}

	// The device listing reuses the same signer at sequence 0: it describes
	// trust state, not directory entries, and it verifies the same way.
	devices, err := env.server.ListDevices(ctxFor("user-1"), &pbdevice.ListDevicesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if devices.Checkpoint == nil {
		t.Fatal("ListDevices must return a signed checkpoint")
	}
	if devices.Checkpoint.Sequence != 0 {
		t.Fatalf("device listing checkpoint sequence = %d, want 0", devices.Checkpoint.Sequence)
	}
	if devices.Checkpoint.DirectoryVersion != devices.DirectoryVersion {
		t.Fatalf("device listing checkpoint version = %d, want %d",
			devices.Checkpoint.DirectoryVersion, devices.DirectoryVersion)
	}
	acceptVerifyCheckpoint(t, env, "user-1", devices.Checkpoint)
}

// TestDirectoryCheckpointRequiresAConfiguredSigningKey pins that a deployment
// without the independent directory signing key cannot answer a directory read
// and does not answer it unsigned.
func TestDirectoryCheckpointRequiresAConfiguredSigningKey(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}

	configured := env.server.dirKey
	env.server.dirKey = nil
	_, err := env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	acceptRequireCode(t, "a directory read without a signing key", err, errs.ErrInternalServer,
		"the directory signing key is not configured")

	_, err = env.server.ListDevices(ctxFor("user-1"), &pbdevice.ListDevicesReq{UserID: "user-1"})
	acceptRequireCode(t, "a device listing without a signing key", err, errs.ErrInternalServer,
		"the directory signing key is not configured")

	env.server.dirKey = ed25519.PrivateKey(bytesOf(0x01, 8))
	_, err = env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	acceptRequireCode(t, "a directory read with a truncated signing key", err, errs.ErrInternalServer,
		"the directory signing key is not configured")

	env.server.dirKey = configured
	if _, err := env.server.GetDirectoryEntries(ctxFor("user-1"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"}); err != nil {
		t.Fatalf("the directory must be readable again once the key is configured: %v", err)
	}
}

// TestPublishDirectoryEntryRejectsAnEntryOutsideItsValidityWindow pins that an
// already expired entry and one issued far in the future are both refused and
// nothing is stored.
func TestPublishDirectoryEntryRejectsAnEntryOutsideItsValidityWindow(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	_, err := env.publish(t, d, "op-2", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.ExpiresAt = env.now - 1
	})
	acceptRequireCode(t, "an already expired directory entry", err, errs.ErrNoPermission,
		"the entry signature is outside its validity window")

	_, err = env.publish(t, d, "op-3", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.IssuedAt = env.now + 10*60*1000
	})
	acceptRequireCode(t, "a directory entry issued far in the future", err, errs.ErrNoPermission,
		"the entry signature is outside its validity window")

	entries, _, err := env.store.DirectoryEntries(context.Background(), "user-1", 0, 10)
	if err != nil {
		t.Fatalf("DirectoryEntries: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("a refused entry must not be stored, got %d entries", len(entries))
	}
}

// TestPublishDirectoryEntryRefusesAnUnknownAlgorithmOrInputVersion pins that
// an entry naming an algorithm or a signature input version this build does
// not speak is refused as an argument error.
func TestPublishDirectoryEntryRefusesAnUnknownAlgorithmOrInputVersion(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	_, err := env.publish(t, d, "op-2", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.SignatureAlgorithm = pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	})
	acceptRequireCode(t, "a directory entry with an unspecified algorithm", err, errs.ErrArgs,
		"unsupported signature algorithm")

	_, err = env.publish(t, d, "op-3", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.SignatureInputVersion = "openim.device.sig.v0"
	})
	acceptRequireCode(t, "a directory entry with an unknown signature input version", err, errs.ErrArgs,
		"unsupported signature input version")
}

// TestPublishDirectoryEntryRefusesAnEntryBoundToAnotherTenant pins that an
// entry signed for another deployment is refused.
func TestPublishDirectoryEntryRefusesAnEntryBoundToAnotherTenant(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	_, err := env.publish(t, d, "op-2", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.TenantID = "tenant-2"
	})
	acceptRequireCode(t, "a directory entry bound to another tenant", err, errs.ErrNoPermission,
		"the entry is bound to another tenant")
}

// TestPublishDirectoryEntryRefusesAMismatchedKeyVersionOrAForeignDevice pins
// that an entry must match the stored key version and must name a device of
// the calling account.
func TestPublishDirectoryEntryRefusesAMismatchedKeyVersionOrAForeignDevice(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	_, err := env.publish(t, d, "op-2", func(entry *pbdevice.PublicKeyDirectoryEntry) {
		entry.KeyVersion = 2
	})
	acceptRequireCode(t, "a directory entry with a mismatched key version", err, errs.ErrArgs,
		"the entry key version does not match the stored one")

	// The calling account has no device named "device-1": the entry names a
	// device that belongs to another account.
	foreign := newTestDevice(t, "user-2", "device-1", 5)
	_, err = env.publish(t, foreign, "op-3", nil)
	acceptRequireCode(t, "a directory entry of a device the account does not have", err, errs.ErrNoPermission,
		"the device does not belong to this account")

	entries, _, err := env.store.DirectoryEntries(context.Background(), "user-1", 0, 10)
	if err != nil {
		t.Fatalf("DirectoryEntries: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("a refused entry must not be stored, got %d entries", len(entries))
	}
}

// TestDirectoryPaginationPagesOldestFirstAndReportsMore pins the directory
// cursor: entries are returned oldest first, the since cursor continues the
// page, the checkpoint names the last sequence of the page and a read without
// an account is refused.
func TestDirectoryPaginationPagesOldestFirstAndReportsMore(t *testing.T) {
	env := newTestEnv(t)
	first, second, third := acceptThreeTrustedDevices(t, env)

	s1, err := env.publish(t, first, "op-pub-1", nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	s2, err := env.publish(t, second, "op-pub-2", nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	s3, err := env.publish(t, third, "op-pub-3", nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	paged, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", Limit: 2,
	})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(paged.Entries) != 2 {
		t.Fatalf("first page = %d entries, want 2", len(paged.Entries))
	}
	if paged.Entries[0].Sequence != s1.Sequence || paged.Entries[1].Sequence != s2.Sequence {
		t.Fatalf("entries must be oldest first: %d, %d (want %d, %d)",
			paged.Entries[0].Sequence, paged.Entries[1].Sequence, s1.Sequence, s2.Sequence)
	}
	if !paged.HasMore {
		t.Fatal("two of three entries must report more remaining")
	}
	if paged.Checkpoint == nil || paged.Checkpoint.Sequence != paged.Entries[1].Sequence {
		t.Fatalf("the checkpoint sequence must be the last sequence of the page: %+v", paged.Checkpoint)
	}
	acceptVerifyCheckpoint(t, env, "user-1", paged.Checkpoint)

	next, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", SinceSequence: paged.Entries[1].Sequence, Limit: 10,
	})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(next.Entries) != 1 || next.Entries[0].Sequence != s3.Sequence {
		t.Fatalf("the page after the cursor = %+v, want only sequence %d", next.Entries, s3.Sequence)
	}
	if next.HasMore {
		t.Fatal("the last page must report no more remaining")
	}
	if next.Checkpoint == nil || next.Checkpoint.Sequence != s3.Sequence {
		t.Fatalf("the last page checkpoint sequence = %+v, want %d", next.Checkpoint, s3.Sequence)
	}
	acceptVerifyCheckpoint(t, env, "user-1", next.Checkpoint)

	// A deployment that configures no page limit uses the default page size;
	// with three entries it simply returns them all.
	all, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(all.Entries) != 3 || all.HasMore {
		t.Fatalf("default page = %d entries, hasMore=%v, want 3 and false", len(all.Entries), all.HasMore)
	}

	_, err = env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{})
	acceptRequireCode(t, "a directory read without an account", err, errs.ErrArgs, "userID is required")
}

// TestDirectoryReadLimitsDefaultTo100AndCapAt500 pins the two page limits of a
// directory read against a directory that holds more entries than either.
func TestDirectoryReadLimitsDefaultTo100AndCapAt500(t *testing.T) {
	env := newTestEnv(t)
	const total = 501

	devices := make([]*testDevice, 0, total)
	var first *testDevice
	for i := 1; i <= total; i++ {
		d := acceptDevice("user-1", fmt.Sprintf("device-%03d", i), i)
		resp := env.register(t, d, fmt.Sprintf("op-reg-%d", i))
		if i == 1 {
			if resp.Challenge != nil {
				t.Fatal("the first device must not need an authorization challenge")
			}
			first = d
		} else {
			if resp.Challenge == nil {
				t.Fatalf("device %d must receive an authorization challenge", i)
			}
			if _, err := env.authorize(t, first, resp.Challenge, fmt.Sprintf("op-auth-%d", i)); err != nil {
				t.Fatalf("authorize device %d: %v", i, err)
			}
		}
		devices = append(devices, d)
	}
	for i, d := range devices {
		if _, err := env.publish(t, d, fmt.Sprintf("op-pub-%d", i+1), nil); err != nil {
			t.Fatalf("publish device %d: %v", i+1, err)
		}
	}

	defaulted, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(defaulted.Entries) != 100 {
		t.Fatalf("default page size = %d, want 100", len(defaulted.Entries))
	}
	if !defaulted.HasMore {
		t.Fatal("entries beyond the default page must be reported as remaining")
	}
	if defaulted.Entries[0].Sequence != 1 || defaulted.Entries[99].Sequence != 100 {
		t.Fatalf("the default page must hold sequences 1..100, got %d..%d",
			defaulted.Entries[0].Sequence, defaulted.Entries[99].Sequence)
	}

	capped, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", Limit: 100000,
	})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(capped.Entries) != 500 {
		t.Fatalf("the page limit must be capped at 500, got %d entries", len(capped.Entries))
	}
	if !capped.HasMore {
		t.Fatal("entries past the cap must be reported as remaining")
	}
	if capped.Entries[499].Sequence != 500 {
		t.Fatalf("the capped page must end at sequence 500, got %d", capped.Entries[499].Sequence)
	}

	rest, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", SinceSequence: capped.Entries[499].Sequence, Limit: 100000,
	})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(rest.Entries) != 1 || rest.Entries[0].Sequence != 501 {
		t.Fatalf("the tail = %d entries, want only sequence 501", len(rest.Entries))
	}
	if rest.HasMore {
		t.Fatal("the last page must report no more remaining")
	}

	// A limit exactly at the cap is not clamped away.
	exact, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", Limit: 500,
	})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(exact.Entries) != 500 || !exact.HasMore {
		t.Fatalf("a page at the cap = %d entries, hasMore=%v", len(exact.Entries), exact.HasMore)
	}
}

// TestDirectoryVersionNeverDecreasesAcrossPublishRotateAndRevoke pins that the
// directory version a client observes, and the version its signed checkpoint
// states, never go backwards across publication, key rotation and revocation.
func TestDirectoryVersionNeverDecreasesAcrossPublishRotateAndRevoke(t *testing.T) {
	env := newTestEnv(t)
	owner, second := twoTrustedDevices(t, env)

	readVersion := func() int64 {
		t.Helper()
		read, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
		if err != nil {
			t.Fatalf("GetDirectoryEntries: %v", err)
		}
		if read.DirectoryVersion != read.Checkpoint.DirectoryVersion {
			t.Fatalf("directory version = %d, checkpoint version = %d",
				read.DirectoryVersion, read.Checkpoint.DirectoryVersion)
		}
		acceptVerifyCheckpoint(t, env, "user-1", read.Checkpoint)
		return read.DirectoryVersion
	}

	published, err := env.publish(t, owner, "op-pub-1", nil)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	version := published.DirectoryVersion
	if version <= 0 {
		t.Fatalf("a publication must advance the directory version, got %d", version)
	}
	if got := readVersion(); got != version {
		t.Fatalf("directory version = %d, want %d", got, version)
	}

	// A key rotation advances the directory version as well.
	newSigning := bytesOf(0x77, ed25519.PublicKeySize)
	newIdentity := bytesOf(0x78, 32)
	newMLS := bytesOf(0x79, 32)
	rotationInput, err := e2eesig.RotateSigningInput(env.header("user-1", "op-rot"),
		owner.deviceID, 1, 2, newSigning, newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build rotation input: %v", err)
	}
	rotated, err := env.server.RotateDeviceKeys(ctxFor("user-1"), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 owner.deviceID,
		NewSigningPublicKey:      newSigning,
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            1,
		NewKeyVersion:            2,
		RotationSignature:        ed25519.Sign(owner.signingKey, rotationInput),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-rot",
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
	})
	if err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}
	if rotated.DirectoryVersion <= version {
		t.Fatalf("a rotation must advance the directory version: %d then %d", version, rotated.DirectoryVersion)
	}
	version = rotated.DirectoryVersion
	if got := readVersion(); got != version {
		t.Fatalf("directory version after a rotation = %d, want %d", got, version)
	}

	// A revocation advances it again.
	notice, err := env.revoke(t, second, owner.deviceID, "lost", true, "op-rev")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if notice.Notice == nil {
		t.Fatal("a revocation must return a notice")
	}
	if notice.Notice.DirectoryVersion <= version {
		t.Fatalf("a revocation must advance the directory version: %d then %d",
			version, notice.Notice.DirectoryVersion)
	}
	version = notice.Notice.DirectoryVersion
	if got := readVersion(); got != version {
		t.Fatalf("directory version after a revocation = %d, want %d", got, version)
	}

	// The device listing checkpoint states the same version.
	devices, err := env.server.ListDevices(ctxFor("user-1"), &pbdevice.ListDevicesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if devices.DirectoryVersion != version || devices.Checkpoint == nil ||
		devices.Checkpoint.DirectoryVersion != version {
		t.Fatalf("device listing version = %d, checkpoint = %+v, want %d",
			devices.DirectoryVersion, devices.Checkpoint, version)
	}
	acceptVerifyCheckpoint(t, env, "user-1", devices.Checkpoint)

	// A publication after the revocation keeps advancing.
	later, err := env.publish(t, second, "op-pub-2", nil)
	if err != nil {
		t.Fatalf("publish after revocation: %v", err)
	}
	if later.DirectoryVersion <= version {
		t.Fatalf("a publication after a revocation must advance the directory version: %d then %d",
			version, later.DirectoryVersion)
	}
	if got := readVersion(); got != later.DirectoryVersion {
		t.Fatalf("directory version = %d, want %d", got, later.DirectoryVersion)
	}
}
