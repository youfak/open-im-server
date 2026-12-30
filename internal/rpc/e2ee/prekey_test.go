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
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

const testSuite = "signal-v1"

// signedPackage builds one key package signed by the device signing key.
func (e *testEnv) signedPackage(t *testing.T, d *testDevice, operationID, packageID string, oneTime bool, material []byte, expiresAt int64) *pbdevice.KeyPackage {
	t.Helper()
	input, err := e2eesig.KeyPackageSigningInput(e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      d.userID,
		OperationID: operationID,
		IssuedAt:    e.now,
		ExpiresAt:   expiresAt,
	}, d.deviceID, packageID, "signal", testSuite, oneTime, material, d.keyVersion)
	if err != nil {
		t.Fatalf("build key package input: %v", err)
	}
	return &pbdevice.KeyPackage{
		DeviceID:              d.deviceID,
		KeyPackage:            material,
		ExpiresAt:             expiresAt,
		KeyPackageID:          packageID,
		Signature:             ed25519.Sign(d.signingKey, input),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		KeyVersion:            d.keyVersion,
		Protocol:              "signal",
		CipherSuite:           testSuite,
		OneTime:               oneTime,
		IssuedAt:              e.now,
		TenantID:              "tenant-1",
	}
}

func (e *testEnv) upload(t *testing.T, d *testDevice, operationID string, pkgs ...*pbdevice.KeyPackage) (*pbdevice.UploadKeyPackagesResp, error) {
	t.Helper()
	return e.server.UploadKeyPackages(ctxFor(d.userID), &pbdevice.UploadKeyPackagesReq{
		DeviceID:    d.deviceID,
		KeyPackages: pkgs,
		OperationID: operationID,
	})
}

func (e *testEnv) fetch(t *testing.T, requester *testDevice, targetUserID, targetDeviceID, operationID string, oneTime bool) (*pbdevice.FetchKeyPackageResp, error) {
	t.Helper()
	input, err := e2eesig.KeyPackageFetchSigningInput(e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      requester.userID,
		OperationID: operationID,
		IssuedAt:    e.now,
		ExpiresAt:   e.now + 60000,
	}, requester.deviceID, targetUserID, targetDeviceID, "signal", testSuite, oneTime, requester.keyVersion)
	if err != nil {
		t.Fatalf("build fetch input: %v", err)
	}
	return e.server.FetchKeyPackage(ctxFor(requester.userID), &pbdevice.FetchKeyPackageReq{
		UserID:                targetUserID,
		DeviceID:              targetDeviceID,
		OperationID:           operationID,
		Protocol:              "signal",
		CipherSuite:           testSuite,
		OneTime:               oneTime,
		RequesterDeviceID:     requester.deviceID,
		RequesterKeyVersion:   requester.keyVersion,
		Signature:             ed25519.Sign(requester.signingKey, input),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              e.now,
		ExpiresAt:             e.now + 60000,
	})
}

func TestUploadAndFetchRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	resp, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x11, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0x12, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 2 || resp.Rejected != 0 || resp.Remaining != 2 {
		t.Fatalf("unexpected upload result: %+v", resp)
	}

	fetched, err := env.fetch(t, peer, "user-1", "device-1", "op-4", true)
	if err != nil {
		t.Fatalf("FetchKeyPackage: %v", err)
	}
	if fetched.Exhausted || fetched.KeyPackage == nil {
		t.Fatalf("a package must be handed out: %+v", fetched)
	}
	if fetched.Remaining != 1 {
		t.Fatalf("remaining must drop to 1, got %d", fetched.Remaining)
	}
	if len(fetched.KeyPackage.Signature) != ed25519.SignatureSize {
		t.Fatal("the requester must receive the signature so it can verify the material itself")
	}
	if fetched.KeyPackage.KeyPackageID == "" || fetched.KeyPackage.Protocol != "signal" {
		t.Fatalf("the package must carry its identity: %+v", fetched.KeyPackage)
	}
}

func TestUploadRejectsInvalidPackages(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	other := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, owner, "op-1")

	valid := env.signedPackage(t, owner, "op-2", "kp-ok", true, bytesOf(0x21, 32), env.now+60000)

	tampered := env.signedPackage(t, owner, "op-2", "kp-tampered", true, bytesOf(0x22, 32), env.now+60000)
	tampered.KeyPackage = bytesOf(0x23, 32)

	foreign := env.signedPackage(t, other, "op-2", "kp-foreign", true, bytesOf(0x24, 32), env.now+60000)
	foreign.DeviceID = owner.deviceID

	unknownSuite := env.signedPackage(t, owner, "op-2", "kp-suite", true, bytesOf(0x25, 32), env.now+60000)
	unknownSuite.CipherSuite = "unknown-suite"

	expired := env.signedPackage(t, owner, "op-2", "kp-expired", true, bytesOf(0x26, 32), env.now-1)

	wrongTenant := env.signedPackage(t, owner, "op-2", "kp-tenant", true, bytesOf(0x27, 32), env.now+60000)
	wrongTenant.TenantID = "tenant-2"

	wrongKeyVersion := env.signedPackage(t, owner, "op-2", "kp-version", true, bytesOf(0x28, 32), env.now+60000)
	wrongKeyVersion.KeyVersion = 2

	resp, err := env.upload(t, owner, "op-2", valid, tampered, foreign, unknownSuite, expired, wrongTenant, wrongKeyVersion)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 1 {
		t.Fatalf("only the valid package may be accepted, got %d", resp.Accepted)
	}
	if resp.Rejected != 6 || len(resp.Rejections) != 6 {
		t.Fatalf("every invalid package must be rejected with a reason: %+v", resp)
	}
}

func TestUploadRejectsDuplicateIdentifier(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	first, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-1", true, bytesOf(0x31, 32), env.now+60000))
	if err != nil || first.Accepted != 1 {
		t.Fatalf("first upload: %v %+v", err, first)
	}

	again, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x31, 32), env.now+60000))
	if err != nil {
		t.Fatalf("second upload: %v", err)
	}
	if again.Accepted != 0 || again.Rejected != 1 {
		t.Fatalf("a re-uploaded identifier must never create a second copy: %+v", again)
	}

	inOneRequest, err := env.upload(t, owner, "op-4",
		env.signedPackage(t, owner, "op-4", "kp-2", true, bytesOf(0x32, 32), env.now+60000),
		env.signedPackage(t, owner, "op-4", "kp-2", true, bytesOf(0x33, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("third upload: %v", err)
	}
	if inOneRequest.Accepted != 1 || inOneRequest.Rejected != 1 {
		t.Fatalf("a duplicate inside one request must be rejected: %+v", inOneRequest)
	}
}

func TestUploadRequiresADeviceThatMayAct(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	pending := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	env.register(t, pending, "op-2")

	if _, err := env.upload(t, pending, "op-3",
		env.signedPackage(t, pending, "op-3", "kp-1", true, bytesOf(0x41, 32), env.now+60000)); err == nil {
		t.Fatal("a pending device must not upload key material")
	}
}

func TestFetchIsIdempotentPerOperationAndNeverReusesMaterial(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x51, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0x52, 32), env.now+60000),
	); err != nil {
		t.Fatalf("upload: %v", err)
	}

	first, err := env.fetch(t, peer, "user-1", "device-1", "op-4", true)
	if err != nil || first.KeyPackage == nil {
		t.Fatalf("first fetch: %v %+v", err, first)
	}
	// A lost response must be retryable with the same operation ID, and must
	// return the same package instead of consuming a second one.
	retry, err := env.fetch(t, peer, "user-1", "device-1", "op-4", true)
	if err != nil || retry.KeyPackage == nil {
		t.Fatalf("retry: %v %+v", err, retry)
	}
	if retry.KeyPackage.KeyPackageID != first.KeyPackage.KeyPackageID {
		t.Fatalf("a retry must return the same package: %s vs %s",
			retry.KeyPackage.KeyPackageID, first.KeyPackage.KeyPackageID)
	}
	if retry.Remaining != first.Remaining {
		t.Fatalf("a retry must not consume more material: %d vs %d", retry.Remaining, first.Remaining)
	}

	second, err := env.fetch(t, peer, "user-1", "device-1", "op-5", true)
	if err != nil || second.KeyPackage == nil {
		t.Fatalf("second fetch: %v %+v", err, second)
	}
	if second.KeyPackage.KeyPackageID == first.KeyPackage.KeyPackageID {
		t.Fatal("two different operations must never receive the same package")
	}
}

func TestConcurrentFetchNeverIssuesTheSamePackage(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	const total = 8
	pkgs := make([]*pbdevice.KeyPackage, 0, total)
	for i := 0; i < total; i++ {
		pkgs = append(pkgs, env.signedPackage(t, owner, "op-3",
			"kp-"+string(rune('a'+i)), true, bytesOf(byte(0x60+i), 32), env.now+60000))
	}
	if _, err := env.upload(t, owner, "op-3", pkgs...); err != nil {
		t.Fatalf("upload: %v", err)
	}

	var wg sync.WaitGroup
	results := make([]string, total)
	errs := make([]error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := env.fetch(t, peer, "user-1", "device-1", "op-fetch-"+string(rune('a'+i)), true)
			if err != nil {
				errs[i] = err
				return
			}
			if resp.KeyPackage != nil {
				results[i] = resp.KeyPackage.KeyPackageID
			}
		}(i)
	}
	wg.Wait()

	seen := map[string]bool{}
	for i := 0; i < total; i++ {
		if errs[i] != nil {
			t.Fatalf("fetch %d: %v", i, errs[i])
		}
		if results[i] == "" {
			t.Fatalf("fetch %d received nothing", i)
		}
		if seen[results[i]] {
			t.Fatalf("package %s was handed out twice", results[i])
		}
		seen[results[i]] = true
	}
	if len(seen) != total {
		t.Fatalf("expected %d distinct packages, got %d", total, len(seen))
	}
}

func TestFetchReportsExhaustionWithoutError(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	resp, err := env.fetch(t, peer, "user-1", "device-1", "op-3", true)
	if err != nil {
		t.Fatalf("exhaustion must be a recoverable state, not an error: %v", err)
	}
	if !resp.Exhausted || resp.KeyPackage != nil {
		t.Fatalf("an empty inventory must report exhaustion: %+v", resp)
	}
}

func TestExpiredPackageIsNeverHandedOut(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x71, 32), env.now+1000)); err != nil {
		t.Fatalf("upload: %v", err)
	}
	env.now += 5000

	resp, err := env.fetch(t, peer, "user-1", "device-1", "op-4", true)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if !resp.Exhausted {
		t.Fatalf("an expired package must never be handed out: %+v", resp)
	}
}

func TestFetchRejectsAnUnauthorizedRequester(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	first := newTestDevice(t, "user-2", "device-2", 2)
	pending := newTestDevice(t, "user-2", "device-3", 3)
	env.register(t, owner, "op-1")
	env.register(t, first, "op-2")
	env.register(t, pending, "op-3")

	if _, err := env.upload(t, owner, "op-4",
		env.signedPackage(t, owner, "op-4", "kp-1", true, bytesOf(0x81, 32), env.now+60000)); err != nil {
		t.Fatalf("upload: %v", err)
	}

	if _, err := env.fetch(t, pending, "user-1", "device-1", "op-5", true); err == nil {
		t.Fatal("a pending device must not receive key material")
	}

	// A signature from another key must not pass either.
	input, err := e2eesig.KeyPackageFetchSigningInput(env.header(first.userID, "op-6"),
		first.deviceID, "user-1", "device-1", "signal", testSuite, true, first.keyVersion)
	if err != nil {
		t.Fatalf("build fetch input: %v", err)
	}
	if _, err := env.server.FetchKeyPackage(ctxFor(first.userID), &pbdevice.FetchKeyPackageReq{
		UserID:                "user-1",
		DeviceID:              "device-1",
		OperationID:           "op-6",
		Protocol:              "signal",
		CipherSuite:           testSuite,
		OneTime:               true,
		RequesterDeviceID:     first.deviceID,
		RequesterKeyVersion:   first.keyVersion,
		Signature:             ed25519.Sign(pending.signingKey, input),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              env.now,
		ExpiresAt:             env.now + 60000,
	}); err == nil {
		t.Fatal("a fetch signed by another key must be refused")
	}
}

func TestRevocationRemovesTheInventoryOfTheDevice(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	peer := newTestDevice(t, "user-2", "device-3", 3)
	env.register(t, owner, "op-1")
	pending := env.register(t, second, "op-2")
	if _, err := env.authorize(t, owner, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize: %v", err)
	}
	env.register(t, peer, "op-4")

	if _, err := env.upload(t, second, "op-5",
		env.signedPackage(t, second, "op-5", "kp-1", true, bytesOf(0x91, 32), env.now+60000)); err != nil {
		t.Fatalf("upload: %v", err)
	}
	if _, err := env.fetch(t, peer, "user-1", "device-2", "op-6", true); err != nil {
		t.Fatalf("fetch before revocation: %v", err)
	}

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-7"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	if _, err := env.fetch(t, peer, "user-1", "device-2", "op-8", true); err == nil {
		t.Fatal("a revoked device must not offer key material")
	}
	remaining, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-2", env.now)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("the inventory of a revoked device must be gone, %d left", remaining)
	}
}

func TestUploadRespectsTheConfiguredCapacity(t *testing.T) {
	env := newTestEnv(t)
	env.server.config.RpcConfig.MaxKeyPackagesPerDevice = 2
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	resp, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-1", true, bytesOf(0xa1, 32), env.now+60000),
		env.signedPackage(t, owner, "op-2", "kp-2", true, bytesOf(0xa2, 32), env.now+60000),
		env.signedPackage(t, owner, "op-2", "kp-3", true, bytesOf(0xa3, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if resp.Accepted != 2 || resp.Rejected != 1 {
		t.Fatalf("the capacity limit must be enforced: %+v", resp)
	}
	if resp.Remaining != 2 {
		t.Fatalf("remaining must report the stored inventory: %+v", resp)
	}
}

func TestUploadRateLimitIsEnforced(t *testing.T) {
	env := newTestEnv(t)
	env.server.config.RpcConfig.KeyPackageUploadsPerMinute = 1
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	if _, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-1", true, bytesOf(0xb1, 32), env.now+60000)); err != nil {
		t.Fatalf("first upload: %v", err)
	}
	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0xb2, 32), env.now+60000)); err == nil {
		t.Fatal("the second upload in the same window must be refused")
	}
}
