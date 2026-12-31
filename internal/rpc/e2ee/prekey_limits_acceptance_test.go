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
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/tools/errs"
)

// TestUploadRefusesMorePackagesThanTheUploadLimit pins the per-request limit:
// a single upload above it is refused as an argument error and stores nothing,
// while an upload at the limit is accepted.
func TestUploadRefusesMorePackagesThanTheUploadLimit(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxKeyPackagesPerUpload = 2 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	_, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-1", true, bytesOf(0x11, 32), env.now+60000),
		env.signedPackage(t, owner, "op-2", "kp-2", true, bytesOf(0x12, 32), env.now+60000),
		env.signedPackage(t, owner, "op-2", "kp-3", true, bytesOf(0x13, 32), env.now+60000),
	)
	acceptRequireCode(t, "an upload above the per-request limit", err, errs.ErrArgs,
		"too many key packages in one upload")
	if stored, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || stored != 0 {
		t.Fatalf("a refused upload must store nothing, got %d (err %v)", stored, err)
	}

	atLimit, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-4", true, bytesOf(0x14, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-5", true, bytesOf(0x15, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("an upload at the per-request limit must be accepted: %v", err)
	}
	if atLimit.Accepted != 2 || atLimit.Rejected != 0 {
		t.Fatalf("unexpected upload result: %+v", atLimit)
	}
}

// TestUploadRejectsAPackageLargerThanTheByteLimit pins that one oversized
// package is rejected with its reason while a package that fits is accepted.
func TestUploadRejectsAPackageLargerThanTheByteLimit(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxKeyPackageBytes = 16 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	resp, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-big", true, bytesOf(0x21, 32), env.now+60000))
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 0 || resp.Rejected != 1 || len(resp.Rejections) != 1 {
		t.Fatalf("an oversized package must be rejected: %+v", resp)
	}
	if got := resp.Rejections[0].KeyPackageID; got != "kp-big" {
		t.Fatalf("rejected package = %q, want %q", got, "kp-big")
	}
	if got := resp.Rejections[0].Reason; got != "the package is larger than the configured limit" {
		t.Fatalf("reason = %q, want %q", got, "the package is larger than the configured limit")
	}
	if stored, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || stored != 0 {
		t.Fatalf("a rejected package must not be stored, got %d (err %v)", stored, err)
	}

	fits, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-small", true, bytesOf(0x22, 16), env.now+60000))
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if fits.Accepted != 1 || fits.Rejected != 0 {
		t.Fatalf("a package at the byte limit must be accepted: %+v", fits)
	}
}

// TestUploadRejectsAPackageThatOutlivesTheMaximumLifetime pins the lifetime
// bound exactly: a package whose lifetime equals the maximum is accepted and
// one that would outlive it is rejected with its reason.
func TestUploadRejectsAPackageThatOutlivesTheMaximumLifetime(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxKeyPackageTTLMs = 1000 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	resp, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-edge", true, bytesOf(0x31, 32), env.now+1000),
		env.signedPackage(t, owner, "op-2", "kp-long", true, bytesOf(0x32, 32), env.now+5000),
	)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if resp.Accepted != 1 || resp.Rejected != 1 || len(resp.Rejections) != 1 {
		t.Fatalf("only the package within the maximum lifetime may be accepted: %+v", resp)
	}
	if got := resp.Rejections[0].KeyPackageID; got != "kp-long" {
		t.Fatalf("rejected package = %q, want %q", got, "kp-long")
	}
	if got := resp.Rejections[0].Reason; got != "the package would outlive the configured maximum lifetime" {
		t.Fatalf("reason = %q, want %q", got, "the package would outlive the configured maximum lifetime")
	}
}

// TestUploadRefusesPackagesBeyondTheCumulativeDeviceCapacity pins that the
// inventory capacity holds across uploads, not only inside one request.
func TestUploadRefusesPackagesBeyondTheCumulativeDeviceCapacity(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxKeyPackagesPerDevice = 2 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	first, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-1", true, bytesOf(0x41, 32), env.now+60000),
		env.signedPackage(t, owner, "op-2", "kp-2", true, bytesOf(0x42, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if first.Accepted != 2 || first.Rejected != 0 || first.Remaining != 2 {
		t.Fatalf("unexpected first upload result: %+v", first)
	}

	second, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-3", true, bytesOf(0x43, 32), env.now+60000))
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if second.Accepted != 0 || second.Rejected != 1 || second.Remaining != 2 {
		t.Fatalf("the device inventory capacity must hold across uploads: %+v", second)
	}
	if len(second.Rejections) != 1 || second.Rejections[0].Reason != "the inventory of this device is full" {
		t.Fatalf("rejection = %+v, want the full inventory reason", second.Rejections)
	}
	if stored, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || stored != 2 {
		t.Fatalf("stored packages = %d (err %v), want 2", stored, err)
	}
}

// TestCapacityCountsOnlyPackagesThatAreStillAvailable pins that an expired
// package does not occupy the device capacity.
func TestCapacityCountsOnlyPackagesThatAreStillAvailable(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.MaxKeyPackagesPerDevice = 2 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, owner, "op-1")

	first, err := env.upload(t, owner, "op-2",
		env.signedPackage(t, owner, "op-2", "kp-short", true, bytesOf(0x51, 32), env.now+1000))
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if first.Accepted != 1 || first.Remaining != 1 {
		t.Fatalf("unexpected upload result: %+v", first)
	}

	env.now += 5000
	if available, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || available != 0 {
		t.Fatalf("the expired package must no longer count as available, got %d (err %v)", available, err)
	}

	second, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x52, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0x53, 32), env.now+60000),
	)
	if err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}
	if second.Accepted != 2 || second.Rejected != 0 || second.Remaining != 2 {
		t.Fatalf("an expired package must not occupy the capacity: %+v", second)
	}
}

// TestFetchRateLimitRefusesTheSecondFetchInTheWindow pins the per-device fetch
// limiter and that a rate limited fetch consumes no key material.
func TestFetchRateLimitRefusesTheSecondFetchInTheWindow(t *testing.T) {
	env := acceptEnv(t, func(cfg *config.E2EE) { cfg.KeyPackageFetchesPerMinute = 1 })
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")
	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x61, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0x62, 32), env.now+60000),
	); err != nil {
		t.Fatalf("upload: %v", err)
	}

	first, err := env.fetch(t, peer, "user-1", "device-1", "op-4", true)
	if err != nil || first.KeyPackage == nil {
		t.Fatalf("first fetch: %v %+v", err, first)
	}
	if first.Remaining != 1 {
		t.Fatalf("remaining after one fetch = %d, want 1", first.Remaining)
	}

	_, err = env.fetch(t, peer, "user-1", "device-1", "op-5", true)
	acceptRequireCode(t, "a fetch above the per-device rate limit", err, errs.ErrNoPermission,
		"too many fetches from this device; retry later")
	if available, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || available != 1 {
		t.Fatalf("a rate limited fetch must not consume material, %d left (err %v)", available, err)
	}
}

// TestConcurrentRetriesOfOneFetchOperationShareTheSamePackage pins that
// concurrent retries of one fetch operation all succeed, all receive the
// package that operation already claimed, and consume exactly one package.
func TestConcurrentRetriesOfOneFetchOperationShareTheSamePackage(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")
	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-a", true, bytesOf(0x71, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-b", true, bytesOf(0x72, 32), env.now+60000),
	); err != nil {
		t.Fatalf("upload: %v", err)
	}

	// The per-device fetch limiter is created lazily on the first fetch
	// (prekey.go fetchLimiter) without synchronisation, which is a known
	// pre-existing data race that the pre-existing concurrent fetch test already
	// reproduces. It is created here, before the goroutines start, so this guard
	// exercises the per-operation retry rule and not that unrelated race.
	if env.server.fetchLimiter(env.now) == nil {
		t.Fatal("the fetch limiter must be available")
	}

	const (
		retries = 8
		opID    = "op-fetch-shared"
	)
	var wg sync.WaitGroup
	ids := make([]string, retries)
	remaining := make([]int32, retries)
	errList := make([]error, retries)
	for i := 0; i < retries; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := env.fetch(t, peer, "user-1", "device-1", opID, true)
			if err != nil {
				errList[i] = err
				return
			}
			if resp.KeyPackage != nil {
				ids[i] = resp.KeyPackage.KeyPackageID
			}
			remaining[i] = resp.Remaining
		}(i)
	}
	wg.Wait()

	for i := 0; i < retries; i++ {
		if errList[i] != nil {
			t.Fatalf("retry %d: %v", i, errList[i])
		}
		if ids[i] == "" {
			t.Fatalf("retry %d received no package", i)
		}
		if ids[i] != ids[0] {
			t.Fatalf("retry %d received %s, want the package %s the operation already claimed", i, ids[i], ids[0])
		}
		if remaining[i] != 1 {
			t.Fatalf("retry %d reported %d remaining, want 1", i, remaining[i])
		}
	}
	if available, err := env.store.CountAvailableKeyPackages(context.Background(), "user-1", "device-1", env.now); err != nil || available != 1 {
		t.Fatalf("one operation may consume only one package, %d left (err %v)", available, err)
	}

	next, err := env.fetch(t, peer, "user-1", "device-1", "op-fetch-next", true)
	if err != nil || next.KeyPackage == nil {
		t.Fatalf("next fetch: %v %+v", err, next)
	}
	if next.KeyPackage.KeyPackageID == ids[0] {
		t.Fatal("a different operation must never receive the package another operation claimed")
	}
	if next.KeyPackage.KeyPackageID != "kp-b" && next.KeyPackage.KeyPackageID != "kp-a" {
		t.Fatalf("unexpected package %q", next.KeyPackage.KeyPackageID)
	}
	if next.Remaining != 0 {
		t.Fatalf("remaining after the second package was claimed = %d, want 0", next.Remaining)
	}
}
