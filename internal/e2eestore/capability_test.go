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

package e2eestore

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func capability(userID, deviceID string, version int64) *CapabilityRecord {
	return &CapabilityRecord{
		UserID:                userID,
		DeviceID:              deviceID,
		CapabilityVersion:     version,
		SdkVersion:            "3.8.0",
		ProtocolVersion:       "1",
		MinSecureVersion:      "1",
		MaxSecureVersion:      "2",
		CipherSuite:           "signal-pqxdh-v1",
		Capabilities:          []int32{1, 2},
		Options:               []CapabilityOption{{Name: "openim.option.a", Mandatory: true}},
		IssuedAt:              now,
		ExpiresAt:             now + 86400000,
		KeyVersion:            1,
		Signature:             []byte{9, 9, 9},
		SignatureAlgorithm:    1,
		SignatureInputVersion: "openim.device.sig.v1",
		TenantID:              "tenant-1",
		StoredAt:              now,
	}
}

func TestCapabilityVersionMustStrictlyIncrease(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 5)); err != nil {
		t.Fatalf("the first declaration must be accepted: %v", err)
	}
	// A replayed declaration with the same version must never replace the
	// stored one, and neither must an older one.
	if err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 5)); !errors.Is(err, ErrConflict) {
		t.Fatalf("an equal capability version must be refused, got %v", err)
	}
	if err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 4)); !errors.Is(err, ErrConflict) {
		t.Fatalf("an older capability version must be refused, got %v", err)
	}
	if err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 6)); err != nil {
		t.Fatalf("a strictly newer declaration must be accepted: %v", err)
	}
	got, err := store.GetCapabilities(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.CapabilityVersion != 6 {
		t.Fatalf("the stored declaration must be the newest one, got version %d", got.CapabilityVersion)
	}
}

func TestCapabilityRecordIsScopedToItsAccount(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertCapabilities(ctx, capability("user-2", "device-1", 1)); err != nil {
		t.Fatal(err)
	}

	// A declaration must never be reachable through another account, even when
	// the device identifier is the same.
	if _, err := store.GetCapabilities(ctx, "user-2", "device-9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown device must be ErrNotFound, got %v", err)
	}
	own, err := store.ListCapabilities(ctx, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(own) != 1 || own[0].UserID != "user-1" {
		t.Fatalf("listing must be scoped to the account, got %+v", own)
	}
	other, err := store.ListCapabilities(ctx, "user-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].UserID != "user-2" {
		t.Fatalf("listing must be scoped to the account, got %+v", other)
	}
}

func TestStoredCapabilityRecordIsCopied(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	record := capability("user-1", "device-1", 1)
	if err := store.UpsertCapabilities(ctx, record); err != nil {
		t.Fatal(err)
	}
	// Mutating what the caller handed in, or what it read back, must never
	// change what the store holds.
	record.Capabilities[0] = 99
	record.Signature[0] = 0

	got, err := store.GetCapabilities(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Capabilities[0] != 1 {
		t.Fatalf("the store must keep its own copy of the capabilities, got %v", got.Capabilities)
	}
	if got.Signature[0] != 9 {
		t.Fatalf("the store must keep its own copy of the signature, got %v", got.Signature)
	}
	got.Capabilities[0] = 42
	again, err := store.GetCapabilities(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatal(err)
	}
	if again.Capabilities[0] != 1 {
		t.Fatalf("a read must not hand out the stored slice, got %v", again.Capabilities)
	}
}

func TestConcurrentCapabilityUpsertHasOneWinnerPerVersion(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	const n = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := store.UpsertCapabilities(ctx, capability("user-1", "device-1", 7))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				accepted++
				return
			}
			if !errors.Is(err, ErrConflict) {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("exactly one concurrent declaration of the same version may win, got %d", accepted)
	}
}
