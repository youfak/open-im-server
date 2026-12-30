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

const now = int64(1700000000000)

func device(userID, deviceID string, state TrustState, version int64) *Device {
	return &Device{
		UserID: userID, DeviceID: deviceID, TrustState: state,
		TrustVersion: version, KeyVersion: 1,
		SigningPublicKey: []byte{1}, IdentityPublicKey: []byte{2},
	}
}

func TestBootstrapIsClaimedExactlyOnce(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	claimed, err := store.BootstrapAccount(ctx, "user-1", now)
	if err != nil || !claimed {
		t.Fatalf("the first caller must claim the account: claimed=%v err=%v", claimed, err)
	}
	claimed, err = store.BootstrapAccount(ctx, "user-1", now+1)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if claimed {
		t.Fatal("an account that already has a device history must never be bootstrapped again")
	}
}

func TestConcurrentBootstrapHasOneWinner(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	const n = 16
	var wg sync.WaitGroup
	results := make([]bool, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			claimed, err := store.BootstrapAccount(ctx, "user-1", now)
			if err != nil {
				t.Errorf("BootstrapAccount: %v", err)
				return
			}
			results[i] = claimed
		}(i)
	}
	wg.Wait()

	winners := 0
	for _, claimed := range results {
		if claimed {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("exactly one caller may win, got %d", winners)
	}
}

func TestTerminalDeviceRefusesEveryWrite(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.InsertDevice(ctx, device("user-1", "device-1", TrustStateRevoked, 3)); err != nil {
		t.Fatalf("InsertDevice: %v", err)
	}
	// A revoked credential must never be reactivated, not even by a write that
	// carries a newer trust version.
	if err := store.UpdateDevice(ctx, device("user-1", "device-1", TrustStateTrusted, 99)); !errors.Is(err, ErrTerminal) {
		t.Fatalf("a terminal device must refuse every write, got %v", err)
	}
	// It must never be re-created either.
	if err := store.InsertDevice(ctx, device("user-1", "device-1", TrustStatePending, 1)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a device that already exists must not be re-created, got %v", err)
	}
}

func TestStaleTrustVersionIsRefused(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.InsertDevice(ctx, device("user-1", "device-1", TrustStateTrusted, 5)); err != nil {
		t.Fatalf("InsertDevice: %v", err)
	}
	if err := store.UpdateDevice(ctx, device("user-1", "device-1", TrustStateTrusted, 4)); !errors.Is(err, ErrConflict) {
		t.Fatalf("a stale trust version must be refused, got %v", err)
	}
	if err := store.UpdateDevice(ctx, device("user-1", "device-1", TrustStateTrusted, 5)); err != nil {
		t.Fatalf("an equal trust version must be accepted: %v", err)
	}
}

func TestTrustRecordVersionsAreMonotonic(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	first := &TrustRecord{UserID: "user-1", DeviceID: "device-1", Version: 2, TrustState: TrustStateTrusted}
	if err := store.AppendTrustRecord(ctx, first); err != nil {
		t.Fatalf("AppendTrustRecord: %v", err)
	}
	if err := store.AppendTrustRecord(ctx, &TrustRecord{UserID: "user-1", DeviceID: "device-1", Version: 2}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a repeated trust version must be refused, got %v", err)
	}
	if err := store.AppendTrustRecord(ctx, &TrustRecord{UserID: "user-1", DeviceID: "device-1", Version: 3}); err != nil {
		t.Fatalf("a newer trust version must be accepted: %v", err)
	}
}

func TestChallengeIsSingleUseAndExpires(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	challenge := &Challenge{
		ChallengeID: "c-1", UserID: "user-1", RequestingDeviceID: "device-2",
		IssuedAt: now, ExpiresAt: now + 1000, Nonce: []byte{1, 2, 3},
	}
	if err := store.InsertChallenge(ctx, challenge); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}
	if err := store.InsertChallenge(ctx, challenge); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a challenge ID must be unique, got %v", err)
	}

	if _, err := store.ConsumeChallenge(ctx, "c-1", "device-1", now); err != nil {
		t.Fatalf("the first consumption must succeed: %v", err)
	}
	if _, err := store.ConsumeChallenge(ctx, "c-1", "device-1", now); !errors.Is(err, ErrChallengeUsed) {
		t.Fatalf("a consumed challenge must never be consumed again, got %v", err)
	}

	expired := &Challenge{ChallengeID: "c-2", UserID: "user-1", IssuedAt: now, ExpiresAt: now + 10}
	if err := store.InsertChallenge(ctx, expired); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}
	if _, err := store.ConsumeChallenge(ctx, "c-2", "device-1", now+100); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("an expired challenge must be refused, got %v", err)
	}
	if _, err := store.ConsumeChallenge(ctx, "missing", "device-1", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown challenge must be reported as not found, got %v", err)
	}
}

func TestConcurrentChallengeConsumptionHasOneWinner(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.InsertChallenge(ctx, &Challenge{
		ChallengeID: "c-1", UserID: "user-1", IssuedAt: now, ExpiresAt: now + 1000,
	}); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}

	const n = 8
	var wg sync.WaitGroup
	successes := make([]bool, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := store.ConsumeChallenge(ctx, "c-1", "device-1", now); err == nil {
				successes[i] = true
			}
		}(i)
	}
	wg.Wait()

	winners := 0
	for _, ok := range successes {
		if ok {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("a single-use challenge must have exactly one winner, got %d", winners)
	}
}

func TestDirectoryRollbackIsRefused(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	if err := store.UpsertDirectoryEntry(ctx, &DirectoryEntry{
		UserID: "user-1", DeviceID: "device-1", DirectoryVersion: 5, Sequence: 1,
	}); err != nil {
		t.Fatalf("UpsertDirectoryEntry: %v", err)
	}
	if err := store.UpsertDirectoryEntry(ctx, &DirectoryEntry{
		UserID: "user-1", DeviceID: "device-1", DirectoryVersion: 4, Sequence: 2,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a rolled back directory entry must be refused, got %v", err)
	}

	entries, hasMore, err := store.DirectoryEntries(ctx, "user-1", 0, 10)
	if err != nil {
		t.Fatalf("DirectoryEntries: %v", err)
	}
	if len(entries) != 1 || entries[0].DirectoryVersion != 5 || hasMore {
		t.Fatalf("the stored entry must be unchanged: %+v", entries)
	}
}

func TestTokenCannotBeReboundToAnotherDevice(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	binding := &TokenBinding{UserID: "user-1", PlatformID: 1, TokenID: "jti-1", Token: "token-1", DeviceID: "device-1", BoundAt: now}
	if err := store.BindToken(ctx, binding); err != nil {
		t.Fatalf("BindToken: %v", err)
	}
	// Re-binding the same token to another device would let a revoked device
	// borrow a live token.
	other := *binding
	other.DeviceID = "device-2"
	if err := store.BindToken(ctx, &other); !errors.Is(err, ErrConflict) {
		t.Fatalf("a token must never be re-bound to another device, got %v", err)
	}

	deviceID, err := store.DeviceForToken(ctx, "user-1", 1, "jti-1")
	if err != nil || deviceID != "device-1" {
		t.Fatalf("DeviceForToken = %q, %v", deviceID, err)
	}
	if _, err := store.DeviceForToken(ctx, "user-1", 1, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unbound token must be reported as not found, got %v", err)
	}
}

func TestReturnedRecordsAreCopies(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	original := device("user-1", "device-1", TrustStateTrusted, 1)
	if err := store.InsertDevice(ctx, original); err != nil {
		t.Fatalf("InsertDevice: %v", err)
	}

	got, err := store.GetDevice(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	got.TrustState = TrustStateRevoked
	got.SigningPublicKey[0] = 0xFF

	again, err := store.GetDevice(ctx, "user-1", "device-1")
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if again.TrustState != TrustStateTrusted {
		t.Fatal("mutating a returned record must not change the stored one")
	}
	if again.SigningPublicKey[0] == 0xFF {
		t.Fatal("mutating a returned key must not change the stored one")
	}
}
