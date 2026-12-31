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
	"testing"
)

// TestConsumeChallengeBoundaryIsInclusiveAndExpiresOneMillisecondLater pins the
// exact boundary of the single-use challenge at the storage layer: a
// consumption at now == ExpiresAt is accepted, one at now == ExpiresAt+1 is
// refused as expired, and a refusal leaves the challenge unconsumed.
func TestConsumeChallengeBoundaryIsInclusiveAndExpiresOneMillisecondLater(t *testing.T) {
	store := NewMemory()
	ctx := context.Background()

	atBoundary := &Challenge{
		ChallengeID: "c-boundary", UserID: "user-1", RequestingDeviceID: "device-2",
		IssuedAt: now, ExpiresAt: now + 1000, Nonce: []byte{1, 2, 3},
	}
	if err := store.InsertChallenge(ctx, atBoundary); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}
	consumed, err := store.ConsumeChallenge(ctx, "c-boundary", "device-1", now+1000)
	if err != nil {
		t.Fatalf("a challenge consumed exactly at its expiry must be accepted: %v", err)
	}
	if consumed.ConsumedByDevice != "device-1" || consumed.ConsumedAt != now+1000 {
		t.Fatalf("consumption = (%q, %d), want (%q, %d)",
			consumed.ConsumedByDevice, consumed.ConsumedAt, "device-1", now+1000)
	}

	oneMsLate := &Challenge{
		ChallengeID: "c-late", UserID: "user-1", RequestingDeviceID: "device-2",
		IssuedAt: now, ExpiresAt: now + 1000,
	}
	if err := store.InsertChallenge(ctx, oneMsLate); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}
	if _, err := store.ConsumeChallenge(ctx, "c-late", "device-1", now+1001); !errors.Is(err, ErrChallengeExpired) {
		t.Fatalf("a challenge consumed one millisecond after its expiry must be refused as expired, got %v", err)
	}
	stored, err := store.GetChallenge(ctx, "c-late")
	if err != nil {
		t.Fatalf("GetChallenge: %v", err)
	}
	if stored.Consumed {
		t.Fatal("a challenge refused as expired must stay unconsumed")
	}

	never := &Challenge{
		ChallengeID: "c-never", UserID: "user-1", RequestingDeviceID: "device-2", IssuedAt: now,
	}
	if err := store.InsertChallenge(ctx, never); err != nil {
		t.Fatalf("InsertChallenge: %v", err)
	}
	if _, err := store.ConsumeChallenge(ctx, "c-never", "device-1", now+365*24*60*60*1000); err != nil {
		t.Fatalf("a challenge without an expiry must never expire: %v", err)
	}
}
