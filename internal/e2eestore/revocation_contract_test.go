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

func contractRevocation(userID string, directoryVersion int64, operationID string, targets ...RevocationTarget) *Revocation {
	return &Revocation{
		UserID:                   userID,
		DirectoryVersion:         directoryVersion,
		RevokedByDeviceID:        "device-1",
		AuthorizingKeyVersion:    1,
		SignedTargetDeviceID:     "device-2",
		Reason:                   "lost",
		RevokedAt:                1000,
		RevokesTrust:             true,
		ExpectedDirectoryVersion: directoryVersion - 1,
		Signature:                []byte{1, 2, 3},
		SignatureAlgorithm:       1,
		SignatureInputVersion:    "openim.device.sig.v1",
		TenantID:                 "tenant-1",
		OperationID:              operationID,
		IssuedAt:                 1000,
		ExpiresAt:                5000,
		Targets:                  targets,
	}
}

// TestRevocationEvidenceContract runs the evidence rules against every backend:
// the log is append-only, one directory version belongs to exactly one
// operation, a page never splits an operation, and a caller only ever receives
// what it has not seen yet.
func TestRevocationEvidenceContract(t *testing.T) {
	for _, backend := range contractBackends(t) {
		backend := backend
		t.Run(backend.name, func(t *testing.T) {
			ctx := context.Background()
			store := backend.open(t)
			userID := contractID(t, "user")

			if err := store.AppendRevocation(ctx, contractRevocation(userID, 5, "op-1",
				RevocationTarget{DeviceID: "device-2", TrustVersion: 2})); err != nil {
				t.Fatalf("AppendRevocation: %v", err)
			}
			if err := store.AppendRevocation(ctx, contractRevocation(userID, 5, "op-2")); !errors.Is(err, ErrDuplicate) {
				t.Fatalf("a second record for the same directory version = %v, want ErrDuplicate", err)
			}
			if err := store.AppendRevocation(ctx, contractRevocation(userID, 7, "op-3",
				RevocationTarget{DeviceID: "device-2", TrustVersion: 3},
				RevocationTarget{DeviceID: "device-3", TrustVersion: 2})); err != nil {
				t.Fatalf("AppendRevocation: %v", err)
			}

			all, hasMore, err := store.Revocations(ctx, userID, 0, 0)
			if err != nil {
				t.Fatalf("Revocations: %v", err)
			}
			if hasMore {
				t.Fatal("an unbounded read must report that nothing remains")
			}
			if len(all) != 2 || all[0].DirectoryVersion != 5 || all[1].DirectoryVersion != 7 {
				t.Fatalf("records = %+v, want the two operations oldest first", all)
			}
			if len(all[1].Targets) != 2 {
				t.Fatalf("every device of one operation must come back together, got %d", len(all[1].Targets))
			}
			if all[0].OperationID != "op-1" || all[0].TenantID != "tenant-1" ||
				all[0].SignatureInputVersion != "openim.device.sig.v1" ||
				all[0].ExpectedDirectoryVersion != 4 || all[0].AuthorizingKeyVersion != 1 ||
				len(all[0].Signature) != 3 {
				t.Fatalf("the evidence must round trip unchanged: %+v", all[0])
			}

			catchUp, hasMore, err := store.Revocations(ctx, userID, 5, 0)
			if err != nil {
				t.Fatalf("Revocations: %v", err)
			}
			if len(catchUp) != 1 || catchUp[0].DirectoryVersion != 7 || hasMore {
				t.Fatalf("catching up from version 5 returned %+v, hasMore %v", catchUp, hasMore)
			}

			page, hasMore, err := store.Revocations(ctx, userID, 0, 1)
			if err != nil {
				t.Fatalf("Revocations: %v", err)
			}
			if len(page) != 1 || page[0].DirectoryVersion != 5 || !hasMore {
				t.Fatalf("a page of one operation returned %+v, hasMore %v", page, hasMore)
			}

			other, _, err := store.Revocations(ctx, contractID(t, "other"), 0, 0)
			if err != nil {
				t.Fatalf("Revocations: %v", err)
			}
			if len(other) != 0 {
				t.Fatalf("another account must never see this evidence, got %+v", other)
			}

			page[0].Reason = "changed"
			again, _, err := store.Revocations(ctx, userID, 0, 1)
			if err != nil {
				t.Fatalf("Revocations: %v", err)
			}
			if again[0].Reason != "lost" {
				t.Fatal("a returned record must not alias the stored one")
			}
		})
	}
}
