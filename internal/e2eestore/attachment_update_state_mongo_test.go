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
	"fmt"
	"testing"
)

// TestAttachmentMongoUpdateObjectStateVersionGuard is the regression test for
// the Mongo UpdateObjectState CAS. The interface requires a write to be refused
// with ErrConflict unless its LifecycleVersion is STRICTLY greater than the
// stored one, and two concurrent writers proposing the same next version may
// have at most one winner.
//
// It runs against the real Mongo stack with the same gating as the attachment
// contract suite: E2EESTORE_MONGO_URI must be set (otherwise the test skips),
// every invocation owns a uniquely named database and only that database is
// dropped on cleanup.
func TestAttachmentMongoUpdateObjectStateVersionGuard(t *testing.T) {
	ctx := context.Background()
	store, err := NewAttachmentMongo(contractMongoDatabase(t))
	if err != nil {
		t.Fatalf("new mongo attachment store: %v", err)
	}

	t.Run("equal_version_is_refused", func(t *testing.T) {
		o := newAttachmentObject(contractID(t, "equal"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatalf("create object: %v", err)
		}
		next := *o
		next.State = AttachmentStateActive
		next.ReclaimOrigin = AttachmentReclaimOriginStorageExpiry
		next.StorageExpiresAt = 7777
		next.LifecycleVersion = 2
		next.UpdatedAt = 2000
		if err := store.UpdateObjectState(ctx, &next); err != nil {
			t.Fatalf("advance object to version 2: %v", err)
		}

		equal := *o
		equal.State = AttachmentStateExpired
		equal.LifecycleVersion = 2
		equal.UpdatedAt = 3000
		if err := store.UpdateObjectState(ctx, &equal); !errors.Is(err, ErrConflict) {
			got, getErr := store.GetObject(ctx, o.ObjectID)
			if getErr != nil {
				t.Fatalf("a write whose lifecycle version equals the stored one must be refused with ErrConflict, got %v (reading stored object failed: %v)", err, getErr)
			}
			t.Fatalf("a write whose lifecycle version equals the stored one must be refused with ErrConflict, got %v (stored state=%d version=%d updatedAt=%d)",
				err, got.State, got.LifecycleVersion, got.UpdatedAt)
		}
		got, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatalf("read stored object: %v", err)
		}
		if got.State != AttachmentStateActive || got.LifecycleVersion != 2 || got.UpdatedAt != 2000 {
			t.Fatalf("a refused equal-version write must not change the stored object: %+v", got)
		}
	})

	t.Run("lower_version_is_refused", func(t *testing.T) {
		o := newAttachmentObject(contractID(t, "lower"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatalf("create object: %v", err)
		}
		next := *o
		next.State = AttachmentStateActive
		next.LifecycleVersion = 3
		next.UpdatedAt = 4000
		if err := store.UpdateObjectState(ctx, &next); err != nil {
			t.Fatalf("advance object to version 3: %v", err)
		}

		lower := *o
		lower.State = AttachmentStateDeleted
		lower.LifecycleVersion = 2
		lower.UpdatedAt = 5000
		if err := store.UpdateObjectState(ctx, &lower); !errors.Is(err, ErrConflict) {
			t.Fatalf("a lower lifecycle version must be refused with ErrConflict, got %v", err)
		}
		got, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatalf("read stored object: %v", err)
		}
		if got.State != AttachmentStateActive || got.LifecycleVersion != 3 || got.UpdatedAt != 4000 {
			t.Fatalf("a refused lower-version write must not change the stored object: %+v", got)
		}

		if err := store.UpdateObjectState(ctx, &AttachmentObject{
			ObjectID: contractID(t, "missing"), LifecycleVersion: 9,
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown object must report ErrNotFound, got %v", err)
		}
	})

	t.Run("concurrent_same_version_has_at_most_one_winner", func(t *testing.T) {
		o := newAttachmentObject(contractID(t, "concurrent"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatalf("create object: %v", err)
		}
		const writers = 12
		const rounds = 8
		for round := 0; round < rounds; round++ {
			current, err := store.GetObject(ctx, o.ObjectID)
			if err != nil {
				t.Fatalf("round %d: read stored object: %v", round, err)
			}
			target := current.LifecycleVersion + 1
			errs := runConcurrently(writers, func(i int) error {
				proposal := *current
				proposal.State = AttachmentStateActive
				proposal.LifecycleVersion = target
				proposal.UpdatedAt = int64(10000 + round*100 + i)
				return store.UpdateObjectState(ctx, &proposal)
			})
			successes := 0
			winner := -1
			for i, err := range errs {
				switch {
				case err == nil:
					successes++
					winner = i
				case errors.Is(err, ErrConflict):
				default:
					t.Fatalf("round %d writer %d: expected nil or ErrConflict for version %d, got %v", round, i, target, err)
				}
			}
			if successes != 1 {
				t.Fatalf("round %d: %d of %d concurrent writers proposing lifecycle version %d succeeded; exactly one must win (stored was version=%d)",
					round, successes, writers, target, current.LifecycleVersion)
			}
			got, err := store.GetObject(ctx, o.ObjectID)
			if err != nil {
				t.Fatalf("round %d: read stored object after race: %v", round, err)
			}
			wantUpdatedAt := int64(10000 + round*100 + winner)
			if got.LifecycleVersion != target || got.UpdatedAt != wantUpdatedAt {
				t.Fatalf("round %d: stored object must reflect the single winner: got %s, want version=%d updatedAt=%d",
					round, describeAttachmentObject(got), target, wantUpdatedAt)
			}
		}
	})
}

func describeAttachmentObject(o *AttachmentObject) string {
	if o == nil {
		return "<nil>"
	}
	return fmt.Sprintf("{state=%d version=%d updatedAt=%d reclaimOrigin=%d storageExpiresAt=%d attachmentDestroyAt=%d unreferencedExpiresAt=%d}",
		o.State, o.LifecycleVersion, o.UpdatedAt, o.ReclaimOrigin, o.StorageExpiresAt, o.AttachmentDestroyAt, o.UnreferencedExpiresAt)
}
