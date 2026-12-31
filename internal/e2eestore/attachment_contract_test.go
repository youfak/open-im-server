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

// This file asserts the rules of the AttachmentStore interface against every
// implementation. The tests in attachment_test.go and
// attachment_reference_identity_test.go only exercise AttachmentMemory while
// deployments run AttachmentMongo, so every rule the interface requires is
// exercised here against both backends and the Mongo storage boundary is
// checked on the raw documents.
//
// Like contract_test.go, the Mongo backend is gated by E2EESTORE_MONGO_URI and
// runs in a database whose name is unique to one test invocation, which is the
// only database dropped when the test ends.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// attachmentContractBackend is one AttachmentStore implementation under test.
type attachmentContractBackend struct {
	name string
	open func(t *testing.T) AttachmentStore
}

func attachmentContractBackends(t *testing.T) []attachmentContractBackend {
	t.Helper()
	backends := []attachmentContractBackend{{
		name: "memory",
		open: func(*testing.T) AttachmentStore { return NewAttachmentMemory() },
	}}
	if os.Getenv(contractMongoURIVar) == "" {
		t.Logf("%s is not set: the Mongo attachment backend is NOT exercised by this run", contractMongoURIVar)
		return backends
	}
	backends = append(backends, attachmentContractBackend{
		name: "mongo",
		open: func(t *testing.T) AttachmentStore {
			store, err := NewAttachmentMongo(contractMongoDatabase(t))
			if err != nil {
				t.Fatalf("new mongo attachment store: %v", err)
			}
			return store
		},
	})
	return backends
}

// TestAttachmentStoreContract runs the same rule suite against every backend.
func TestAttachmentStoreContract(t *testing.T) {
	for _, backend := range attachmentContractBackends(t) {
		backend := backend
		t.Run(backend.name, func(t *testing.T) {
			runAttachmentStoreContract(t, backend)
		})
	}
}

func runAttachmentStoreContract(t *testing.T, backend attachmentContractBackend) {
	ctx := context.Background()

	// T10.5: the lifecycle event version comes from a single monotonic
	// sequence, so a device can apply events in order and a caller whose
	// cursor falls behind the retained window can be told to take a snapshot.
	t.Run("lifecycle_cursor_pages_and_reports_the_oldest_version", func(t *testing.T) {
		store := backend.open(t)
		oldest, err := store.OldestLifecycleVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if oldest != 0 {
			t.Fatalf("an empty stream must report 0, got %d", oldest)
		}
		for i := 0; i < 5; i++ {
			if _, err := store.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
				ObjectID:         "obj-1",
				Kind:             1,
				OccurredAt:       int64(i),
				LifecycleVersion: 500,
			}); err != nil {
				t.Fatal(err)
			}
		}
		oldest, err = store.OldestLifecycleVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if oldest != 1 {
			t.Fatalf("the oldest retained version must be 1, got %d", oldest)
		}
		page, hasMore, err := store.ListLifecycleEvents(ctx, 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) != 2 || !hasMore {
			t.Fatalf("first page must hold 2 events and report more, got %d hasMore=%v", len(page), hasMore)
		}
		if page[0].LifecycleVersion != 1 || page[1].LifecycleVersion != 2 {
			t.Fatalf("the store must assign versions from the monotonic sequence, got %d then %d",
				page[0].LifecycleVersion, page[1].LifecycleVersion)
		}
		rest, hasMore, err := store.ListLifecycleEvents(ctx, 2, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(rest) != 3 || hasMore {
			t.Fatalf("the second page must hold the remaining 3 events without more, got %d hasMore=%v", len(rest), hasMore)
		}
		if rest[0].LifecycleVersion != 3 || rest[2].LifecycleVersion != 5 {
			t.Fatalf("versions must continue 3..5, got %d..%d", rest[0].LifecycleVersion, rest[2].LifecycleVersion)
		}
		none, hasMore, err := store.ListLifecycleEvents(ctx, 5, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(none) != 0 || hasMore {
			t.Fatalf("a cursor at the newest version must return nothing, got %d hasMore=%v", len(none), hasMore)
		}
	})

	t.Run("lifecycle_versions_are_strictly_increasing_under_concurrency", func(t *testing.T) {
		store := backend.open(t)
		const writers = 8
		const perWriter = 25
		assigned := make([][]int64, writers)
		errs := runConcurrently(writers, func(w int) error {
			versions := make([]int64, 0, perWriter)
			for i := 0; i < perWriter; i++ {
				e, err := store.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
					ObjectID: "obj-1", Kind: 2, OccurredAt: int64(i),
				})
				if err != nil {
					return err
				}
				versions = append(versions, e.LifecycleVersion)
			}
			assigned[w] = versions
			return nil
		})
		for w, err := range errs {
			if err != nil {
				t.Fatalf("writer %d: %v", w, err)
			}
		}
		events, _, err := store.ListLifecycleEvents(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != writers*perWriter {
			t.Fatalf("every event must be stored, got %d", len(events))
		}
		for i := 1; i < len(events); i++ {
			if events[i].LifecycleVersion <= events[i-1].LifecycleVersion {
				t.Fatalf("versions must strictly increase, %d then %d",
					events[i-1].LifecycleVersion, events[i].LifecycleVersion)
			}
		}
		seen := make(map[int64]bool, writers*perWriter)
		for w, versions := range assigned {
			for _, v := range versions {
				if seen[v] {
					t.Fatalf("two concurrent callers received the same lifecycle version %d (writer %d)", v, w)
				}
				seen[v] = true
			}
		}
	})

	t.Run("lifecycle_event_fields_round_trip", func(t *testing.T) {
		store := backend.open(t)
		input := &AttachmentLifecycleEvent{
			ObjectID:         "obj-1",
			Kind:             3,
			OccurredAt:       1500,
			ConversationID:   "conv-1",
			Seq:              7,
			ReferenceID:      "ref-1",
			AttachmentID:     "att-1",
			ClientMsgID:      "cm-1",
			StorageExpiresAt: 9000,
			DestroyVersion:   4,
			Reason:           "destruction",
			RequestID:        "req-1",
		}
		stored, err := store.AppendLifecycleEvent(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		if stored.LifecycleVersion <= 0 {
			t.Fatalf("an event must be assigned a positive version, got %d", stored.LifecycleVersion)
		}
		list, _, err := store.ListLifecycleEvents(ctx, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("one event must be stored, got %d", len(list))
		}
		got := list[0]
		if got.ObjectID != input.ObjectID || got.Kind != input.Kind || got.OccurredAt != input.OccurredAt ||
			got.ConversationID != input.ConversationID || got.Seq != input.Seq ||
			got.ReferenceID != input.ReferenceID || got.AttachmentID != input.AttachmentID ||
			got.ClientMsgID != input.ClientMsgID || got.StorageExpiresAt != input.StorageExpiresAt ||
			got.DestroyVersion != input.DestroyVersion || got.Reason != input.Reason ||
			got.RequestID != input.RequestID || got.LifecycleVersion != stored.LifecycleVersion {
			t.Fatalf("the stored event lost a field: %+v", got)
		}
	})

	t.Run("usage_accumulates_without_a_file_type_dimension", func(t *testing.T) {
		store := backend.open(t)
		scope := contractID(t, "user:usage")
		if _, err := store.GetUsage(ctx, scope, "2026-12-31"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown usage bucket must report ErrNotFound, got %v", err)
		}
		delta := &AttachmentUsage{
			Scope: scope, Day: "2026-12-31",
			AddedBytes: 10, ReleasedBytes: 3, ObjectCount: 2,
			OrphanedObjects: 1, OrphanedBytes: 4,
			PendingUploads: 1, HistoricalVersionBytes: 7,
		}
		if err := store.AddUsage(ctx, delta); err != nil {
			t.Fatal(err)
		}
		if err := store.AddUsage(ctx, delta); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetUsage(ctx, scope, "2026-12-31")
		if err != nil {
			t.Fatal(err)
		}
		if got.AddedBytes != 20 || got.ReleasedBytes != 6 || got.ObjectCount != 4 ||
			got.OrphanedObjects != 2 || got.OrphanedBytes != 8 ||
			got.PendingUploads != 2 || got.HistoricalVersionBytes != 14 {
			t.Fatalf("usage must accumulate every delta, got %+v", got)
		}
		other, err := store.GetUsage(ctx, scope, "2026-12-30")
		if !errors.Is(err, ErrNotFound) || other != nil {
			t.Fatalf("another day must stay a separate bucket, got %+v err=%v", other, err)
		}

		const writers = 8
		const perWriter = 5
		concurrentScope := contractID(t, "user:concurrent")
		errs := runConcurrently(writers, func(int) error {
			for i := 0; i < perWriter; i++ {
				if err := store.AddUsage(ctx, &AttachmentUsage{
					Scope: concurrentScope, Day: "2026-12-31",
					AddedBytes: 1, ObjectCount: 1,
				}); err != nil {
					return err
				}
			}
			return nil
		})
		for w, err := range errs {
			if err != nil {
				t.Fatalf("writer %d: %v", w, err)
			}
		}
		sum, err := store.GetUsage(ctx, concurrentScope, "2026-12-31")
		if err != nil {
			t.Fatal(err)
		}
		if sum.AddedBytes != writers*perWriter || sum.ObjectCount != writers*perWriter {
			t.Fatalf("concurrent increments must not be lost, got %+v", sum)
		}
	})

	// T10.1: the object record keeps the exact storage location, the object
	// reference is unique across the deployment, and the identifiers are
	// server generated.
	t.Run("object_records_its_exact_storage_location", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Provider != "minio" || got.Bucket != "bucket-a" ||
			got.ObjectKey != "objects/"+o.ObjectID || got.VersionID != "v-1" {
			t.Fatalf("storage location was not preserved: %+v", got)
		}
		if got.OwnerUserID != "user-a" || got.OwnerDeviceID != "dev-1" ||
			got.ContainerVersion != 1 || got.CiphertextLength != 214 ||
			got.ChunkSize != 65536 || got.Role != 1 || got.LifecycleVersion != 1 {
			t.Fatalf("object metadata was not preserved: %+v", got)
		}
		if !identifierShape.MatchString(got.AttachmentID) {
			t.Fatalf("the attachment identifier must be 32 hex characters, got %q", got.AttachmentID)
		}
		if _, err := store.GetObject(ctx, contractID(t, "missing")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown object must report ErrNotFound, got %v", err)
		}
	})

	t.Run("create_object_refuses_another_account_and_duplicate", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		before, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.CreateObject(ctx, newAttachmentObject(o.ObjectID, "user-b")); !errors.Is(err, ErrObjectOwnedByAnotherAccount) {
			t.Fatalf("a client must never be able to reference an object another user uploaded, got %v", err)
		}
		if err := store.CreateObject(ctx, newAttachmentObject(o.ObjectID, "user-a")); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("the same owner must get ErrDuplicate, got %v", err)
		}
		after, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if after.OwnerUserID != before.OwnerUserID || after.AttachmentID != before.AttachmentID {
			t.Fatalf("a refused create must not overwrite the stored object: before=%+v after=%+v", before, after)
		}
	})

	t.Run("create_object_refuses_a_supplied_attachment_id", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		o.AttachmentID = "0123456789abcdef0123456789abcdef"
		if err := store.CreateObject(ctx, o); !errors.Is(err, ErrAttachmentIDNotServerGenerated) {
			t.Fatalf("a supplied attachment identifier must be refused, got %v", err)
		}
		if _, err := store.GetObject(ctx, o.ObjectID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a refused create must not store the object, got %v", err)
		}
	})

	// T10.1 / T10.3: a state write must carry a strictly greater
	// lifecycleVersion, so a stale snapshot restored from a backup can never
	// roll an object back into a downloadable state.
	t.Run("state_write_requires_a_strictly_greater_lifecycle_version", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		next := *o
		next.State = AttachmentStateActive
		next.ReclaimOrigin = AttachmentReclaimOriginStorageExpiry
		next.StorageExpiresAt = 7777
		next.LifecycleVersion = 2
		next.UpdatedAt = 2000
		if err := store.UpdateObjectState(ctx, &next); err != nil {
			t.Fatal(err)
		}

		equal := *o
		equal.State = AttachmentStateExpired
		equal.LifecycleVersion = 2
		equal.UpdatedAt = 3000
		err := store.UpdateObjectState(ctx, &equal)
		if !errors.Is(err, ErrConflict) {
			got, getErr := store.GetObject(ctx, o.ObjectID)
			if getErr != nil {
				t.Fatalf("a write whose lifecycle version equals the stored one must be refused with ErrConflict, got %v (reading the stored object failed: %v)", err, getErr)
			}
			t.Fatalf("a write whose lifecycle version equals the stored one must be refused with ErrConflict, got %v (stored state=%d version=%d updatedAt=%d)",
				err, got.State, got.LifecycleVersion, got.UpdatedAt)
		}

		stale := *o
		stale.State = AttachmentStateDeleted
		stale.LifecycleVersion = 1
		stale.UpdatedAt = 1000
		if err := store.UpdateObjectState(ctx, &stale); !errors.Is(err, ErrConflict) {
			t.Fatalf("a lower lifecycle version must be refused with ErrConflict, got %v", err)
		}

		got, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != AttachmentStateActive || got.LifecycleVersion != 2 || got.UpdatedAt != 2000 {
			t.Fatalf("a refused write must not change the stored object: %+v", got)
		}
		if err := store.UpdateObjectState(ctx, &AttachmentObject{
			ObjectID: contractID(t, "missing"), LifecycleVersion: 9,
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown object must report ErrNotFound, got %v", err)
		}
	})

	t.Run("state_write_changes_only_the_mutable_set", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		o.DerivedFromObjectID = "derived-from"
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		created, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		tampered := *created
		tampered.Provider = "other-provider"
		tampered.Bucket = "other-bucket"
		tampered.ObjectKey = "elsewhere"
		tampered.VersionID = "v-9"
		tampered.OwnerUserID = "user-b"
		tampered.OwnerDeviceID = "dev-9"
		tampered.AttachmentID = "ffffffffffffffffffffffffffffffff"
		tampered.ContainerVersion = 9
		tampered.CiphertextLength = 999
		tampered.ChunkSize = 1
		tampered.Role = 9
		tampered.DerivedFromObjectID = "other-object"
		tampered.CreatedAt = 4242
		tampered.State = AttachmentStateActive
		tampered.ReclaimOrigin = AttachmentReclaimOriginDestruction
		tampered.StorageExpiresAt = 8888
		tampered.AttachmentDestroyAt = 9999
		tampered.UnreferencedExpiresAt = 1234
		tampered.LifecycleVersion = created.LifecycleVersion + 1
		tampered.UpdatedAt = 5000
		if err := store.UpdateObjectState(ctx, &tampered); err != nil {
			t.Fatal(err)
		}
		after, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if after.State != AttachmentStateActive || after.ReclaimOrigin != AttachmentReclaimOriginDestruction ||
			after.StorageExpiresAt != 8888 || after.AttachmentDestroyAt != 9999 ||
			after.UnreferencedExpiresAt != 1234 || after.LifecycleVersion != created.LifecycleVersion+1 ||
			after.UpdatedAt != 5000 {
			t.Fatalf("the mutable set was not applied: %+v", after)
		}
		if after.Provider != created.Provider || after.Bucket != created.Bucket ||
			after.ObjectKey != created.ObjectKey || after.VersionID != created.VersionID ||
			after.OwnerUserID != created.OwnerUserID || after.OwnerDeviceID != created.OwnerDeviceID ||
			after.AttachmentID != created.AttachmentID || after.ContainerVersion != created.ContainerVersion ||
			after.CiphertextLength != created.CiphertextLength || after.ChunkSize != created.ChunkSize ||
			after.Role != created.Role || after.DerivedFromObjectID != created.DerivedFromObjectID ||
			after.CreatedAt != created.CreatedAt {
			t.Fatalf("a state write must not change the immutable part of the record: before=%+v after=%+v", created, after)
		}
	})

	t.Run("objects_list_by_state_oldest_first_with_limit", func(t *testing.T) {
		store := backend.open(t)
		oldest := newAttachmentObject(contractID(t, "oldest"), "user-a")
		oldest.State = AttachmentStateActive
		oldest.CreatedAt = 1000
		middle := newAttachmentObject(contractID(t, "middle"), "user-a")
		middle.State = AttachmentStateActive
		middle.CreatedAt = 2000
		newest := newAttachmentObject(contractID(t, "newest"), "user-a")
		newest.State = AttachmentStateActive
		newest.CreatedAt = 3000
		other := newAttachmentObject(contractID(t, "other"), "user-a")
		other.State = AttachmentStateExpired
		other.CreatedAt = 500
		for _, o := range []*AttachmentObject{newest, middle, oldest, other} {
			if err := store.CreateObject(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		list, err := store.ListObjectsByState(ctx, AttachmentStateActive, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 3 || list[0].ObjectID != oldest.ObjectID ||
			list[1].ObjectID != middle.ObjectID || list[2].ObjectID != newest.ObjectID {
			t.Fatalf("objects must be listed oldest first, got %+v", list)
		}
		limited, err := store.ListObjectsByState(ctx, AttachmentStateActive, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(limited) != 2 || limited[0].ObjectID != oldest.ObjectID || limited[1].ObjectID != middle.ObjectID {
			t.Fatalf("the limit must keep the oldest objects, got %+v", limited)
		}
		expired, err := store.ListObjectsByState(ctx, AttachmentStateExpired, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(expired) != 1 || expired[0].ObjectID != other.ObjectID {
			t.Fatalf("only the requested state may be listed, got %+v", expired)
		}
	})

	// T10.1: object locations must stay discoverable after a provider switch,
	// and the collection scans must never trust a database TTL.
	t.Run("expiry_scan_covers_both_lifetimes_and_skips_objects_being_reclaimed", func(t *testing.T) {
		store := backend.open(t)
		storageExpired := newAttachmentObject(contractID(t, "storage"), "user-a")
		storageExpired.State = AttachmentStateActive
		storageExpired.StorageExpiresAt = 1000
		unreferenced := newAttachmentObject(contractID(t, "unreferenced"), "user-a")
		unreferenced.State = AttachmentStateUploaded
		unreferenced.UnreferencedExpiresAt = 1000
		alive := newAttachmentObject(contractID(t, "alive"), "user-a")
		alive.State = AttachmentStateActive
		alive.StorageExpiresAt = 9000
		reclaiming := newAttachmentObject(contractID(t, "reclaiming"), "user-a")
		reclaiming.State = AttachmentStateDeleting
		reclaiming.StorageExpiresAt = 1000
		unknown := newAttachmentObject(contractID(t, "unknown"), "user-a")
		unknown.State = AttachmentState(0)
		unknown.StorageExpiresAt = 1000
		for _, o := range []*AttachmentObject{storageExpired, unreferenced, alive, reclaiming, unknown} {
			if err := store.CreateObject(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		got, err := store.ListExpiredObjects(ctx, 2000, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids := make(map[string]bool, len(got))
		for _, o := range got {
			ids[o.ObjectID] = true
		}
		if len(ids) != 2 || !ids[storageExpired.ObjectID] || !ids[unreferenced.ObjectID] {
			t.Fatalf("only the two expired objects may be scanned, got %v", ids)
		}
		limited, err := store.ListExpiredObjects(ctx, 2000, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(limited) != 1 {
			t.Fatalf("the limit must bound the expiry scan, got %d", len(limited))
		}
	})

	t.Run("destruction_scan_covers_every_state_and_skips_an_announced_destruction", func(t *testing.T) {
		store := backend.open(t)
		due := newAttachmentObject(contractID(t, "due"), "user-a")
		due.State = AttachmentStateActive
		due.AttachmentDestroyAt = 1000
		reclaimed := newAttachmentObject(contractID(t, "reclaimed"), "user-a")
		reclaimed.State = AttachmentStateDeleted
		reclaimed.ReclaimOrigin = AttachmentReclaimOriginStorageExpiry
		reclaimed.AttachmentDestroyAt = 1000
		announced := newAttachmentObject(contractID(t, "announced"), "user-a")
		announced.State = AttachmentStateDeletePending
		announced.ReclaimOrigin = AttachmentReclaimOriginDestruction
		announced.AttachmentDestroyAt = 1000
		later := newAttachmentObject(contractID(t, "later"), "user-a")
		later.State = AttachmentStateActive
		later.AttachmentDestroyAt = 9000
		never := newAttachmentObject(contractID(t, "never"), "user-a")
		never.State = AttachmentStateActive
		unknown := newAttachmentObject(contractID(t, "unknown"), "user-a")
		unknown.State = AttachmentState(0)
		unknown.AttachmentDestroyAt = 1000
		for _, o := range []*AttachmentObject{due, reclaimed, announced, later, never, unknown} {
			if err := store.CreateObject(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		got, err := store.ListDestructionDueObjects(ctx, 2000, 0)
		if err != nil {
			t.Fatal(err)
		}
		ids := make(map[string]bool, len(got))
		for _, o := range got {
			ids[o.ObjectID] = true
		}
		if len(ids) != 2 || !ids[due.ObjectID] || !ids[reclaimed.ObjectID] {
			t.Fatalf("the destruction scan must cover the due and the storage-reclaimed objects only, got %v", ids)
		}
	})

	// T10.2: the upload session state machine is closed once, and the provider
	// upload id survives for an abort after a restart.
	t.Run("upload_session_closes_once_and_abort_is_idempotent", func(t *testing.T) {
		store := backend.open(t)
		newSession := func(suffix string) *AttachmentUploadSession {
			return &AttachmentUploadSession{
				UploadID:                   contractID(t, suffix),
				ObjectID:                   contractID(t, "object-"+suffix),
				OwnerUserID:                "user-a",
				OwnerDeviceID:              "dev-1",
				PartSize:                   5 * 1024 * 1024,
				MaxParts:                   32,
				StoragePolicy:              1,
				RequestedStorageTTLSeconds: 60,
				StorageExpiresAt:           9000,
				ExpiresAt:                  2000,
				State:                      AttachmentUploadStatePending,
				CreatedAt:                  1000,
				UpdatedAt:                  1000,
			}
		}
		session := newSession("upload-1")
		if err := store.CreateUploadSession(ctx, session); err != nil {
			t.Fatal(err)
		}
		if err := store.CreateUploadSession(ctx, session); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("a duplicate upload id must be refused, got %v", err)
		}
		done, err := store.CompleteUploadSession(ctx, session.UploadID, 214, 1500)
		if err != nil {
			t.Fatal(err)
		}
		if done.State != AttachmentUploadStateCompleted || done.CiphertextLength != 214 || done.UpdatedAt != 1500 {
			t.Fatalf("completion was not recorded: %+v", done)
		}
		if _, err := store.CompleteUploadSession(ctx, session.UploadID, 214, 1600); !errors.Is(err, ErrUploadSessionClosed) {
			t.Fatalf("a closed session must never be completed again, got %v", err)
		}
		if _, err := store.CompleteUploadSession(ctx, contractID(t, "missing"), 1, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown session must report ErrNotFound, got %v", err)
		}

		aborted := newSession("upload-2")
		if err := store.CreateUploadSession(ctx, aborted); err != nil {
			t.Fatal(err)
		}
		if err := store.AbortUploadSession(ctx, aborted.UploadID, 1500); err != nil {
			t.Fatal(err)
		}
		if err := store.AbortUploadSession(ctx, aborted.UploadID, 1600); err != nil {
			t.Fatalf("aborting twice must be idempotent, got %v", err)
		}
		gotAborted, err := store.GetUploadSession(ctx, aborted.UploadID)
		if err != nil {
			t.Fatal(err)
		}
		if gotAborted.State != AttachmentUploadStateAborted {
			t.Fatalf("the session must stay aborted, got %+v", gotAborted)
		}
		if _, err := store.CompleteUploadSession(ctx, aborted.UploadID, 1, 1700); !errors.Is(err, ErrUploadSessionClosed) {
			t.Fatalf("an aborted session must never complete, got %v", err)
		}
		if err := store.AbortUploadSession(ctx, contractID(t, "missing"), 1700); !errors.Is(err, ErrNotFound) {
			t.Fatalf("aborting an unknown session must report ErrNotFound, got %v", err)
		}

		completed := newSession("upload-3")
		if err := store.CreateUploadSession(ctx, completed); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CompleteUploadSession(ctx, completed.UploadID, 214, 1500); err != nil {
			t.Fatal(err)
		}
		_ = store.AbortUploadSession(ctx, completed.UploadID, 2000)
		gotCompleted, err := store.GetUploadSession(ctx, completed.UploadID)
		if err != nil {
			t.Fatal(err)
		}
		if gotCompleted.State != AttachmentUploadStateCompleted {
			t.Fatalf("a completed session must never be reopened by an abort, got %+v", gotCompleted)
		}
	})

	t.Run("upload_session_keeps_provider_upload_and_checksum", func(t *testing.T) {
		store := backend.open(t)
		session := &AttachmentUploadSession{
			UploadID:                   contractID(t, "upload"),
			ObjectID:                   contractID(t, "object"),
			OwnerUserID:                "user-a",
			OwnerDeviceID:              "dev-1",
			PartSize:                   5 * 1024 * 1024,
			MaxParts:                   32,
			StoragePolicy:              1,
			RequestedStorageTTLSeconds: 60,
			StorageExpiresAt:           9000,
			ExpiresAt:                  2000,
			State:                      AttachmentUploadStatePending,
			ProviderUploadID:           "provider-upload-1",
			ChecksumAlgorithm:          "sha256",
			CiphertextChecksum:         []byte{0, 1, 2, 255},
			CreatedAt:                  1000,
			UpdatedAt:                  1000,
		}
		if err := store.CreateUploadSession(ctx, session); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetUploadSession(ctx, session.UploadID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ProviderUploadID != session.ProviderUploadID ||
			got.ChecksumAlgorithm != session.ChecksumAlgorithm ||
			!bytes.Equal(got.CiphertextChecksum, session.CiphertextChecksum) ||
			got.PartSize != session.PartSize || got.MaxParts != session.MaxParts ||
			got.StoragePolicy != session.StoragePolicy ||
			got.RequestedStorageTTLSeconds != session.RequestedStorageTTLSeconds ||
			got.StorageExpiresAt != session.StorageExpiresAt || got.ExpiresAt != session.ExpiresAt {
			t.Fatalf("the upload declaration was not preserved: %+v", got)
		}
		if _, err := store.CompleteUploadSession(ctx, session.UploadID, 42, 1500); err != nil {
			t.Fatal(err)
		}
		completed, err := store.GetUploadSession(ctx, session.UploadID)
		if err != nil {
			t.Fatal(err)
		}
		if completed.ProviderUploadID != session.ProviderUploadID ||
			completed.ChecksumAlgorithm != session.ChecksumAlgorithm ||
			!bytes.Equal(completed.CiphertextChecksum, session.CiphertextChecksum) ||
			completed.CiphertextLength != 42 {
			t.Fatalf("completion must keep the provider upload id and the checksum: %+v", completed)
		}
	})

	// T10.1 / T10.3: once reclamation started no new reference may be created.
	t.Run("reference_is_rejected_once_reclamation_started", func(t *testing.T) {
		store := backend.open(t)
		for _, state := range []AttachmentState{AttachmentStateDeletePending, AttachmentStateUnspecified} {
			o := newAttachmentObject(contractID(t, "object-"+strconv.Itoa(int(state))), "user-a")
			o.State = state
			if err := store.CreateObject(ctx, o); err != nil {
				t.Fatal(err)
			}
			_, err := store.AddReference(ctx, &AttachmentReference{
				ObjectID:       o.ObjectID,
				Kind:           AttachmentReferenceForward,
				ConversationID: "conv-1",
				Seq:            7,
				HolderID:       "fwd-1",
			})
			if !errors.Is(err, ErrReferenceRejected) {
				t.Fatalf("a racing forward against state %d must be refused with ErrReferenceRejected, got %v", state, err)
			}
		}
		if _, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: contractID(t, "missing"), Kind: AttachmentReferenceMessage,
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a reference to an unknown object must report ErrNotFound, got %v", err)
		}
	})

	// T10.4: the reference identity is idempotent, never revived by a retry,
	// and removable without an error on a retried delete.
	t.Run("reference_identity_is_idempotent_and_removable", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		object, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		ref := &AttachmentReference{
			ObjectID:       o.ObjectID,
			Kind:           AttachmentReferenceMessage,
			ConversationID: "conv-1",
			Seq:            7,
			UserID:         "user-a",
		}
		var first *AttachmentReference
		for i := 0; i < 3; i++ {
			stored, err := store.AddReference(ctx, ref)
			if err != nil {
				t.Fatal(err)
			}
			if !identifierShape.MatchString(stored.ReferenceID) {
				t.Fatalf("the reference identifier must be 32 hex characters, got %q", stored.ReferenceID)
			}
			if stored.State != AttachmentReferenceStateActive {
				t.Fatalf("a new reference must be born active, got %d", stored.State)
			}
			if stored.AttachmentID != object.AttachmentID {
				t.Fatalf("a reference must carry the attachment identifier of its object, got %q want %q",
					stored.AttachmentID, object.AttachmentID)
			}
			if i == 0 {
				first = stored
			} else if stored.ReferenceID != first.ReferenceID {
				t.Fatalf("a retried submission must reuse the same reference, got %q want %q",
					stored.ReferenceID, first.ReferenceID)
			}
		}
		list, err := store.ListReferences(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("a repeated reference must not create a second one, got %d", len(list))
		}
		if _, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceForward,
			ConversationID: "conv-1", Seq: 7, HolderID: "fwd-1",
		}); err != nil {
			t.Fatal(err)
		}
		if list, err = store.ListReferences(ctx, o.ObjectID); err != nil || len(list) != 2 {
			t.Fatalf("a forward must be a separate reference, got %d (%v)", len(list), err)
		}
		for i := 0; i < 2; i++ {
			if err := store.RemoveReference(ctx, ref); err != nil {
				t.Fatal(err)
			}
		}
		if list, err = store.ListReferences(ctx, o.ObjectID); err != nil || len(list) != 1 {
			t.Fatalf("only the forward must remain, got %d (%v)", len(list), err)
		}
		// Removing a reference that does not exist succeeds.
		if err := store.RemoveReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceFavorite,
			ConversationID: contractID(t, "conv"), Seq: 99, HolderID: "absent",
		}); err != nil {
			t.Fatalf("removing a missing reference must succeed, got %v", err)
		}

		// A reference that was revoked must never be revived by a retry.
		stored, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			ConversationID: "conv-1", Seq: 8, UserID: "user-a",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.RevokeReferenceAccess(ctx, stored.ReferenceID, AttachmentReferenceReasonDestruction, 2000); err != nil {
			t.Fatal(err)
		}
		revived, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			ConversationID: "conv-1", Seq: 8, UserID: "user-a",
		})
		if err != nil {
			t.Fatal(err)
		}
		if revived.State != AttachmentReferenceStateAccessRevoked {
			t.Fatalf("a retry must not revive a revoked reference, got state %d", revived.State)
		}
	})

	t.Run("reference_identifiers_are_server_generated_and_independent", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		object, err := store.GetObject(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if !identifierShape.MatchString(object.AttachmentID) {
			t.Fatalf("the attachment identifier must be 32 hex characters, got %q", object.AttachmentID)
		}
		seen := map[string]bool{object.AttachmentID: true}
		for i := 0; i < 8; i++ {
			stored, err := store.AddReference(ctx, &AttachmentReference{
				ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
				ConversationID: "conv-1", Seq: int64(i), UserID: "user-a",
			})
			if err != nil {
				t.Fatalf("reference %d: %v", i, err)
			}
			if !identifierShape.MatchString(stored.ReferenceID) {
				t.Fatalf("the reference identifier must be 32 hex characters, got %q", stored.ReferenceID)
			}
			if stored.ReferenceID == object.ObjectID || stored.ReferenceID == object.AttachmentID {
				t.Fatalf("a reference identifier reused another identifier: %q", stored.ReferenceID)
			}
			if strings.Contains(stored.ReferenceID, object.ObjectID) ||
				strings.Contains(stored.ReferenceID, object.AttachmentID) ||
				strings.Contains(object.AttachmentID, object.ObjectID) {
				t.Fatalf("an identifier encodes another identifier: %q / %q / %q",
					stored.ReferenceID, object.AttachmentID, object.ObjectID)
			}
			if stored.AttachmentID != object.AttachmentID {
				t.Fatalf("a reference must carry the attachment identifier of its object, got %q want %q",
					stored.AttachmentID, object.AttachmentID)
			}
			seen[stored.ReferenceID] = true
		}
		if len(seen) != 9 {
			t.Fatalf("every identifier must be distinct, got %d distinct values for 9 identifiers", len(seen))
		}
	})

	t.Run("concurrent_reference_creation_has_one_reference", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		const n = 8
		results := make([]*AttachmentReference, n)
		errs := runConcurrently(n, func(i int) error {
			stored, err := store.AddReference(ctx, &AttachmentReference{
				ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
				ConversationID: "conv-1", Seq: 7, UserID: "user-a",
			})
			if err != nil {
				return err
			}
			results[i] = stored
			return nil
		})
		for i, err := range errs {
			if err != nil {
				t.Fatalf("caller %d: %v", i, err)
			}
		}
		for i := range results {
			if results[i] == nil {
				t.Fatalf("caller %d returned no reference", i)
			}
			if results[i].ReferenceID != results[0].ReferenceID {
				t.Fatalf("concurrent callers must resolve to one reference, got %q and %q",
					results[i].ReferenceID, results[0].ReferenceID)
			}
		}
		list, err := store.ListReferences(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 {
			t.Fatalf("concurrent submissions must create exactly one reference, got %d", len(list))
		}
		count, err := store.CountReferences(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("the advisory count must match the single reference, got %d", count)
		}
	})

	t.Run("supplied_or_invalid_reference_inputs_are_refused", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			ReferenceID: "0123456789abcdef0123456789abcdef",
		}); !errors.Is(err, ErrReferenceIDNotServerGenerated) {
			t.Fatalf("a supplied reference identifier must be refused, got %v", err)
		}
		if _, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			AttachmentID: "ffffffffffffffffffffffffffffffff",
		}); !errors.Is(err, ErrReferenceIdentityMismatch) {
			t.Fatalf("a supplied attachment identifier must be refused, got %v", err)
		}
		if _, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			State: AttachmentReferenceStateDestroyed,
		}); !errors.Is(err, ErrReferenceStateInvalid) {
			t.Fatalf("a reference that is not born active must be refused, got %v", err)
		}
		stored, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.RevokeReferenceAccess(ctx, stored.ReferenceID, "because", 2000); !errors.Is(err, ErrReferenceStateInvalid) {
			t.Fatalf("an unknown revoke reason must be refused, got %v", err)
		}
		got, err := store.GetReference(ctx, stored.ReferenceID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != AttachmentReferenceStateActive {
			t.Fatalf("a refused revocation must not change the reference, got %+v", got)
		}
		if _, err := store.GetReference(ctx, contractID(t, "missing")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown reference identifier must report ErrNotFound, got %v", err)
		}
		if _, err := store.GetReference(ctx, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an empty reference identifier must report ErrNotFound, got %v", err)
		}
		if _, err := store.RevokeReferenceAccess(ctx, contractID(t, "missing"), AttachmentReferenceReasonDestruction, 2000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("revoking an unknown reference must report ErrNotFound, got %v", err)
		}
		if _, err := store.DestroyReference(ctx, contractID(t, "missing"), 2000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("destroying an unknown reference must report ErrNotFound, got %v", err)
		}
	})

	t.Run("authoritative_reference_query_and_recount", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		if list, err := store.ListReferences(ctx, o.ObjectID); err != nil || len(list) != 0 {
			t.Fatalf("an object with no references must report an empty set, got %d (%v)", len(list), err)
		}
		if count, err := store.CountReferences(ctx, o.ObjectID); err != nil || count != 0 {
			t.Fatalf("an object with no references must count 0, got %d (%v)", count, err)
		}
		if count, err := store.RecountReferences(ctx, o.ObjectID); err != nil || count != 0 {
			t.Fatalf("recounting an object with no references must return 0, got %d (%v)", count, err)
		}
		refs := make([]*AttachmentReference, 0, 2)
		for seq := int64(1); seq <= 2; seq++ {
			ref := &AttachmentReference{
				ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
				ConversationID: "conv-1", Seq: seq, UserID: "user-a",
			}
			if _, err := store.AddReference(ctx, ref); err != nil {
				t.Fatal(err)
			}
			refs = append(refs, ref)
		}
		if list, err := store.ListReferences(ctx, o.ObjectID); err != nil || len(list) != 2 {
			t.Fatalf("the authoritative query must report both references, got %d (%v)", len(list), err)
		}
		if count, err := store.CountReferences(ctx, o.ObjectID); err != nil || count != 2 {
			t.Fatalf("the advisory count must report 2, got %d (%v)", count, err)
		}
		if count, err := store.RecountReferences(ctx, o.ObjectID); err != nil || count != 2 {
			t.Fatalf("recounting must return the authoritative 2, got %d (%v)", count, err)
		}
		if err := store.RemoveReference(ctx, refs[0]); err != nil {
			t.Fatal(err)
		}
		list, err := store.ListReferences(ctx, o.ObjectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].Seq != 2 {
			t.Fatalf("only the remaining reference may be listed, got %+v", list)
		}
		if count, err := store.CountReferences(ctx, o.ObjectID); err != nil || count != 1 {
			t.Fatalf("the advisory count must match the authoritative set, got %d (%v)", count, err)
		}
		if count, err := store.RecountReferences(ctx, o.ObjectID); err != nil || count != 1 {
			t.Fatalf("recounting must return the authoritative 1, got %d (%v)", count, err)
		}
	})

	t.Run("revoke_and_destroy_are_idempotent_and_monotonic", func(t *testing.T) {
		store := backend.open(t)
		o := newAttachmentObject(contractID(t, "object"), "user-a")
		if err := store.CreateObject(ctx, o); err != nil {
			t.Fatal(err)
		}
		stored, err := store.AddReference(ctx, &AttachmentReference{
			ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
			ConversationID: "conv-1", Seq: 7,
		})
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := store.RevokeReferenceAccess(ctx, stored.ReferenceID,
			AttachmentReferenceReasonStorageExpiry, 2000)
		if err != nil {
			t.Fatal(err)
		}
		if revoked.State != AttachmentReferenceStateAccessRevoked ||
			revoked.RevokeReason != AttachmentReferenceReasonStorageExpiry || revoked.UpdatedAt != 2000 {
			t.Fatalf("the revocation was not recorded: %+v", revoked)
		}
		again, err := store.RevokeReferenceAccess(ctx, stored.ReferenceID,
			AttachmentReferenceReasonDestruction, 3000)
		if err != nil {
			t.Fatal(err)
		}
		if again.RevokeReason != AttachmentReferenceReasonStorageExpiry || again.UpdatedAt != revoked.UpdatedAt {
			t.Fatalf("a repeated revocation must not rewrite the record: %+v", again)
		}
		destroyed, err := store.DestroyReference(ctx, stored.ReferenceID, 4000)
		if err != nil {
			t.Fatal(err)
		}
		if destroyed.State != AttachmentReferenceStateDestroyed || destroyed.DestroyVersion != 1 || destroyed.DestroyedAt != 4000 {
			t.Fatalf("the destruction was not recorded: %+v", destroyed)
		}
		twice, err := store.DestroyReference(ctx, stored.ReferenceID, 5000)
		if err != nil {
			t.Fatal(err)
		}
		if twice.DestroyVersion != 1 || twice.DestroyedAt != destroyed.DestroyedAt || twice.UpdatedAt != destroyed.UpdatedAt {
			t.Fatalf("a repeated destruction must not advance the version: %+v", twice)
		}
		after, err := store.RevokeReferenceAccess(ctx, stored.ReferenceID,
			AttachmentReferenceReasonDestruction, 6000)
		if err != nil {
			t.Fatal(err)
		}
		if after.State != AttachmentReferenceStateDestroyed {
			t.Fatalf("a revocation must not resurrect a destroyed reference: %+v", after)
		}
		got, err := store.GetReference(ctx, stored.ReferenceID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != AttachmentReferenceStateDestroyed || got.DestroyVersion != 1 {
			t.Fatalf("the stored reference must stay destroyed: %+v", got)
		}
	})

	// T10.5: a delete task is idempotent on its key, persists its retry state,
	// and a due listing is what makes recovery after a restart possible.
	t.Run("delete_task_is_idempotent_on_its_idempotency_key", func(t *testing.T) {
		store := backend.open(t)
		task := &AttachmentDeleteTask{
			TaskID:         contractID(t, "task-1"),
			ObjectID:       contractID(t, "object"),
			IdempotencyKey: contractID(t, "key"),
			Target:         AttachmentDeleteTargetObject,
			State:          AttachmentDeleteStatePending,
			NextRunAt:      1000,
			CreatedAt:      1000,
			UpdatedAt:      1000,
		}
		first, err := store.CreateDeleteTask(ctx, task)
		if err != nil {
			t.Fatal(err)
		}
		if first.TaskID != task.TaskID {
			t.Fatalf("the first task must keep its identifier, got %q want %q", first.TaskID, task.TaskID)
		}
		// A repeated delete request with a different task id must still resolve
		// to the task that already exists, so no second physical deletion is
		// created.
		repeat := *task
		repeat.TaskID = contractID(t, "task-2")
		repeat.NextRunAt = 9999
		second, err := store.CreateDeleteTask(ctx, &repeat)
		if err != nil {
			t.Fatal(err)
		}
		if second.TaskID != first.TaskID || second.NextRunAt != first.NextRunAt {
			t.Fatalf("a repeated delete must return the existing task, got %+v want %+v", second, first)
		}
		if _, err := store.GetDeleteTask(ctx, repeat.TaskID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the repeated task id must not be stored, got %v", err)
		}
		conflict := *task
		conflict.IdempotencyKey = contractID(t, "other-key")
		if _, err := store.CreateDeleteTask(ctx, &conflict); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("a different key reusing a task id must be refused with ErrDuplicate, got %v", err)
		}
	})

	t.Run("due_delete_tasks_exclude_dead_letter_future_and_terminal", func(t *testing.T) {
		store := backend.open(t)
		newTask := func(name string, nextRunAt int64, state AttachmentDeleteState, dead bool) *AttachmentDeleteTask {
			return &AttachmentDeleteTask{
				TaskID:         contractID(t, "task-"+name),
				ObjectID:       contractID(t, "object-"+name),
				IdempotencyKey: contractID(t, "key-"+name),
				Target:         AttachmentDeleteTargetObject,
				State:          state,
				NextRunAt:      nextRunAt,
				DeadLetter:     dead,
			}
		}
		due := newTask("due", 1000, AttachmentDeleteStatePending, false)
		retry := newTask("retry", 900, AttachmentDeleteStateFailed, false)
		future := newTask("future", 5000, AttachmentDeleteStatePending, false)
		dead := newTask("dead", 1000, AttachmentDeleteStateFailed, true)
		done := newTask("done", 1000, AttachmentDeleteStateDone, false)
		running := newTask("running", 1000, AttachmentDeleteStateRunning, false)
		for _, task := range []*AttachmentDeleteTask{due, retry, future, dead, done, running} {
			if _, err := store.CreateDeleteTask(ctx, task); err != nil {
				t.Fatal(err)
			}
		}
		list, err := store.ListDueDeleteTasks(ctx, 2000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 2 || list[0].TaskID != retry.TaskID || list[1].TaskID != due.TaskID {
			t.Fatalf("only the due pending and failed tasks may run, ordered by next run, got %+v", list)
		}
		limited, err := store.ListDueDeleteTasks(ctx, 2000, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(limited) != 1 || limited[0].TaskID != retry.TaskID {
			t.Fatalf("the limit must keep the earliest due task, got %+v", limited)
		}
	})

	t.Run("delete_task_retry_state_is_persisted", func(t *testing.T) {
		store := backend.open(t)
		task := &AttachmentDeleteTask{
			TaskID:          contractID(t, "task"),
			ObjectID:        contractID(t, "object"),
			IdempotencyKey:  contractID(t, "key"),
			Target:          AttachmentDeleteTargetVersion,
			TargetVersionID: "v-9",
			State:           AttachmentDeleteStatePending,
			NextRunAt:       1000,
		}
		if _, err := store.CreateDeleteTask(ctx, task); err != nil {
			t.Fatal(err)
		}
		task.State = AttachmentDeleteStateFailed
		task.Attempts = 3
		task.NextRunAt = 4000
		task.LastError = "provider timeout"
		if err := store.UpdateDeleteTask(ctx, task); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetDeleteTask(ctx, task.TaskID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Attempts != 3 || got.NextRunAt != 4000 || got.LastError != "provider timeout" ||
			got.State != AttachmentDeleteStateFailed || got.TargetVersionID != "v-9" {
			t.Fatalf("retry state was not persisted: %+v", got)
		}
		got.DeadLetter = true
		if err := store.UpdateDeleteTask(ctx, got); err != nil {
			t.Fatal(err)
		}
		dead, err := store.GetDeleteTask(ctx, task.TaskID)
		if err != nil {
			t.Fatal(err)
		}
		if !dead.DeadLetter {
			t.Fatalf("the dead letter flag was not persisted: %+v", dead)
		}
		due, err := store.ListDueDeleteTasks(ctx, 5000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != 0 {
			t.Fatalf("a dead-lettered task must not be listed as due, got %+v", due)
		}
		if err := store.UpdateDeleteTask(ctx, &AttachmentDeleteTask{TaskID: contractID(t, "missing")}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown task must report ErrNotFound, got %v", err)
		}
	})

	t.Run("concurrent_delete_task_creation_has_one_task", func(t *testing.T) {
		store := backend.open(t)
		const n = 8
		key := contractID(t, "key")
		objectID := contractID(t, "object")
		prefix := contractID(t, "task")
		taskIDs := make([]string, n)
		results := make([]*AttachmentDeleteTask, n)
		errs := runConcurrently(n, func(i int) error {
			taskIDs[i] = prefix + "-" + strconv.Itoa(i)
			task, err := store.CreateDeleteTask(ctx, &AttachmentDeleteTask{
				TaskID:         taskIDs[i],
				ObjectID:       objectID,
				IdempotencyKey: key,
				Target:         AttachmentDeleteTargetObject,
				State:          AttachmentDeleteStatePending,
				NextRunAt:      1000,
			})
			if err != nil {
				return err
			}
			results[i] = task
			return nil
		})
		for i, err := range errs {
			if err != nil {
				t.Fatalf("caller %d: %v", i, err)
			}
		}
		winner := results[0].TaskID
		for i := range results {
			if results[i] == nil {
				t.Fatalf("caller %d returned no task", i)
			}
			if results[i].TaskID != winner {
				t.Fatalf("concurrent delete requests must resolve to one task, got %q and %q",
					results[i].TaskID, winner)
			}
		}
		due, err := store.ListDueDeleteTasks(ctx, 2000, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(due) != 1 || due[0].TaskID != winner {
			t.Fatalf("concurrent delete requests must create exactly one task, got %+v", due)
		}
		for _, id := range taskIDs {
			if id == winner {
				continue
			}
			if _, err := store.GetDeleteTask(ctx, id); !errors.Is(err, ErrNotFound) {
				t.Fatalf("the losing task id %q must not be stored, got %v", id, err)
			}
		}
	})
}

// documentedAttachmentDocumentFields is the complete, reviewed set of fields
// each attachment collection document may carry. A field outside this set
// would be a place where an attachment key, an original file name, an original
// MIME type, a plaintext hash or a media property could hide (AGENTS.md
// section 16.2).
var documentedAttachmentDocumentFields = map[string]map[string]bool{
	attachmentObjectCollectionName: {
		"_id": true, "object_id": true, "attachment_id": true,
		"owner_user_id": true, "owner_device_id": true,
		"provider": true, "bucket": true, "object_key": true, "version_id": true,
		"container_version": true, "ciphertext_length": true, "chunk_size": true,
		"role": true, "derived_from_object_id": true,
		"state": true, "reclaim_origin": true,
		"storage_expires_at": true, "attachment_destroy_at": true,
		"unreferenced_expires_at": true, "lifecycle_version": true,
		"created_at": true, "updated_at": true,
	},
	attachmentSessionCollectionName: {
		"_id": true, "upload_id": true, "object_id": true,
		"owner_user_id": true, "owner_device_id": true,
		"part_size": true, "max_parts": true,
		"storage_policy": true, "requested_storage_ttl_seconds": true,
		"storage_expires_at": true, "expires_at": true,
		"state": true, "ciphertext_length": true,
		"provider_upload_id": true, "checksum_algorithm": true,
		"ciphertext_checksum": true, "created_at": true, "updated_at": true,
	},
	attachmentReferenceCollectionName: {
		"_id": true, "object_id": true, "kind": true,
		"reference_id": true, "attachment_id": true, "client_msg_id": true,
		"conversation_id": true, "seq": true, "user_id": true, "holder_id": true,
		"state": true, "expires_at": true,
		"destroy_version": true, "destroyed_at": true, "revoke_reason": true,
		"created_at": true, "updated_at": true,
	},
	attachmentDeleteTaskCollectionName: {
		"_id": true, "task_id": true, "object_id": true, "idempotency_key": true,
		"target": true, "target_version_id": true, "target_upload_id": true,
		"state": true, "attempts": true, "next_run_at": true,
		"last_error": true, "dead_letter": true,
		"created_at": true, "updated_at": true,
	},
	attachmentLifecycleEventCollectionName: {
		"_id": true, "object_id": true, "kind": true, "occurred_at": true,
		"lifecycle_version": true, "conversation_id": true, "seq": true,
		"reference_id": true, "attachment_id": true, "client_msg_id": true,
		"storage_expires_at": true, "destroy_version": true, "reason": true,
		"request_id": true,
	},
	attachmentUsageCollectionName: {
		"_id": true, "scope": true, "day": true,
		"added_bytes": true, "released_bytes": true, "object_count": true,
		"orphaned_objects": true, "orphaned_bytes": true,
		"pending_uploads": true, "historical_version_bytes": true,
	},
	attachmentSequenceCollectionName: {
		"_id": true, "seq": true,
	},
}

// fieldsAnAttachmentDocumentMustNeverCarry are the names that would tell the
// server what the encrypted attachment is. They must never appear in any
// attachment collection document.
var fieldsAnAttachmentDocumentMustNeverCarry = []string{
	"attachment_key", "file_name", "filename", "mime", "mime_type",
	"content_type", "plaintext_hash", "plaintext_sha256", "extension",
	"width", "height", "duration", "exif", "thumbnail", "cover", "waveform",
}

func rawAttachmentDocuments(t *testing.T, ctx context.Context, db *mongo.Database, collection string) []bson.M {
	t.Helper()
	cursor, err := db.Collection(collection).Find(ctx, bson.M{})
	if err != nil {
		t.Fatalf("read the %s collection: %v", collection, err)
	}
	defer cursor.Close(ctx)
	var docs []bson.M
	if err := cursor.All(ctx, &docs); err != nil {
		t.Fatalf("decode the %s collection: %v", collection, err)
	}
	return docs
}

func rawAttachmentDocument(t *testing.T, docs []bson.M, field, value string) bson.M {
	t.Helper()
	for _, doc := range docs {
		if v, ok := doc[field].(string); ok && v == value {
			return doc
		}
	}
	t.Fatalf("no document with %s=%q was found", field, value)
	return nil
}

// TestAttachmentMongoDocumentShapeAndStorageBoundary asserts the storage
// boundary on the documents themselves rather than on the Go type, because a
// field that is written and never read back is exactly what a storage boundary
// must catch.
func TestAttachmentMongoDocumentShapeAndStorageBoundary(t *testing.T) {
	db := contractMongoDatabase(t)
	store, err := NewAttachmentMongo(db)
	if err != nil {
		t.Fatalf("new mongo attachment store: %v", err)
	}
	ctx := context.Background()

	object := &AttachmentObject{
		ObjectID: "shape-object", OwnerUserID: "user-a", OwnerDeviceID: "dev-1",
		Provider: "minio", Bucket: "bucket-a", ObjectKey: "objects/shape-object", VersionID: "v-1",
		ContainerVersion: 1, CiphertextLength: 214, ChunkSize: 65536, Role: 1,
		State: AttachmentStateUploaded, LifecycleVersion: 1, CreatedAt: 1000, UpdatedAt: 1000,
	}
	if err := store.CreateObject(ctx, object); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddReference(ctx, &AttachmentReference{
		ObjectID: "shape-object", Kind: AttachmentReferenceMessage,
		ConversationID: "conv-1", Seq: 1, UserID: "user-a",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddReference(ctx, &AttachmentReference{
		ObjectID: "shape-object", Kind: AttachmentReferenceMessage,
		ConversationID: "conv-1", Seq: 2, UserID: "user-a", ClientMsgID: "cm-1",
	}); err != nil {
		t.Fatal(err)
	}
	session := &AttachmentUploadSession{
		UploadID: "shape-upload", ObjectID: "shape-object",
		OwnerUserID: "user-a", OwnerDeviceID: "dev-1",
		PartSize: 5242880, MaxParts: 32, StoragePolicy: 1, RequestedStorageTTLSeconds: 60,
		StorageExpiresAt: 9000, ExpiresAt: 2000, State: AttachmentUploadStatePending,
		ProviderUploadID: "provider-upload-1", ChecksumAlgorithm: "sha256",
		CiphertextChecksum: []byte{1, 2, 3}, CreatedAt: 1000, UpdatedAt: 1000,
	}
	if err := store.CreateUploadSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	task := &AttachmentDeleteTask{
		TaskID: "shape-task", ObjectID: "shape-object", IdempotencyKey: "shape-key",
		Target: AttachmentDeleteTargetObject, TargetVersionID: "v-1",
		State: AttachmentDeleteStatePending, NextRunAt: 1000, CreatedAt: 1000, UpdatedAt: 1000,
	}
	if _, err := store.CreateDeleteTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
		ObjectID: "shape-object", Kind: 1, OccurredAt: 1000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
		ObjectID: "shape-object", Kind: 2, OccurredAt: 1500,
		ConversationID: "conv-1", Seq: 2,
		ReferenceID: "ref-1", AttachmentID: "att-1", ClientMsgID: "cm-1",
		StorageExpiresAt: 9000, DestroyVersion: 2, Reason: "destruction", RequestID: "req-1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AddUsage(ctx, &AttachmentUsage{
		Scope: "user:shape", Day: "2026-12-31",
		AddedBytes: 1, ReleasedBytes: 2, ObjectCount: 3,
		OrphanedObjects: 4, OrphanedBytes: 5, PendingUploads: 6, HistoricalVersionBytes: 7,
	}); err != nil {
		t.Fatal(err)
	}

	names, err := db.ListCollectionNames(ctx, bson.M{})
	if err != nil {
		t.Fatalf("list the collections: %v", err)
	}
	sort.Strings(names)
	wantNames := []string{
		attachmentObjectCollectionName,
		attachmentSessionCollectionName,
		attachmentReferenceCollectionName,
		attachmentDeleteTaskCollectionName,
		attachmentLifecycleEventCollectionName,
		attachmentUsageCollectionName,
		attachmentSequenceCollectionName,
	}
	sort.Strings(wantNames)
	if strings.Join(names, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("the attachment store must create and use exactly its seven collections, got %v want %v", names, wantNames)
	}

	docsByCollection := make(map[string][]bson.M, len(wantNames))
	for _, collection := range wantNames {
		docs := rawAttachmentDocuments(t, ctx, db, collection)
		docsByCollection[collection] = docs
		if len(docs) == 0 {
			t.Fatalf("the %s collection must hold at least one document", collection)
		}
		allowed, ok := documentedAttachmentDocumentFields[collection]
		if !ok {
			t.Fatalf("no documented field set exists for collection %q", collection)
		}
		for _, doc := range docs {
			for name := range doc {
				if !allowed[name] {
					t.Errorf("the %s document carries an undocumented field %q", collection, name)
				}
				for _, forbidden := range fieldsAnAttachmentDocumentMustNeverCarry {
					if name == forbidden {
						t.Errorf("the %s document must never carry %q", collection, name)
					}
				}
			}
		}
	}

	objectDoc := rawAttachmentDocument(t, docsByCollection[attachmentObjectCollectionName], "object_id", "shape-object")
	if gotObject, err := store.GetObject(ctx, "shape-object"); err != nil {
		t.Fatal(err)
	} else {
		if id, ok := objectDoc["attachment_id"].(string); !ok || id == "" || id != gotObject.AttachmentID {
			t.Errorf("an object document must carry its server generated attachment_id, got %v want %q",
				objectDoc["attachment_id"], gotObject.AttachmentID)
		}
	}
	for key, want := range map[string]string{
		"provider": "minio", "bucket": "bucket-a",
		"object_key": "objects/shape-object", "version_id": "v-1",
	} {
		if v, ok := objectDoc[key].(string); !ok || v != want {
			t.Errorf("the object document must record %s=%q, got %v", key, want, objectDoc[key])
		}
	}

	sessionDoc := rawAttachmentDocument(t, docsByCollection[attachmentSessionCollectionName], "upload_id", "shape-upload")
	for key, want := range map[string]string{
		"provider_upload_id": "provider-upload-1", "checksum_algorithm": "sha256",
	} {
		if v, ok := sessionDoc[key].(string); !ok || v != want {
			t.Errorf("the session document must record %s=%q, got %v", key, want, sessionDoc[key])
		}
	}

	refsBySeq := make(map[int64]bson.M)
	for _, doc := range docsByCollection[attachmentReferenceCollectionName] {
		seq, ok := doc["seq"].(int64)
		if !ok {
			t.Fatalf("a reference document carries a non-int64 seq: %T", doc["seq"])
		}
		refsBySeq[seq] = doc
	}
	refWithoutClient := refsBySeq[1]
	refWithClient := refsBySeq[2]
	if refWithoutClient == nil || refWithClient == nil {
		t.Fatalf("the two reference documents must be readable, got %v", refsBySeq)
	}
	if _, ok := refWithoutClient["client_msg_id"]; ok {
		t.Fatalf("a reference with an absent client message identifier must not store the field \"client_msg_id\"")
	}
	if v, ok := refWithClient["client_msg_id"].(string); !ok || v != "cm-1" {
		t.Errorf("a reference that carries a client message identifier must store it, got %v", refWithClient["client_msg_id"])
	}
	for i, doc := range []bson.M{refWithoutClient, refWithClient} {
		for _, key := range []string{"reference_id", "attachment_id"} {
			if v, ok := doc[key].(string); !ok || v == "" {
				t.Errorf("reference %d must store %q, got %v", i+1, key, doc[key])
			}
		}
	}

	eventsByKind := make(map[int32]bson.M)
	for _, doc := range docsByCollection[attachmentLifecycleEventCollectionName] {
		kind, ok := doc["kind"].(int32)
		if !ok {
			t.Fatalf("an event document carries a non-int32 kind: %T", doc["kind"])
		}
		eventsByKind[kind] = doc
	}
	minimalEvent := eventsByKind[1]
	fullEvent := eventsByKind[2]
	if minimalEvent == nil || fullEvent == nil {
		t.Fatalf("the two event documents must be readable, got %v", eventsByKind)
	}
	optionalEventFields := []string{
		"reference_id", "attachment_id", "client_msg_id", "storage_expires_at",
		"destroy_version", "reason", "request_id",
	}
	for _, key := range optionalEventFields {
		if _, ok := minimalEvent[key]; ok {
			t.Errorf("a lifecycle event whose reference level field is absent must not store %q", key)
		}
	}
	for _, key := range optionalEventFields {
		if _, ok := fullEvent[key]; !ok {
			t.Errorf("a lifecycle event that carries a reference level field must store %q", key)
		}
	}

	taskDoc := rawAttachmentDocument(t, docsByCollection[attachmentDeleteTaskCollectionName], "task_id", "shape-task")
	for key, want := range map[string]string{"idempotency_key": "shape-key", "target_version_id": "v-1"} {
		if v, ok := taskDoc[key].(string); !ok || v != want {
			t.Errorf("the delete task document must record %s=%q, got %v", key, want, taskDoc[key])
		}
	}

	usageDoc := rawAttachmentDocument(t, docsByCollection[attachmentUsageCollectionName], "scope", "user:shape")
	if v, ok := usageDoc["historical_version_bytes"].(int64); !ok || v != 7 {
		t.Errorf("the usage document must record historical_version_bytes=7, got %v", usageDoc["historical_version_bytes"])
	}
}

// TestAttachmentMongoLegacyRowsAndMigration seeds rows the way a record written
// before the server generated identifiers existed looks and verifies the
// migration against a real database. The migration must backfill the
// identifiers, keep the state, and be idempotent.
func TestAttachmentMongoLegacyRowsAndMigration(t *testing.T) {
	db := contractMongoDatabase(t)
	store, err := NewAttachmentMongo(db)
	if err != nil {
		t.Fatalf("new mongo attachment store: %v", err)
	}
	ctx := context.Background()

	objectID := "legacy-object"
	if _, err := db.Collection(attachmentObjectCollectionName).InsertOne(ctx, bson.M{
		"object_id":               objectID,
		"owner_user_id":           "user-a",
		"owner_device_id":         "dev-1",
		"provider":                "minio",
		"bucket":                  "bucket-a",
		"object_key":              "objects/legacy-object",
		"version_id":              "v-1",
		"container_version":       int32(1),
		"ciphertext_length":       int64(214),
		"chunk_size":              uint32(65536),
		"role":                    int32(1),
		"derived_from_object_id":  "",
		"state":                   AttachmentStateUploaded,
		"reclaim_origin":          AttachmentReclaimOriginUnspecified,
		"storage_expires_at":      int64(9000),
		"attachment_destroy_at":   int64(0),
		"unreferenced_expires_at": int64(0),
		"lifecycle_version":       int64(1),
		"created_at":              int64(1000),
		"updated_at":              int64(1000),
	}); err != nil {
		t.Fatalf("seed the legacy object: %v", err)
	}
	if _, err := db.Collection(attachmentReferenceCollectionName).InsertOne(ctx, bson.M{
		"object_id":       objectID,
		"kind":            AttachmentReferenceMessage,
		"conversation_id": "conv-legacy",
		"seq":             int64(7),
		"user_id":         "user-a",
		"holder_id":       "",
		"state":           AttachmentReferenceStateUnspecified,
		"expires_at":      int64(0),
		"destroy_version": int64(0),
		"destroyed_at":    int64(0),
		"created_at":      int64(1000),
		"updated_at":      int64(1000),
	}); err != nil {
		t.Fatalf("seed the legacy reference: %v", err)
	}

	legacyObject, err := store.GetObject(ctx, objectID)
	if err != nil {
		t.Fatal(err)
	}
	if legacyObject.AttachmentID != "" {
		t.Fatalf("a legacy object must read back without an attachment identifier, got %q", legacyObject.AttachmentID)
	}
	legacyRefs, err := store.ListReferences(ctx, objectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyRefs) != 1 || legacyRefs[0].ReferenceID != "" || legacyRefs[0].AttachmentID != "" {
		t.Fatalf("a legacy reference must read back without identifiers, got %+v", legacyRefs)
	}
	if legacyRefs[0].State != AttachmentReferenceStateUnspecified ||
		!legacyRefs[0].BlocksReclaim(2000) || legacyRefs[0].GrantsAccess(2000) {
		t.Fatalf("an unspecified reference must block a reclamation and grant no access: %+v", legacyRefs[0])
	}
	if _, err := store.GetReference(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unmigrated reference cannot be addressed by identifier, got %v", err)
	}

	objects, references, err := store.MigrateReferenceIdentity(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if objects != 1 || references != 1 {
		t.Fatalf("migration counts: objects=%d references=%d, want 1 and 1", objects, references)
	}
	migratedObject, err := store.GetObject(ctx, objectID)
	if err != nil {
		t.Fatal(err)
	}
	if !identifierShape.MatchString(migratedObject.AttachmentID) {
		t.Fatalf("the migrated object must carry an identifier, got %q", migratedObject.AttachmentID)
	}
	migratedRefs, err := store.ListReferences(ctx, objectID)
	if err != nil {
		t.Fatal(err)
	}
	if len(migratedRefs) != 1 {
		t.Fatalf("the authoritative set must survive the migration, got %d rows", len(migratedRefs))
	}
	migrated := migratedRefs[0]
	if !identifierShape.MatchString(migrated.ReferenceID) {
		t.Fatalf("the migrated reference must carry an identifier, got %q", migrated.ReferenceID)
	}
	if migrated.AttachmentID != migratedObject.AttachmentID {
		t.Fatalf("a migrated reference must carry the identifier of its object, got %q want %q",
			migrated.AttachmentID, migratedObject.AttachmentID)
	}
	if migrated.State != AttachmentReferenceStateUnspecified {
		t.Fatalf("the migration must not change a state, got %d", migrated.State)
	}
	if !migrated.BlocksReclaim(2000) || migrated.GrantsAccess(2000) {
		t.Fatalf("a migrated reference must still block a reclamation and grant no access: %+v", migrated)
	}
	if addressed, err := store.GetReference(ctx, migrated.ReferenceID); err != nil || addressed.ReferenceID != migrated.ReferenceID {
		t.Fatalf("a migrated reference must be addressable by its identifier, got %+v err=%v", addressed, err)
	}

	rawObject := rawAttachmentDocuments(t, ctx, db, attachmentObjectCollectionName)
	if v, ok := rawAttachmentDocument(t, rawObject, "object_id", objectID)["attachment_id"].(string); !ok || v != migratedObject.AttachmentID {
		t.Fatalf("the migrated object document must store attachment_id, got %v want %q",
			rawAttachmentDocument(t, rawObject, "object_id", objectID)["attachment_id"], migratedObject.AttachmentID)
	}
	rawRefs := rawAttachmentDocuments(t, ctx, db, attachmentReferenceCollectionName)
	rawRef := rawAttachmentDocument(t, rawRefs, "object_id", objectID)
	if v, ok := rawRef["reference_id"].(string); !ok || v != migrated.ReferenceID {
		t.Fatalf("the migrated reference document must store reference_id, got %v want %q", rawRef["reference_id"], migrated.ReferenceID)
	}
	if v, ok := rawRef["attachment_id"].(string); !ok || v != migratedObject.AttachmentID {
		t.Fatalf("the migrated reference document must store attachment_id, got %v want %q", rawRef["attachment_id"], migratedObject.AttachmentID)
	}

	objects, references, err = store.MigrateReferenceIdentity(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if objects != 0 || references != 0 {
		t.Fatalf("a second run must migrate nothing, got objects=%d references=%d", objects, references)
	}
	if count, err := store.CountReferences(ctx, objectID); err != nil || count != 1 {
		t.Fatalf("the advisory counter must match the authoritative set, got %d (%v)", count, err)
	}
}

// TestAttachmentMongoStateSurvivesRestart builds a second store over the same
// database, so recovery after a restart is proven against persisted rows rather
// than an in-memory timer.
func TestAttachmentMongoStateSurvivesRestart(t *testing.T) {
	db := contractMongoDatabase(t)
	first, err := NewAttachmentMongo(db)
	if err != nil {
		t.Fatalf("new mongo attachment store: %v", err)
	}
	ctx := context.Background()

	o := newAttachmentObject(contractID(t, "object"), "user-a")
	if err := first.CreateObject(ctx, o); err != nil {
		t.Fatal(err)
	}
	created, err := first.GetObject(ctx, o.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	session := &AttachmentUploadSession{
		UploadID: contractID(t, "upload"), ObjectID: o.ObjectID,
		OwnerUserID: "user-a", OwnerDeviceID: "dev-1",
		PartSize: 5242880, MaxParts: 32, StoragePolicy: 1, RequestedStorageTTLSeconds: 60,
		StorageExpiresAt: 9000, ExpiresAt: 2000, State: AttachmentUploadStatePending,
		ProviderUploadID: "provider-upload-restart", ChecksumAlgorithm: "sha256",
		CiphertextChecksum: []byte{9, 8, 7}, CreatedAt: 1000, UpdatedAt: 1000,
	}
	if err := first.CreateUploadSession(ctx, session); err != nil {
		t.Fatal(err)
	}
	ref, err := first.AddReference(ctx, &AttachmentReference{
		ObjectID: o.ObjectID, Kind: AttachmentReferenceMessage,
		ConversationID: "conv-restart", Seq: 7, UserID: "user-a", ClientMsgID: "cm-restart",
	})
	if err != nil {
		t.Fatal(err)
	}
	task := &AttachmentDeleteTask{
		TaskID: contractID(t, "task"), ObjectID: o.ObjectID,
		IdempotencyKey: contractID(t, "key"),
		Target:         AttachmentDeleteTargetVersion, TargetVersionID: "v-7",
		State: AttachmentDeleteStatePending, NextRunAt: 1000, CreatedAt: 1000, UpdatedAt: 1000,
	}
	if _, err := first.CreateDeleteTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	event, err := first.AppendLifecycleEvent(ctx, &AttachmentLifecycleEvent{
		ObjectID: o.ObjectID, Kind: 1, OccurredAt: 1000,
		ConversationID: "conv-restart", Seq: 7,
		ReferenceID: ref.ReferenceID, AttachmentID: created.AttachmentID,
	})
	if err != nil {
		t.Fatal(err)
	}
	usageScope := contractID(t, "user")
	if err := first.AddUsage(ctx, &AttachmentUsage{
		Scope: usageScope, Day: "2026-12-31", AddedBytes: 42, ObjectCount: 1,
	}); err != nil {
		t.Fatal(err)
	}

	second, err := NewAttachmentMongo(db)
	if err != nil {
		t.Fatalf("new mongo attachment store after restart: %v", err)
	}
	gotObject, err := second.GetObject(ctx, o.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	if gotObject.Provider != created.Provider || gotObject.Bucket != created.Bucket ||
		gotObject.ObjectKey != created.ObjectKey || gotObject.VersionID != created.VersionID ||
		gotObject.AttachmentID != created.AttachmentID || gotObject.LifecycleVersion != created.LifecycleVersion ||
		gotObject.State != created.State {
		t.Fatalf("the object did not survive a fresh store instance: %+v want %+v", gotObject, created)
	}
	gotSession, err := second.GetUploadSession(ctx, session.UploadID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSession.State != AttachmentUploadStatePending ||
		gotSession.ProviderUploadID != session.ProviderUploadID ||
		gotSession.ChecksumAlgorithm != session.ChecksumAlgorithm ||
		!bytes.Equal(gotSession.CiphertextChecksum, session.CiphertextChecksum) {
		t.Fatalf("the upload session did not survive a fresh store instance: %+v", gotSession)
	}
	gotRef, err := second.GetReference(ctx, ref.ReferenceID)
	if err != nil {
		t.Fatal(err)
	}
	if gotRef.ObjectID != ref.ObjectID || gotRef.Kind != ref.Kind ||
		gotRef.ConversationID != ref.ConversationID || gotRef.Seq != ref.Seq ||
		gotRef.UserID != ref.UserID || gotRef.ClientMsgID != ref.ClientMsgID ||
		gotRef.AttachmentID != created.AttachmentID || gotRef.State != AttachmentReferenceStateActive {
		t.Fatalf("the reference did not survive a fresh store instance: %+v", gotRef)
	}
	gotTask, err := second.GetDeleteTask(ctx, task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if gotTask.ObjectID != task.ObjectID || gotTask.IdempotencyKey != task.IdempotencyKey ||
		gotTask.Target != task.Target || gotTask.TargetVersionID != task.TargetVersionID ||
		gotTask.State != AttachmentDeleteStatePending || gotTask.NextRunAt != task.NextRunAt {
		t.Fatalf("the delete task did not survive a fresh store instance: %+v", gotTask)
	}
	due, err := second.ListDueDeleteTasks(ctx, 2000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].TaskID != task.TaskID {
		t.Fatalf("the persisted task must be due after a restart, got %+v", due)
	}
	events, hasMore, err := second.ListLifecycleEvents(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || hasMore || events[0].LifecycleVersion != event.LifecycleVersion ||
		events[0].ReferenceID != ref.ReferenceID || events[0].AttachmentID != created.AttachmentID {
		t.Fatalf("the lifecycle event did not survive a fresh store instance: %+v hasMore=%v", events, hasMore)
	}
	oldest, err := second.OldestLifecycleVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if oldest != event.LifecycleVersion {
		t.Fatalf("the oldest retained version must be %d, got %d", event.LifecycleVersion, oldest)
	}
	gotUsage, err := second.GetUsage(ctx, usageScope, "2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if gotUsage.AddedBytes != 42 || gotUsage.ObjectCount != 1 {
		t.Fatalf("the usage bucket did not survive a fresh store instance: %+v", gotUsage)
	}

	gotTask.State = AttachmentDeleteStateFailed
	gotTask.Attempts = 3
	gotTask.NextRunAt = 4000
	gotTask.LastError = "provider timeout"
	gotTask.UpdatedAt = 4000
	if err := second.UpdateDeleteTask(ctx, gotTask); err != nil {
		t.Fatal(err)
	}
	third, err := NewAttachmentMongo(db)
	if err != nil {
		t.Fatalf("new mongo attachment store after the second restart: %v", err)
	}
	retried, err := third.GetDeleteTask(ctx, task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if retried.Attempts != 3 || retried.State != AttachmentDeleteStateFailed ||
		retried.NextRunAt != 4000 || retried.LastError != "provider timeout" ||
		retried.TargetVersionID != "v-7" {
		t.Fatalf("the retry state did not survive a fresh store instance: %+v", retried)
	}
	if due, err := third.ListDueDeleteTasks(ctx, 2000, 0); err != nil || len(due) != 0 {
		t.Fatalf("a future retry must not be due yet, got %+v (%v)", due, err)
	}
	if due, err := third.ListDueDeleteTasks(ctx, 4000, 0); err != nil || len(due) != 1 || due[0].TaskID != task.TaskID {
		t.Fatalf("the retry must be due at its next run time, got %+v (%v)", due, err)
	}
}
