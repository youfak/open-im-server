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

// This file asserts the security rules of the Store interface against every
// implementation. The package comment states that both implementations must
// behave identically, because the rule tests used to run against the in-memory
// one while deployments run the Mongo one. Every rule below is taken from the
// interface documentation in store.go; nothing here asserts behaviour the
// interface does not require.

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const contractMongoURIVar = "E2EESTORE_MONGO_URI"

const contractMongoDatabaseBase = "openim_e2eestore_it"

// contractMongoDatabaseSequence keeps two databases apart even when two calls
// land in the same nanosecond.
var contractMongoDatabaseSequence int64

// contractMongoDatabase returns a database owned by exactly one test
// invocation. A fixed name would let a concurrent run of this suite drop the
// database another run is asserting on.
func contractMongoDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(contractMongoURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo contract run", contractMongoURIVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping: %v", err)
	}
	name := contractMongoDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&contractMongoDatabaseSequence, 1), 10)
	db := client.Database(name)
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := db.Drop(dropCtx); err != nil {
			t.Logf("dropping the test database %q failed: %v", name, err)
		}
		_ = client.Disconnect(context.Background())
	})
	return db
}

// contractBackend is one Store implementation under test.
type contractBackend struct {
	name string
	open func(t *testing.T) Store
}

func contractBackends(t *testing.T) []contractBackend {
	t.Helper()
	backends := []contractBackend{{
		name: "memory",
		open: func(t *testing.T) Store { return NewMemory() },
	}}
	if os.Getenv(contractMongoURIVar) == "" {
		t.Logf("%s is not set: the Mongo backend is NOT exercised by this run", contractMongoURIVar)
		return backends
	}
	backends = append(backends, contractBackend{
		name: "mongo",
		open: func(t *testing.T) Store {
			store, err := NewMongo(contractMongoDatabase(t))
			if err != nil {
				t.Fatalf("new mongo store: %v", err)
			}
			return store
		},
	})
	return backends
}

// contractID returns an identifier that no other subtest uses, so one store
// can serve the whole suite without the subtests interfering.
func contractID(t *testing.T, suffix string) string {
	name := strings.NewReplacer("/", "_", " ", "_", "#", "_", ":", "_").Replace(t.Name())
	return name + "_" + suffix
}

// runConcurrently starts n goroutines at the same moment and returns their
// errors in call order.
func runConcurrently(n int, fn func(i int) error) []error {
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = fn(i)
		}(i)
	}
	close(start)
	wg.Wait()
	return errs
}

func contractDevice(userID, deviceID string, state TrustState, trustVersion int64) *Device {
	return &Device{
		UserID:                userID,
		DeviceID:              deviceID,
		Platform:              1,
		IdentityPublicKey:     []byte{1, 2, 3},
		SigningPublicKey:      []byte{4, 5, 6},
		MLSSignaturePublicKey: []byte{7, 8},
		KeyVersion:            1,
		SignatureAlgorithm:    1,
		DeviceName:            "contract",
		RegisteredAt:          1000,
		TrustState:            state,
		TrustLevel:            1,
		TrustVersion:          trustVersion,
		TrustChangedAt:        1000,
	}
}

func contractKeyPackage(userID, deviceID, keyPackageID string, expiresAt int64) *KeyPackage {
	return &KeyPackage{
		UserID:       userID,
		DeviceID:     deviceID,
		KeyPackageID: keyPackageID,
		Protocol:     "signal",
		CipherSuite:  "suite-1",
		OneTime:      true,
		Material:     []byte{9, 9, 9},
		IssuedAt:     1000,
		ExpiresAt:    expiresAt,
		KeyVersion:   1,
		UploadedAt:   1000,
	}
}

func contractCapability(userID, deviceID string, version int64) *CapabilityRecord {
	return &CapabilityRecord{
		UserID:            userID,
		DeviceID:          deviceID,
		CapabilityVersion: version,
		SdkVersion:        "1.0.0",
		ProtocolVersion:   "1",
		MinSecureVersion:  "1",
		CipherSuite:       "suite-1",
		Capabilities:      []int32{1, 2},
		Options:           []CapabilityOption{{Name: "opt", Mandatory: true}},
		IssuedAt:          1000,
		ExpiresAt:         5000,
		KeyVersion:        1,
	}
}

// TestStoreContract runs the same rule suite against every backend.
func TestStoreContract(t *testing.T) {
	for _, backend := range contractBackends(t) {
		backend := backend
		t.Run(backend.name, func(t *testing.T) {
			runStoreContract(t, backend.open(t))
		})
	}
}

func runStoreContract(t *testing.T, store Store) {
	ctx := context.Background()

	t.Run("bootstrap_is_claimed_exactly_once", func(t *testing.T) {
		user := contractID(t, "u")
		claimed, err := store.BootstrapAccount(ctx, user, 1000)
		if err != nil || !claimed {
			t.Fatalf("the first registration must be claimed: claimed=%v err=%v", claimed, err)
		}
		claimed, err = store.BootstrapAccount(ctx, user, 2000)
		if err != nil || claimed {
			t.Fatalf("a second registration must be refused without an error: claimed=%v err=%v", claimed, err)
		}
	})

	t.Run("concurrent_bootstrap_has_one_winner", func(t *testing.T) {
		user := contractID(t, "u")
		const callers = 16
		wins := 0
		for _, err := range runConcurrently(callers, func(int) error {
			claimed, err := store.BootstrapAccount(ctx, user, 1000)
			if err != nil {
				return err
			}
			if claimed {
				wins++
			}
			return nil
		}) {
			if err != nil {
				t.Fatalf("bootstrap must not fail: %v", err)
			}
		}
		if wins != 1 {
			t.Fatalf("exactly one caller may claim the first registration, got %d", wins)
		}
	})

	t.Run("insert_device_refuses_a_duplicate", func(t *testing.T) {
		user := contractID(t, "u")
		device := contractDevice(user, "d1", TrustStateTrusted, 1)
		if err := store.InsertDevice(ctx, device); err != nil {
			t.Fatalf("insert: %v", err)
		}
		if err := store.InsertDevice(ctx, contractDevice(user, "d1", TrustStateTrusted, 1)); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("a second insert must be refused with ErrDuplicate, got %v", err)
		}
		got, err := store.GetDevice(ctx, user, "d1")
		if err != nil || got.DeviceID != "d1" {
			t.Fatalf("get: %v (%+v)", err, got)
		}
		devices, err := store.ListDevices(ctx, user)
		if err != nil || len(devices) != 1 {
			t.Fatalf("list must return the device: %v (%d)", err, len(devices))
		}
		count, err := store.CountDevices(ctx, user)
		if err != nil || count != 1 {
			t.Fatalf("count must be 1: %v (%d)", err, count)
		}
		if _, err := store.GetDevice(ctx, user, "missing"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown device must be ErrNotFound, got %v", err)
		}
	})

	t.Run("terminal_device_is_never_recreated_or_moved", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.InsertDevice(ctx, contractDevice(user, "d1", TrustStateRevoked, 2)); err != nil {
			t.Fatalf("insert: %v", err)
		}
		// A revoked credential must never be re-created.
		if err := store.InsertDevice(ctx, contractDevice(user, "d1", TrustStateTrusted, 3)); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("re-registering a terminal device must be ErrDuplicate, got %v", err)
		}
		// A write that would change the trust state or the key material must
		// be refused with ErrTerminal.
		revived := contractDevice(user, "d1", TrustStateTrusted, 3)
		revived.IdentityPublicKey = []byte{42}
		if err := store.UpdateDevice(ctx, revived); !errors.Is(err, ErrTerminal) {
			t.Fatalf("a terminal device must refuse a trust or key change with ErrTerminal, got %v", err)
		}
		// Terminal devices are still listed, but never counted as usable.
		devices, err := store.ListDevices(ctx, user)
		if err != nil || len(devices) != 1 {
			t.Fatalf("a terminal device must still be listed: %v (%d)", err, len(devices))
		}
		count, err := store.CountDevices(ctx, user)
		if err != nil || count != 0 {
			t.Fatalf("a terminal device must not be counted: %v (%d)", err, count)
		}
	})

	t.Run("stale_trust_version_is_refused", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.InsertDevice(ctx, contractDevice(user, "d1", TrustStateTrusted, 5)); err != nil {
			t.Fatalf("insert: %v", err)
		}
		if err := store.UpdateDevice(ctx, contractDevice(user, "d1", TrustStateTrusted, 4)); !errors.Is(err, ErrConflict) {
			t.Fatalf("an older trust version must be ErrConflict, got %v", err)
		}
		if err := store.UpdateDevice(ctx, contractDevice(user, "d1", TrustStateActive, 6)); err != nil {
			t.Fatalf("a newer trust version must be accepted: %v", err)
		}
		got, err := store.GetDevice(ctx, user, "d1")
		if err != nil || got.TrustVersion != 6 || got.TrustState != TrustStateActive {
			t.Fatalf("the accepted write must be stored: %v (%+v)", err, got)
		}
	})

	t.Run("trust_record_versions_are_monotonic", func(t *testing.T) {
		user := contractID(t, "u")
		record := func(version int64) *TrustRecord {
			return &TrustRecord{
				UserID:            user,
				DeviceID:          "d1",
				TrustState:        TrustStateTrusted,
				StateChangedAt:    1000 + version,
				ChangedByDeviceID: "d0",
				Version:           version,
			}
		}
		if err := store.AppendTrustRecord(ctx, record(1)); err != nil {
			t.Fatalf("append v1: %v", err)
		}
		if err := store.AppendTrustRecord(ctx, record(1)); !errors.Is(err, ErrConflict) {
			t.Fatalf("re-appending the same version must be ErrConflict, got %v", err)
		}
		if err := store.AppendTrustRecord(ctx, record(2)); err != nil {
			t.Fatalf("append v2: %v", err)
		}
		if err := store.AppendTrustRecord(ctx, record(1)); !errors.Is(err, ErrConflict) {
			t.Fatalf("an older version must be ErrConflict, got %v", err)
		}
		records, err := store.ListTrustRecords(ctx, user)
		if err != nil || len(records) != 2 {
			t.Fatalf("two records must be stored: %v (%d)", err, len(records))
		}
		if records[0].Version != 1 || records[1].Version != 2 {
			t.Fatalf("records must be ordered by version, got %d then %d", records[0].Version, records[1].Version)
		}
	})

	t.Run("challenge_is_single_use_and_expires", func(t *testing.T) {
		user := contractID(t, "u")
		live := &Challenge{
			ChallengeID:        contractID(t, "c1"),
			UserID:             user,
			RequestingDeviceID: "d1",
			IssuedAt:           1000,
			ExpiresAt:          2000,
			SessionID:          "s1",
			DirectoryVersion:   1,
		}
		if err := store.InsertChallenge(ctx, live); err != nil {
			t.Fatalf("insert: %v", err)
		}
		if err := store.InsertChallenge(ctx, live); err == nil {
			t.Fatalf("a second insert of the same challenge id must be refused")
		}
		if got, err := store.GetChallenge(ctx, live.ChallengeID); err != nil || got.Consumed {
			t.Fatalf("get must not consume: %v (%+v)", err, got)
		}
		consumed, err := store.ConsumeChallenge(ctx, live.ChallengeID, "d2", 1500)
		if err != nil || !consumed.Consumed || consumed.ConsumedByDevice != "d2" {
			t.Fatalf("consume: %v (%+v)", err, consumed)
		}
		if _, err := store.ConsumeChallenge(ctx, live.ChallengeID, "d3", 1500); !errors.Is(err, ErrChallengeUsed) {
			t.Fatalf("a consumed challenge must be ErrChallengeUsed, got %v", err)
		}
		expired := &Challenge{
			ChallengeID:        contractID(t, "c2"),
			UserID:             user,
			RequestingDeviceID: "d1",
			IssuedAt:           1000,
			ExpiresAt:          1200,
		}
		if err := store.InsertChallenge(ctx, expired); err != nil {
			t.Fatalf("insert expired: %v", err)
		}
		if _, err := store.ConsumeChallenge(ctx, expired.ChallengeID, "d2", 1500); !errors.Is(err, ErrChallengeExpired) {
			t.Fatalf("an expired challenge must be ErrChallengeExpired, got %v", err)
		}
		if _, err := store.ConsumeChallenge(ctx, contractID(t, "missing"), "d2", 1500); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unknown challenge must be ErrNotFound, got %v", err)
		}
	})

	t.Run("concurrent_challenge_consumption_has_one_winner", func(t *testing.T) {
		user := contractID(t, "u")
		challenge := &Challenge{
			ChallengeID:        contractID(t, "c"),
			UserID:             user,
			RequestingDeviceID: "d1",
			IssuedAt:           1000,
			ExpiresAt:          5000,
		}
		if err := store.InsertChallenge(ctx, challenge); err != nil {
			t.Fatalf("insert: %v", err)
		}
		const callers = 16
		wins := 0
		for _, err := range runConcurrently(callers, func(i int) error {
			if _, err := store.ConsumeChallenge(ctx, challenge.ChallengeID, "d"+strconv.Itoa(i), 2000); err != nil {
				if errors.Is(err, ErrChallengeUsed) {
					return nil
				}
				return err
			}
			wins++
			return nil
		}) {
			if err != nil {
				t.Fatalf("consume must fail only with ErrChallengeUsed: %v", err)
			}
		}
		if wins != 1 {
			t.Fatalf("exactly one caller may consume a single-use challenge, got %d", wins)
		}
	})

	t.Run("directory_rollback_is_refused", func(t *testing.T) {
		user := contractID(t, "u")
		entry := func(version int64) *DirectoryEntry {
			seq, err := store.NextSequence(ctx)
			if err != nil {
				t.Fatalf("next sequence: %v", err)
			}
			return &DirectoryEntry{
				UserID:            user,
				DeviceID:          "d1",
				IdentityPublicKey: []byte{1},
				DirectoryVersion:  version,
				Sequence:          seq,
			}
		}
		if err := store.UpsertDirectoryEntry(ctx, entry(5)); err != nil {
			t.Fatalf("upsert v5: %v", err)
		}
		if err := store.UpsertDirectoryEntry(ctx, entry(4)); !errors.Is(err, ErrConflict) {
			t.Fatalf("an older directory version must be ErrConflict, got %v", err)
		}
		if err := store.UpsertDirectoryEntry(ctx, entry(6)); err != nil {
			t.Fatalf("a newer directory version must be accepted: %v", err)
		}
		first, err := store.NextDirectoryVersion(ctx, user)
		if err != nil {
			t.Fatalf("next directory version: %v", err)
		}
		second, err := store.NextDirectoryVersion(ctx, user)
		if err != nil || second <= first {
			t.Fatalf("the directory version must increase: %v (%d then %d)", err, first, second)
		}
		current, err := store.DirectoryVersion(ctx, user)
		if err != nil || current != second {
			t.Fatalf("the stored directory version must be the last one: %v (%d, want %d)", err, current, second)
		}
	})

	t.Run("directory_entries_are_paged_by_sequence", func(t *testing.T) {
		user := contractID(t, "u")
		var sequences []int64
		for _, deviceID := range []string{"d1", "d2", "d3"} {
			seq, err := store.NextSequence(ctx)
			if err != nil {
				t.Fatalf("next sequence: %v", err)
			}
			sequences = append(sequences, seq)
			if err := store.UpsertDirectoryEntry(ctx, &DirectoryEntry{
				UserID:           user,
				DeviceID:         deviceID,
				DirectoryVersion: 1,
				Sequence:         seq,
			}); err != nil {
				t.Fatalf("upsert %s: %v", deviceID, err)
			}
		}
		page, hasMore, err := store.DirectoryEntries(ctx, user, 0, 2)
		if err != nil || len(page) != 2 || !hasMore {
			t.Fatalf("the first page must hold 2 entries and report more: %v (%d, hasMore=%v)", err, len(page), hasMore)
		}
		if page[0].Sequence != sequences[0] || page[1].Sequence != sequences[1] {
			t.Fatalf("entries must be oldest first, got %d then %d", page[0].Sequence, page[1].Sequence)
		}
		rest, hasMore, err := store.DirectoryEntries(ctx, user, sequences[1], 10)
		if err != nil || len(rest) != 1 || hasMore {
			t.Fatalf("the second page must hold the remaining entry: %v (%d, hasMore=%v)", err, len(rest), hasMore)
		}
		if rest[0].Sequence != sequences[2] {
			t.Fatalf("the remaining entry must be the newest one, got %d", rest[0].Sequence)
		}
	})

	t.Run("token_cannot_be_rebound_to_another_device", func(t *testing.T) {
		user := contractID(t, "u")
		binding := &TokenBinding{UserID: user, PlatformID: 1, TokenID: "t1", Token: "jwt", DeviceID: "d1", BoundAt: 1000}
		if err := store.BindToken(ctx, binding); err != nil {
			t.Fatalf("bind: %v", err)
		}
		rebound := *binding
		rebound.DeviceID = "d2"
		if err := store.BindToken(ctx, &rebound); !errors.Is(err, ErrConflict) {
			t.Fatalf("re-binding a token to another device must be ErrConflict, got %v", err)
		}
		device, err := store.DeviceForToken(ctx, user, 1, "t1")
		if err != nil || device != "d1" {
			t.Fatalf("the token must stay bound to d1: %v (%q)", err, device)
		}
		if _, err := store.DeviceForToken(ctx, user, 1, "unknown"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an unbound token must be ErrNotFound, got %v", err)
		}
		bindings, err := store.TokensForDevice(ctx, user, "d1")
		if err != nil || len(bindings) != 1 {
			t.Fatalf("the device must own one binding: %v (%d)", err, len(bindings))
		}
		if err := store.DeleteTokenBindings(ctx, user, "d1"); err != nil {
			t.Fatalf("delete bindings: %v", err)
		}
		if _, err := store.DeviceForToken(ctx, user, 1, "t1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a deleted binding must be ErrNotFound, got %v", err)
		}
	})

	t.Run("login_records_are_newest_first_and_paged", func(t *testing.T) {
		user := contractID(t, "u")
		for _, at := range []int64{1000, 2000, 3000} {
			if err := store.AppendLoginRecord(ctx, &LoginRecord{
				UserID:            user,
				DeviceID:          "d1",
				LoggedInAt:        at,
				ApproximateRegion: "region",
				Platform:          1,
			}); err != nil {
				t.Fatalf("append %d: %v", at, err)
			}
		}
		page, hasMore, err := store.LoginRecords(ctx, user, "d1", 0, 2)
		if err != nil || len(page) != 2 || !hasMore {
			t.Fatalf("the first page must hold 2 records and report more: %v (%d, hasMore=%v)", err, len(page), hasMore)
		}
		if page[0].LoggedInAt != 3000 || page[1].LoggedInAt != 2000 {
			t.Fatalf("records must be newest first, got %d then %d", page[0].LoggedInAt, page[1].LoggedInAt)
		}
		rest, hasMore, err := store.LoginRecords(ctx, user, "d1", 2000, 10)
		if err != nil || len(rest) != 2 || hasMore {
			t.Fatalf("since must include the boundary record: %v (%d, hasMore=%v)", err, len(rest), hasMore)
		}
	})

	t.Run("key_package_identity_is_unique", func(t *testing.T) {
		user := contractID(t, "u")
		pkg := contractKeyPackage(user, "d1", "kp1", 5000)
		if err := store.InsertKeyPackage(ctx, pkg); err != nil {
			t.Fatalf("insert: %v", err)
		}
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp1", 5000)); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("a re-upload of the same package must be ErrDuplicate, got %v", err)
		}
	})

	t.Run("key_package_claim_is_idempotent_per_operation", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp1", 5000)); err != nil {
			t.Fatalf("insert kp1: %v", err)
		}
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp2", 5000)); err != nil {
			t.Fatalf("insert kp2: %v", err)
		}
		claim := KeyPackageClaim{
			TargetUserID:      user,
			TargetDeviceID:    "d1",
			RequesterUserID:   contractID(t, "requester"),
			RequesterDeviceID: contractID(t, "r1"),
			OperationID:       contractID(t, "op1"),
			Protocol:          "signal",
			CipherSuite:       "suite-1",
			OneTime:           true,
			NowMs:             2000,
		}
		first, _, err := store.ClaimKeyPackage(ctx, claim)
		if err != nil || first == nil {
			t.Fatalf("the first claim must take a package: %v (%+v)", err, first)
		}
		again, _, err := store.ClaimKeyPackage(ctx, claim)
		if err != nil || again == nil {
			t.Fatalf("a retry must return the package that claim already took: %v (%+v)", err, again)
		}
		if again.KeyPackageID != first.KeyPackageID {
			t.Fatalf("a retry must never pick a second package: got %q, want %q", again.KeyPackageID, first.KeyPackageID)
		}
	})

	t.Run("an_operation_id_is_bound_to_one_request", func(t *testing.T) {
		user := contractID(t, "u")
		other := contractID(t, "other")
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp1", 5000)); err != nil {
			t.Fatalf("insert kp1: %v", err)
		}
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(other, "d2", "kp2", 5000)); err != nil {
			t.Fatalf("insert kp2: %v", err)
		}
		claim := KeyPackageClaim{
			TargetUserID:      user,
			TargetDeviceID:    "d1",
			RequesterUserID:   contractID(t, "requester"),
			RequesterDeviceID: contractID(t, "r1"),
			OperationID:       contractID(t, "op1"),
			Protocol:          "signal",
			CipherSuite:       "suite-1",
			OneTime:           true,
			NowMs:             2000,
		}
		first, _, err := store.ClaimKeyPackage(ctx, claim)
		if err != nil || first == nil || first.KeyPackageID != "kp1" {
			t.Fatalf("the first claim must take kp1: %v (%+v)", err, first)
		}

		// An operation ID is signed for exactly one fetch, so reusing it for
		// another target must be refused instead of answered with the package
		// the first fetch took.
		otherTarget := claim
		otherTarget.TargetUserID = other
		otherTarget.TargetDeviceID = "d2"
		got, _, err := store.ClaimKeyPackage(ctx, otherTarget)
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("reusing an operation ID for another target must be ErrConflict, got %v", err)
		}
		if got != nil {
			t.Fatalf("a refused claim must hand out nothing, got %+v", got)
		}
		available, err := store.CountAvailableKeyPackages(ctx, other, "d2", 2000)
		if err != nil || available != 1 {
			t.Fatalf("a refused claim must not consume material: %v (%d)", err, available)
		}

		// The retry rule covers the whole request, not only the target.
		otherSuite := claim
		otherSuite.CipherSuite = "suite-2"
		if _, _, err := store.ClaimKeyPackage(ctx, otherSuite); !errors.Is(err, ErrConflict) {
			t.Fatalf("reusing an operation ID for another cipher suite must be ErrConflict, got %v", err)
		}

		// An honest retry is unaffected.
		again, _, err := store.ClaimKeyPackage(ctx, claim)
		if err != nil || again == nil || again.KeyPackageID != first.KeyPackageID {
			t.Fatalf("an honest retry must still return the same package: %v (%+v)", err, again)
		}
	})

	t.Run("key_package_claim_skips_expired_material", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "expired", 1000)); err != nil {
			t.Fatalf("insert expired: %v", err)
		}
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "valid", 5000)); err != nil {
			t.Fatalf("insert valid: %v", err)
		}
		got, _, err := store.ClaimKeyPackage(ctx, KeyPackageClaim{
			TargetUserID:      user,
			TargetDeviceID:    "d1",
			RequesterUserID:   contractID(t, "requester"),
			RequesterDeviceID: contractID(t, "r1"),
			OperationID:       contractID(t, "op1"),
			Protocol:          "signal",
			CipherSuite:       "suite-1",
			OneTime:           true,
			NowMs:             2000,
		})
		if err != nil || got == nil {
			t.Fatalf("claim: %v (%+v)", err, got)
		}
		if got.KeyPackageID != "valid" {
			t.Fatalf("an expired package must never be handed out, got %q", got.KeyPackageID)
		}
	})

	t.Run("claimed_package_never_returns_to_the_pool", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp1", 5000)); err != nil {
			t.Fatalf("insert: %v", err)
		}
		claim := func(operationID string) (*KeyPackage, int, error) {
			return store.ClaimKeyPackage(ctx, KeyPackageClaim{
				TargetUserID:      user,
				TargetDeviceID:    "d1",
				RequesterUserID:   contractID(t, "requester"),
				RequesterDeviceID: contractID(t, "r1"),
				OperationID:       operationID,
				Protocol:          "signal",
				CipherSuite:       "suite-1",
				OneTime:           true,
				NowMs:             2000,
			})
		}
		if got, _, err := claim(contractID(t, "op1")); err != nil || got == nil {
			t.Fatalf("the first claim must take the package: %v (%+v)", err, got)
		}
		// A different operation must not be served the same material.
		got, remaining, err := claim(contractID(t, "op2"))
		if err != nil {
			t.Fatalf("an exhausted pool is not an error: %v", err)
		}
		if got != nil || remaining != 0 {
			t.Fatalf("a claimed package must never return to the pool, got %+v (remaining %d)", got, remaining)
		}
		available, err := store.CountAvailableKeyPackages(ctx, user, "d1", 2000)
		if err != nil || available != 0 {
			t.Fatalf("no package may remain available: %v (%d)", err, available)
		}
	})

	t.Run("concurrent_key_package_claims_never_overlap", func(t *testing.T) {
		user := contractID(t, "u")
		const packages = 8
		for i := 0; i < packages; i++ {
			if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", "kp"+strconv.Itoa(i), 5000)); err != nil {
				t.Fatalf("insert %d: %v", i, err)
			}
		}
		const callers = 16
		var mu sync.Mutex
		seen := map[string]int{}
		for _, err := range runConcurrently(callers, func(i int) error {
			got, _, err := store.ClaimKeyPackage(ctx, KeyPackageClaim{
				TargetUserID:      user,
				TargetDeviceID:    "d1",
				RequesterUserID:   contractID(t, "requester"),
				RequesterDeviceID: contractID(t, "r") + strconv.Itoa(i),
				OperationID:       contractID(t, "op") + strconv.Itoa(i),
				Protocol:          "signal",
				CipherSuite:       "suite-1",
				OneTime:           true,
				NowMs:             2000,
			})
			if err != nil {
				return err
			}
			if got == nil {
				return nil
			}
			mu.Lock()
			seen[got.KeyPackageID]++
			mu.Unlock()
			return nil
		}) {
			if err != nil {
				t.Fatalf("claim must not fail: %v", err)
			}
		}
		if len(seen) != packages {
			t.Fatalf("every available package must be handed out exactly once, got %d distinct packages", len(seen))
		}
		for id, n := range seen {
			if n != 1 {
				t.Fatalf("package %q was handed out %d times", id, n)
			}
		}
		available, err := store.CountAvailableKeyPackages(ctx, user, "d1", 2000)
		if err != nil || available != 0 {
			t.Fatalf("the pool must be empty afterwards: %v (%d)", err, available)
		}
	})

	t.Run("delete_key_packages_removes_the_inventory", func(t *testing.T) {
		user := contractID(t, "u")
		for _, id := range []string{"kp1", "kp2"} {
			if err := store.InsertKeyPackage(ctx, contractKeyPackage(user, "d1", id, 5000)); err != nil {
				t.Fatalf("insert %s: %v", id, err)
			}
		}
		if err := store.DeleteKeyPackages(ctx, user, "d1"); err != nil {
			t.Fatalf("delete: %v", err)
		}
		available, err := store.CountAvailableKeyPackages(ctx, user, "d1", 2000)
		if err != nil || available != 0 {
			t.Fatalf("a revocation must empty the inventory: %v (%d)", err, available)
		}
		got, remaining, err := store.ClaimKeyPackage(ctx, KeyPackageClaim{
			TargetUserID:      user,
			TargetDeviceID:    "d1",
			RequesterUserID:   contractID(t, "requester"),
			RequesterDeviceID: contractID(t, "r1"),
			OperationID:       contractID(t, "op1"),
			Protocol:          "signal",
			CipherSuite:       "suite-1",
			OneTime:           true,
			NowMs:             2000,
		})
		if err != nil || got != nil || remaining != 0 {
			t.Fatalf("a deleted inventory must hand out nothing: %v (%+v, %d)", err, got, remaining)
		}
	})

	t.Run("capability_version_must_strictly_increase", func(t *testing.T) {
		user := contractID(t, "u")
		if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 2)); err != nil {
			t.Fatalf("upsert v2: %v", err)
		}
		if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 2)); !errors.Is(err, ErrConflict) {
			t.Fatalf("the same version is a replay and must be ErrConflict, got %v", err)
		}
		if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 1)); !errors.Is(err, ErrConflict) {
			t.Fatalf("an older version must be ErrConflict, got %v", err)
		}
		if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 3)); err != nil {
			t.Fatalf("a newer version must be accepted: %v", err)
		}
		got, err := store.GetCapabilities(ctx, user, "d1")
		if err != nil || got.CapabilityVersion != 3 {
			t.Fatalf("the newest declaration must be stored: %v (%+v)", err, got)
		}
		// An expired declaration is still returned: expiry is a policy of the
		// caller, not a reason to hide state.
		expired := contractCapability(user, "d2", 1)
		expired.ExpiresAt = 1
		if err := store.UpsertCapabilities(ctx, expired); err != nil {
			t.Fatalf("upsert expired: %v", err)
		}
		if got, err := store.GetCapabilities(ctx, user, "d2"); err != nil || got.CapabilityVersion != 1 {
			t.Fatalf("an expired declaration must still be returned: %v (%+v)", err, got)
		}
	})

	t.Run("capability_record_is_scoped_to_its_account", func(t *testing.T) {
		user := contractID(t, "u")
		other := contractID(t, "other")
		if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 1)); err != nil {
			t.Fatalf("upsert: %v", err)
		}
		if _, err := store.GetCapabilities(ctx, other, "d1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("another account must not read the declaration: %v", err)
		}
		records, err := store.ListCapabilities(ctx, other)
		if err != nil || len(records) != 0 {
			t.Fatalf("another account must list nothing: %v (%d)", err, len(records))
		}
		records, err = store.ListCapabilities(ctx, user)
		if err != nil || len(records) != 1 {
			t.Fatalf("the owner must list its declaration: %v (%d)", err, len(records))
		}
	})

	t.Run("concurrent_capability_upsert_has_one_winner_per_version", func(t *testing.T) {
		user := contractID(t, "u")
		const callers = 16
		wins := 0
		for _, err := range runConcurrently(callers, func(int) error {
			if err := store.UpsertCapabilities(ctx, contractCapability(user, "d1", 7)); err != nil {
				if errors.Is(err, ErrConflict) {
					return nil
				}
				return err
			}
			wins++
			return nil
		}) {
			if err != nil {
				t.Fatalf("upsert must fail only with ErrConflict: %v", err)
			}
		}
		if wins != 1 {
			t.Fatalf("exactly one caller may store a given version, got %d", wins)
		}
	})
}
