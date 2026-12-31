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

package acceptance

// This file asserts the rules of the Ledger interface against every
// implementation. The package comment states that both implementations must
// behave identically, because the rule tests run against the in-memory one
// while deployments run the Mongo one. Every rule below is taken from the
// interface documentation in store.go; nothing here asserts behaviour the
// interface does not require.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

const acceptanceMongoURIVar = "ACCEPTANCE_MONGO_URI"

const acceptanceMongoDatabaseBase = "openim_acceptance_it"

// acceptanceMongoDatabaseSequence keeps two databases apart even when two
// calls land in the same nanosecond.
var acceptanceMongoDatabaseSequence int64

// acceptanceMongoDatabase returns a database owned by exactly one test
// invocation. A fixed name would let a concurrent run of this suite drop the
// database another run is asserting on.
func acceptanceMongoDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(acceptanceMongoURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo contract run", acceptanceMongoURIVar)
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
	name := acceptanceMongoDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&acceptanceMongoDatabaseSequence, 1), 10)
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

// contractBackend is one Ledger implementation under test.
type contractBackend struct {
	name string
	open func(t *testing.T, ring KeyRing) Ledger
}

func contractBackends(t *testing.T) []contractBackend {
	t.Helper()
	backends := []contractBackend{{
		name: "memory",
		open: func(t *testing.T, ring KeyRing) Ledger {
			ledger, err := NewMemory(ring)
			if err != nil {
				t.Fatalf("new memory ledger: %v", err)
			}
			return ledger
		},
	}}
	if os.Getenv(acceptanceMongoURIVar) == "" {
		t.Logf("%s is not set: the Mongo backend is NOT exercised by this run", acceptanceMongoURIVar)
		return backends
	}
	backends = append(backends, contractBackend{
		name: "mongo",
		open: func(t *testing.T, ring KeyRing) Ledger {
			ledger, err := NewMongo(acceptanceMongoDatabase(t), ring)
			if err != nil {
				t.Fatalf("new mongo ledger: %v", err)
			}
			return ledger
		},
	})
	return backends
}

// testKeyMaterial returns deterministic material for a version: version 1 is
// the byte sequence 1..32, version 2 is 33..64, and so on.
func testKeyMaterial(version int) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte((version-1)*32 + i + 1)
	}
	return key
}

// testKeyRing is a mutable key ring, so a test can rotate the current
// version, lose a historical key or install unusable material.
type testKeyRing struct {
	mu      sync.Mutex
	current int
	keys    map[int][]byte
}

func newTestKeyRing(current int) *testKeyRing {
	return &testKeyRing{current: current, keys: map[int][]byte{current: testKeyMaterial(current)}}
}

func (r *testKeyRing) Current() (MarkerKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, ok := r.keys[r.current]
	if !ok {
		return MarkerKey{}, ErrKeyUnavailable
	}
	return MarkerKey{Version: r.current, Key: append([]byte(nil), key...)}, nil
}

func (r *testKeyRing) Key(version int) (MarkerKey, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, ok := r.keys[version]
	if !ok {
		return MarkerKey{}, false
	}
	return MarkerKey{Version: version, Key: append([]byte(nil), key...)}, true
}

func (r *testKeyRing) rotateTo(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[version] = testKeyMaterial(version)
	r.current = version
}

func (r *testKeyRing) restore(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[version] = testKeyMaterial(version)
}

func (r *testKeyRing) forget(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.keys, version)
}

func (r *testKeyRing) weaken(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[version] = []byte("too-short")
}

// contractKey returns a business key no other subtest uses.
func contractKey(t *testing.T, suffix string) Key {
	t.Helper()
	name := strings.NewReplacer("/", "_", " ", "_", "#", "_", ":", "_").Replace(t.Name())
	return Key{SendID: name + "_s", ConversationID: name + "_c", ClientMsgID: name + "_" + suffix}
}

// digest returns a well formed envelope digest.
func digest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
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

// TestLedgerContract runs the same rule suite against every backend.
func TestLedgerContract(t *testing.T) {
	for _, backend := range contractBackends(t) {
		backend := backend
		t.Run(backend.name, func(t *testing.T) {
			runLedgerContract(t, backend.open)
		})
	}
}

// newLedger returns a ledger with its own key ring. Every subtest gets its
// own ledger, because compaction scans the whole ledger and a shared one
// would let one subtest compact the records another subtest asserts on.
func newLedger(t *testing.T, open func(t *testing.T, ring KeyRing) Ledger) (Ledger, *testKeyRing) {
	t.Helper()
	ring := newTestKeyRing(1)
	ledger := open(t, ring)
	t.Cleanup(func() { _ = ledger.Close(context.Background()) })
	return ledger, ring
}

func runLedgerContract(t *testing.T, open func(t *testing.T, ring KeyRing) Ledger) {
	ctx := context.Background()

	t.Run("the_first_acceptance_is_created_once", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")

		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || first == nil || !first.Created {
			t.Fatalf("the first acceptance must be created: %+v (%v)", first, err)
		}
		if first.Record.AcceptedTime != 1000 {
			t.Fatalf("the acceptance time must be the server time of the first acceptance, got %d", first.Record.AcceptedTime)
		}
		if first.Record.State != StateAccepted {
			t.Fatalf("a new record must be ACCEPTED, got %s", first.Record.State)
		}
		if len(first.Record.ServerMsgID) != 32 {
			t.Fatalf("the server message ID must be generated, got %q", first.Record.ServerMsgID)
		}
		if first.Record.MarkerEncoding != MarkerEncodingV1 {
			t.Fatalf("the marker encoding must be %d, got %d", MarkerEncodingV1, first.Record.MarkerEncoding)
		}
		if first.Record.EnvelopeDigest != digest("e1") {
			t.Fatalf("the envelope digest must be stored, got %q", first.Record.EnvelopeDigest)
		}

		second, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 9000})
		if err != nil || second == nil || second.Created {
			t.Fatalf("a retry must not create a second record: %+v (%v)", second, err)
		}
		if second.Record.AcceptedTime != first.Record.AcceptedTime {
			t.Fatalf("a retry must keep the first acceptance time: %d != %d", second.Record.AcceptedTime, first.Record.AcceptedTime)
		}
		if second.Record.ServerMsgID != first.Record.ServerMsgID {
			t.Fatalf("a retry must keep the server message ID: %q != %q", second.Record.ServerMsgID, first.Record.ServerMsgID)
		}
		if second.Record.Marker != first.Record.Marker || second.Record.MarkerKeyVersion != first.Record.MarkerKeyVersion {
			t.Fatalf("a retry must keep the marker: %+v", second.Record)
		}
	})

	t.Run("a_retry_with_a_different_envelope_is_a_conflict", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")

		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("the first acceptance must be created: %+v (%v)", first, err)
		}
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e2"), NowMs: 2000}); !errors.Is(err, ErrConflict) {
			t.Fatalf("a different envelope must be ErrConflict, got %v", err)
		}
		stored, err := ledger.Get(ctx, key)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if stored.EnvelopeDigest != digest("e1") || stored.AcceptedTime != 1000 {
			t.Fatalf("a conflict must never overwrite the stored record: %+v", stored)
		}
	})

	t.Run("concurrent_first_acceptance_has_exactly_one_winner", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		const callers = 16

		results := make([]*AcceptResult, callers)
		for i, err := range runConcurrently(callers, func(i int) error {
			res, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
			results[i] = res
			return err
		}) {
			if err != nil {
				t.Fatalf("a concurrent attempt of the same request must not fail: %v", err)
			}
			if results[i] == nil || results[i].Record == nil {
				t.Fatalf("caller %d got no record", i)
			}
		}
		created := 0
		for _, res := range results {
			if res.Created {
				created++
			}
			if res.Record.AcceptedTime != results[0].Record.AcceptedTime || res.Record.ServerMsgID != results[0].Record.ServerMsgID {
				t.Fatalf("every caller must see the same record: %+v vs %+v", res.Record, results[0].Record)
			}
		}
		if created != 1 {
			t.Fatalf("exactly one caller may create the record, got %d", created)
		}
	})

	t.Run("concurrent_conflicting_envelopes_leave_one_record", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		const callers = 16
		digests := []string{digest("e1"), digest("e2")}

		var mu sync.Mutex
		created := 0
		accepted := map[string]int{}
		for _, err := range runConcurrently(callers, func(i int) error {
			res, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digests[i%2], NowMs: 1000})
			if err != nil {
				if errors.Is(err, ErrConflict) {
					return nil
				}
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			if res.Created {
				created++
			}
			accepted[res.Record.EnvelopeDigest]++
			return nil
		}) {
			if err != nil {
				t.Fatalf("a concurrent attempt must fail only with ErrConflict: %v", err)
			}
		}
		if created != 1 {
			t.Fatalf("exactly one envelope may be accepted, got %d creations", created)
		}
		if len(accepted) != 1 {
			t.Fatalf("every successful caller must see the same envelope, got %v", accepted)
		}
		stored, err := ledger.Get(ctx, key)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if accepted[stored.EnvelopeDigest] == 0 {
			t.Fatalf("the stored record must be the one the callers saw: %+v", stored)
		}
	})

	t.Run("a_retry_after_a_key_rotation_returns_the_original_record", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		key := contractKey(t, "m1")

		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("the first acceptance must be created: %+v (%v)", first, err)
		}
		if first.Record.MarkerKeyVersion != 1 {
			t.Fatalf("the record must be written with the current key version, got %d", first.Record.MarkerKeyVersion)
		}

		ring.rotateTo(2)
		retry, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 5000})
		if err != nil || retry == nil || retry.Created {
			t.Fatalf("a retry after a rotation must find the original record: %+v (%v)", retry, err)
		}
		if retry.Record.AcceptedTime != 1000 || retry.Record.ServerMsgID != first.Record.ServerMsgID {
			t.Fatalf("a retry after a rotation must keep the first acceptance: %+v", retry.Record)
		}
		if retry.Record.Marker != first.Record.Marker || retry.Record.MarkerKeyVersion != 1 {
			t.Fatalf("the marker of a record must never be recomputed: %+v", retry.Record)
		}

		// A new acceptance after the rotation uses the new version.
		other := contractKey(t, "m2")
		fresh, err := ledger.Accept(ctx, AcceptRequest{Key: other, EnvelopeDigest: digest("e2"), NowMs: 6000})
		if err != nil || !fresh.Created {
			t.Fatalf("a new acceptance must be created: %+v (%v)", fresh, err)
		}
		if fresh.Record.MarkerKeyVersion != 2 {
			t.Fatalf("a new record must use the current key version, got %d", fresh.Record.MarkerKeyVersion)
		}
	})

	t.Run("key_versions_are_recorded_durably", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		versions, err := ledger.KeyVersions(ctx)
		if err != nil {
			t.Fatalf("KeyVersions: %v", err)
		}
		if len(versions) != 0 {
			t.Fatalf("an empty ledger records no version, got %v", versions)
		}

		if _, err := ledger.Accept(ctx, AcceptRequest{Key: contractKey(t, "m1"), EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		versions, err = ledger.KeyVersions(ctx)
		if err != nil || len(versions) != 1 || versions[0] != 1 {
			t.Fatalf("the current version must be recorded before the first write: %v (%v)", versions, err)
		}

		ring.rotateTo(2)
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: contractKey(t, "m2"), EnvelopeDigest: digest("e2"), NowMs: 2000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		versions, err = ledger.KeyVersions(ctx)
		if err != nil || len(versions) != 2 || versions[0] != 1 || versions[1] != 2 {
			t.Fatalf("both versions must be recorded, oldest first: %v (%v)", versions, err)
		}
	})

	t.Run("a_compacted_record_can_never_be_accepted_again", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")

		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("the first acceptance must be created: %+v (%v)", first, err)
		}
		if err := ledger.MarkTerminal(ctx, key, 2000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}
		n, err := ledger.CompactEligible(ctx, 5000, 0, 10)
		if err != nil || n != 1 {
			t.Fatalf("the terminal record must be compacted: %d (%v)", n, err)
		}

		compacted, err := ledger.Get(ctx, key)
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		if compacted.State != StateCompacted {
			t.Fatalf("the record must be COMPACTED, got %s", compacted.State)
		}
		if compacted.Key != (Key{}) {
			t.Fatalf("a compacted record must not keep the business key: %+v", compacted.Key)
		}
		if compacted.AcceptedTime != 0 || compacted.ServerMsgID != "" || compacted.EnvelopeDigest != "" || compacted.TerminalAt != 0 {
			t.Fatalf("a compacted record must not keep the acceptance data: %+v", compacted)
		}
		if compacted.Marker != first.Record.Marker || compacted.MarkerKeyVersion != first.Record.MarkerKeyVersion {
			t.Fatalf("a compacted record must keep its marker: %+v", compacted)
		}
		if compacted.MarkerEncoding != MarkerEncodingV1 || compacted.CompactedAt != 5000 {
			t.Fatalf("a compacted record must keep its encoding and compaction time: %+v", compacted)
		}

		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 6000}); !errors.Is(err, ErrNotReacceptable) {
			t.Fatalf("a compacted record must never be accepted again, got %v", err)
		}
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e2"), NowMs: 6000}); !errors.Is(err, ErrNotReacceptable) {
			t.Fatalf("a different envelope must not revive a compacted record, got %v", err)
		}
		after, err := ledger.Get(ctx, key)
		if err != nil || after.State != StateCompacted || after.Marker != first.Record.Marker {
			t.Fatalf("a refused request must not change the compacted record: %+v (%v)", after, err)
		}
	})

	t.Run("a_compacted_record_is_refused_after_a_key_rotation", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		key := contractKey(t, "m1")

		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := ledger.MarkTerminal(ctx, key, 2000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}
		if n, err := ledger.CompactEligible(ctx, 5000, 0, 10); err != nil || n != 1 {
			t.Fatalf("the terminal record must be compacted: %d (%v)", n, err)
		}

		ring.rotateTo(2)
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 7000}); !errors.Is(err, ErrNotReacceptable) {
			t.Fatalf("a compacted record must stay refused after a rotation, got %v", err)
		}
		record, err := ledger.Get(ctx, key)
		if err != nil || record.State != StateCompacted {
			t.Fatalf("the compacted record must still be found after a rotation: %+v (%v)", record, err)
		}
	})

	t.Run("compaction_requires_a_terminal_record_of_sufficient_age", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		accepted := contractKey(t, "accepted")
		terminal := contractKey(t, "terminal")

		if _, err := ledger.Accept(ctx, AcceptRequest{Key: accepted, EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: terminal, EnvelopeDigest: digest("e2"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		if err := ledger.MarkTerminal(ctx, terminal, 2000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}

		// A record that is not terminal is never compacted, whatever its age.
		if n, err := ledger.CompactEligible(ctx, 1000000, 0, 10); err != nil || n != 1 {
			t.Fatalf("only the terminal record may be compacted: %d (%v)", n, err)
		}
		record, err := ledger.Get(ctx, accepted)
		if err != nil || record.State != StateAccepted {
			t.Fatalf("a record that is not terminal must stay ACCEPTED: %+v (%v)", record, err)
		}

		// A record younger than minAgeMs is never compacted.
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: contractKey(t, "young"), EnvelopeDigest: digest("e3"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		young := contractKey(t, "young")
		if err := ledger.MarkTerminal(ctx, young, 3000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}
		if n, err := ledger.CompactEligible(ctx, 3000, 1000, 10); err != nil || n != 0 {
			t.Fatalf("a record younger than the minimum age must not be compacted: %d (%v)", n, err)
		}
		if n, err := ledger.CompactEligible(ctx, 4000, 1000, 10); err != nil || n != 1 {
			t.Fatalf("a record that reached the minimum age must be compacted: %d (%v)", n, err)
		}

		if _, err := ledger.CompactEligible(ctx, 5000, -1, 10); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("a negative minimum age must be ErrInvalidRequest, got %v", err)
		}
		if _, err := ledger.CompactEligible(ctx, 5000, 0, 0); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("a limit of zero must be ErrInvalidRequest, got %v", err)
		}
		if _, err := ledger.CompactEligible(ctx, 0, 0, 10); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("an invalid clock must be ErrInvalidRequest, got %v", err)
		}
	})

	t.Run("compaction_takes_the_oldest_records_first_and_is_idempotent", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		keys := []Key{contractKey(t, "old"), contractKey(t, "mid"), contractKey(t, "new")}
		terminalAt := []int64{100, 200, 300}
		for i, key := range keys {
			if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e" + strconv.Itoa(i)), NowMs: 10}); err != nil {
				t.Fatalf("accept %d: %v", i, err)
			}
			if err := ledger.MarkTerminal(ctx, key, terminalAt[i]); err != nil {
				t.Fatalf("mark terminal %d: %v", i, err)
			}
		}

		n, err := ledger.CompactEligible(ctx, 1000, 0, 2)
		if err != nil || n != 2 {
			t.Fatalf("two of three eligible records must be compacted: %d (%v)", n, err)
		}
		for i, key := range keys {
			record, err := ledger.Get(ctx, key)
			if err != nil {
				t.Fatalf("get %d: %v", i, err)
			}
			want := StateTerminal
			if i < 2 {
				want = StateCompacted
			}
			if record.State != want {
				t.Fatalf("record %d must be %s, got %s", i, want, record.State)
			}
		}

		if n, err := ledger.CompactEligible(ctx, 1000, 0, 2); err != nil || n != 1 {
			t.Fatalf("the remaining record must be compacted by a later run: %d (%v)", n, err)
		}
		if n, err := ledger.CompactEligible(ctx, 1000, 0, 2); err != nil || n != 0 {
			t.Fatalf("compaction must be idempotent: %d (%v)", n, err)
		}
		for _, key := range keys {
			if _, err := ledger.Get(ctx, key); err != nil {
				t.Fatalf("compaction must never delete a record: %v", err)
			}
		}
	})

	t.Run("compaction_breaks_ties_by_the_marker", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		keys := []Key{contractKey(t, "tie1"), contractKey(t, "tie2")}
		markers := make([]string, len(keys))
		for i, key := range keys {
			res, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("tie" + strconv.Itoa(i)), NowMs: 10})
			if err != nil || !res.Created {
				t.Fatalf("accept %d: %+v (%v)", i, res, err)
			}
			markers[i] = res.Record.Marker
			if err := ledger.MarkTerminal(ctx, key, 500); err != nil {
				t.Fatalf("mark terminal %d: %v", i, err)
			}
		}

		if n, err := ledger.CompactEligible(ctx, 1000, 0, 1); err != nil || n != 1 {
			t.Fatalf("exactly one record must be compacted: %d (%v)", n, err)
		}
		smaller := 0
		if markers[1] < markers[0] {
			smaller = 1
		}
		compacted, err := ledger.Get(ctx, keys[smaller])
		if err != nil || compacted.State != StateCompacted {
			t.Fatalf("the smaller marker must be compacted first: %+v (%v)", compacted, err)
		}
		kept, err := ledger.Get(ctx, keys[1-smaller])
		if err != nil || kept.State != StateTerminal {
			t.Fatalf("the larger marker must stay terminal: %+v (%v)", kept, err)
		}
	})

	t.Run("an_unavailable_historical_key_fails_closed", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		old := contractKey(t, "old")
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: old, EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
			t.Fatalf("accept: %v", err)
		}
		ring.rotateTo(2)
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: contractKey(t, "new"), EnvelopeDigest: digest("e2"), NowMs: 2000}); err != nil {
			t.Fatalf("accept: %v", err)
		}

		ring.forget(1)
		fresh := contractKey(t, "fresh")
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: fresh, EnvelopeDigest: digest("e3"), NowMs: 3000}); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("an unresolvable recorded version must be ErrKeyUnavailable, got %v", err)
		}
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: old, EnvelopeDigest: digest("e1"), NowMs: 3000}); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("a retry must fail closed too, got %v", err)
		}
		if _, err := ledger.Get(ctx, old); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("a read must fail closed too, got %v", err)
		}

		ring.restore(1)
		if _, err := ledger.Get(ctx, fresh); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a failed acceptance must write nothing, got %v", err)
		}
	})

	t.Run("an_unavailable_current_key_fails_closed", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		ring.forget(1)
		key := contractKey(t, "m1")
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000}); !errors.Is(err, ErrKeyUnavailable) {
			t.Fatalf("an unresolvable current version must be ErrKeyUnavailable, got %v", err)
		}
		ring.restore(1)
		if _, err := ledger.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a failed acceptance must write nothing, got %v", err)
		}
	})

	t.Run("weak_marker_key_material_is_refused", func(t *testing.T) {
		ledger, ring := newLedger(t, open)
		ring.weaken(1)
		key := contractKey(t, "m1")
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000}); !errors.Is(err, ErrInvalidMarkerKey) {
			t.Fatalf("unusable marker key material must be ErrInvalidMarkerKey, got %v", err)
		}
		ring.restore(1)
		if _, err := ledger.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a failed acceptance must write nothing, got %v", err)
		}
	})

	t.Run("an_empty_business_key_component_is_refused", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		for _, key := range []Key{
			{ConversationID: "c1", ClientMsgID: "m1"},
			{SendID: "u1", ClientMsgID: "m1"},
			{SendID: "u1", ConversationID: "c1"},
		} {
			if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an empty business key component must be ErrInvalidRequest, got %v", err)
			}
		}
		// An empty tenant is the single tenant deployment.
		if _, err := ledger.Accept(ctx, AcceptRequest{Key: contractKey(t, "m1"), EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
			t.Fatalf("an empty tenant must be accepted: %v", err)
		}
	})

	t.Run("an_invalid_envelope_digest_is_refused", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		for _, d := range []string{"", "zz", strings.Repeat("a", 63), strings.Repeat("a", 65), "not-a-digest"} {
			if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: d, NowMs: 1000}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("the digest %q must be ErrInvalidRequest, got %v", d, err)
			}
		}
		if _, err := ledger.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a refused request must write nothing, got %v", err)
		}
		// An upper case digest is the same digest.
		upper := strings.ToUpper(digest("e1"))
		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: upper, NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("an upper case digest must be accepted: %+v (%v)", first, err)
		}
		if first.Record.EnvelopeDigest != digest("e1") {
			t.Fatalf("the digest must be normalised, got %q", first.Record.EnvelopeDigest)
		}
	})

	t.Run("an_invalid_clock_is_refused", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		for _, now := range []int64{0, -1} {
			if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: now}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("the clock %d must be ErrInvalidRequest, got %v", now, err)
			}
		}
		if _, err := ledger.Get(ctx, key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a refused request must write nothing, got %v", err)
		}
	})

	t.Run("the_tenant_is_part_of_the_business_key", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		base := contractKey(t, "m1")
		one := base
		one.TenantID = "tenant-a"
		two := base
		two.TenantID = "tenant-b"

		first, err := ledger.Accept(ctx, AcceptRequest{Key: one, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("the first tenant must be accepted: %+v (%v)", first, err)
		}
		second, err := ledger.Accept(ctx, AcceptRequest{Key: two, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !second.Created {
			t.Fatalf("another tenant must get its own record: %+v (%v)", second, err)
		}
		if first.Record.Marker == second.Record.Marker {
			t.Fatal("two tenants must not share a marker")
		}
		if first.Record.ServerMsgID == second.Record.ServerMsgID {
			t.Fatalf("two acceptances must not share a server message ID: %q", first.Record.ServerMsgID)
		}

		retry, err := ledger.Accept(ctx, AcceptRequest{Key: one, EnvelopeDigest: digest("e1"), NowMs: 2000})
		if err != nil || retry.Created || retry.Record.ServerMsgID != first.Record.ServerMsgID {
			t.Fatalf("a retry must stay inside its tenant: %+v (%v)", retry, err)
		}
		stored, err := ledger.Get(ctx, two)
		if err != nil || stored.ServerMsgID != second.Record.ServerMsgID {
			t.Fatalf("a read must stay inside its tenant: %+v (%v)", stored, err)
		}
	})

	t.Run("mark_terminal_is_idempotent_and_final", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("accept: %+v (%v)", first, err)
		}

		if err := ledger.MarkTerminal(ctx, key, 2000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}
		record, err := ledger.Get(ctx, key)
		if err != nil || record.State != StateTerminal || record.TerminalAt != 2000 {
			t.Fatalf("the record must be TERMINAL at 2000: %+v (%v)", record, err)
		}

		if err := ledger.MarkTerminal(ctx, key, 3000); err != nil {
			t.Fatalf("a second mark must be idempotent: %v", err)
		}
		record, err = ledger.Get(ctx, key)
		if err != nil || record.State != StateTerminal || record.TerminalAt != 2000 {
			t.Fatalf("the terminal time must never change: %+v (%v)", record, err)
		}

		// A retry after the terminal state still returns the first acceptance.
		retry, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 4000})
		if err != nil || retry.Created || retry.Record.AcceptedTime != 1000 {
			t.Fatalf("a retry must keep the first acceptance: %+v (%v)", retry, err)
		}
		if retry.Record.State != StateTerminal {
			t.Fatalf("a retry must never move a terminal record back: %+v", retry.Record)
		}

		if err := ledger.MarkTerminal(ctx, contractKey(t, "missing"), 2000); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a missing record must be ErrNotFound, got %v", err)
		}
	})

	t.Run("mark_terminal_on_a_compacted_record_changes_nothing", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		key := contractKey(t, "m1")
		first, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000})
		if err != nil || !first.Created {
			t.Fatalf("accept: %+v (%v)", first, err)
		}
		if err := ledger.MarkTerminal(ctx, key, 2000); err != nil {
			t.Fatalf("mark terminal: %v", err)
		}
		if n, err := ledger.CompactEligible(ctx, 5000, 0, 10); err != nil || n != 1 {
			t.Fatalf("compaction: %d (%v)", n, err)
		}

		if err := ledger.MarkTerminal(ctx, key, 9000); err != nil {
			t.Fatalf("marking a compacted record terminal must be a no-op: %v", err)
		}
		record, err := ledger.Get(ctx, key)
		if err != nil || record.State != StateCompacted || record.CompactedAt != 5000 || record.Marker != first.Record.Marker {
			t.Fatalf("a compacted record must not change: %+v (%v)", record, err)
		}
	})

	t.Run("a_missing_record_is_not_found", func(t *testing.T) {
		ledger, _ := newLedger(t, open)
		if _, err := ledger.Get(ctx, contractKey(t, "missing")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a missing record must be ErrNotFound, got %v", err)
		}
	})
}
