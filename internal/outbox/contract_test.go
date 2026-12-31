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

package outbox

// This file asserts the rules of the Outbox interface against every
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

const outboxMongoURIVar = "OUTBOX_MONGO_URI"

const outboxMongoDatabaseBase = "openim_outbox_it"

// outboxMongoDatabaseSequence keeps two databases apart even when two calls
// land in the same nanosecond.
var outboxMongoDatabaseSequence int64

// outboxMongoDatabase returns a database owned by exactly one test invocation.
// A fixed name would let a concurrent run of this suite drop the database
// another run is asserting on.
func outboxMongoDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(outboxMongoURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo contract run", outboxMongoURIVar)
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
	name := outboxMongoDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&outboxMongoDatabaseSequence, 1), 10)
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

// contractBackend is one Outbox implementation under test.
type contractBackend struct {
	name string
	open func(t *testing.T) Outbox
}

func contractBackends(t *testing.T) []contractBackend {
	t.Helper()
	backends := []contractBackend{{
		name: "memory",
		open: func(t *testing.T) Outbox {
			box, err := NewMemory()
			if err != nil {
				t.Fatalf("new memory outbox: %v", err)
			}
			return box
		},
	}}
	if os.Getenv(outboxMongoURIVar) == "" {
		t.Logf("%s is not set: the Mongo backend is NOT exercised by this run", outboxMongoURIVar)
		return backends
	}
	backends = append(backends, contractBackend{
		name: "mongo",
		open: func(t *testing.T) Outbox {
			box, err := NewMongo(outboxMongoDatabase(t))
			if err != nil {
				t.Fatalf("new mongo outbox: %v", err)
			}
			return box
		},
	})
	return backends
}

func testKey(clientMsgID string) Key {
	return Key{SendID: "u1", ConversationID: "c1", ClientMsgID: clientMsgID}
}

// testEnvelopeFor builds a valid whitelist envelope whose stable identity
// matches key, so every rule exercises an envelope the outbox accepts.
func testEnvelopeFor(key Key, ciphertext string) Envelope {
	return Envelope{
		Version:     EnvelopeVersion1,
		SendID:      key.SendID,
		ClientMsgID: key.ClientMsgID,
		RecvID:      "recv-1",
		SessionType: envelopeSessionSingle,
		ContentType: 101,
		SendTime:    1000,
		Ciphertext:  []byte(ciphertext),
	}
}

// envelopeOfEncodedSize builds a valid envelope whose canonical encoding is
// exactly size bytes.
func envelopeOfEncodedSize(t *testing.T, key Key, size int) Envelope {
	t.Helper()
	envelope := testEnvelopeFor(key, "x")
	overhead := len(envelope.Encode()) - len(envelope.Ciphertext)
	if size <= overhead {
		t.Fatalf("an encoded envelope of %d bytes is too small: the metadata alone is %d bytes", size, overhead)
	}
	envelope.Ciphertext = make([]byte, size-overhead)
	return envelope
}

func digestOf(envelope Envelope) string {
	sum := sha256.Sum256(envelope.Encode())
	return hex.EncodeToString(sum[:])
}

func digestOfBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mustEnqueue(t *testing.T, box Outbox, key Key, envelope Envelope, nowMs int64) *EnqueueResult {
	t.Helper()
	res, err := box.Enqueue(context.Background(), EnqueueRequest{Key: key, Envelope: envelope, NowMs: nowMs})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if res.Task == nil {
		t.Fatalf("enqueue returned no task")
	}
	return res
}

func mustGet(t *testing.T, box Outbox, key Key) *Task {
	t.Helper()
	task, err := box.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	return task
}

// mustAcquire takes the lease of key for owner, so a terminal write of a rule
// can carry the token of the attempt that holds it.
func mustAcquire(t *testing.T, box Outbox, key Key, owner string, nowMs, leaseMs int64) {
	t.Helper()
	ok, err := box.Acquire(context.Background(), key, owner, nowMs, leaseMs)
	if err != nil || !ok {
		t.Fatalf("acquire the lease of %q for %q: %v (%v)", key.ClientMsgID, owner, ok, err)
	}
}

// rules are the behaviours the interface requires. Each one runs against a
// fresh backend.
var rules = []struct {
	name string
	run  func(t *testing.T, box Outbox)
}{
	{
		name: "a first enqueue stores a pending task with its envelope",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			res := mustEnqueue(t, box, key, envelope, 1000)
			if !res.Created {
				t.Fatalf("the first enqueue must create the task")
			}
			task := res.Task
			if task.State != StatePending {
				t.Fatalf("a new task must be pending, got %q", task.State)
			}
			if !task.Envelope.Equal(envelope) {
				t.Fatalf("the pending task must carry the envelope, got %q", task.Envelope.Ciphertext)
			}
			if task.EnvelopeDigest != digestOf(envelope) {
				t.Fatalf("the digest must be the SHA-256 of the envelope, got %q", task.EnvelopeDigest)
			}
			if task.Attempts != 0 || task.NextAttemptAt != 1000 {
				t.Fatalf("a new task must be due immediately with no attempts, got %d/%d", task.Attempts, task.NextAttemptAt)
			}
			if task.CreatedAt != 1000 || task.PublishedAt != 0 || task.CancelledAt != 0 {
				t.Fatalf("a new task must record only its creation time, got %d/%d/%d", task.CreatedAt, task.PublishedAt, task.CancelledAt)
			}
			if task.LeaseOwner != "" || task.LeaseUntil != 0 {
				t.Fatalf("a new task must carry no lease, got %q/%d", task.LeaseOwner, task.LeaseUntil)
			}
			stored := mustGet(t, box, key)
			if stored.State != StatePending || !stored.Envelope.Equal(envelope) {
				t.Fatalf("the stored task must be the pending task with its envelope")
			}
		},
	},
	{
		name: "the same key and the same envelope is idempotent",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, envelope, 1000)
			res := mustEnqueue(t, box, key, envelope, 2000)
			if res.Created {
				t.Fatalf("a retry must not create a second task")
			}
			if res.Task.State != StatePending || !res.Task.Envelope.Equal(envelope) {
				t.Fatalf("a retry must return the stored pending task")
			}
			if res.Task.CreatedAt != 1000 || res.Task.UpdatedAt != 1000 || res.Task.NextAttemptAt != 1000 {
				t.Fatalf("a retry must not move any timestamp, got %d/%d/%d", res.Task.CreatedAt, res.Task.UpdatedAt, res.Task.NextAttemptAt)
			}
		},
	},
	{
		name: "the same key with a different envelope is a conflict that never overwrites",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			first := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, first, 1000)
			_, err := box.Enqueue(context.Background(), EnqueueRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-2"), NowMs: 2000})
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("a different envelope must be a conflict, got %v", err)
			}
			stored := mustGet(t, box, key)
			if !stored.Envelope.Equal(first) || stored.EnvelopeDigest != digestOf(first) {
				t.Fatalf("the stored envelope must never be overwritten")
			}
			if stored.CreatedAt != 1000 {
				t.Fatalf("a refused enqueue must not touch the stored task")
			}
		},
	},
	{
		name: "a malformed request writes nothing",
		run: func(t *testing.T, box Outbox) {
			valid := testKey("m1")
			cases := []struct {
				name string
				req  EnqueueRequest
			}{
				{"empty send id", EnqueueRequest{Key: Key{ConversationID: "c1", ClientMsgID: "m1"}, Envelope: testEnvelopeFor(valid, "x"), NowMs: 1000}},
				{"empty conversation id", EnqueueRequest{Key: Key{SendID: "u1", ClientMsgID: "m1"}, Envelope: testEnvelopeFor(valid, "x"), NowMs: 1000}},
				{"empty client message id", EnqueueRequest{Key: Key{SendID: "u1", ConversationID: "c1"}, Envelope: testEnvelopeFor(valid, "x"), NowMs: 1000}},
				{"empty envelope", EnqueueRequest{Key: valid, Envelope: Envelope{}, NowMs: 1000}},
				{"zero time", EnqueueRequest{Key: valid, Envelope: testEnvelopeFor(valid, "x"), NowMs: 0}},
				{"negative time", EnqueueRequest{Key: valid, Envelope: testEnvelopeFor(valid, "x"), NowMs: -1}},
				{"oversized envelope", EnqueueRequest{Key: valid, Envelope: envelopeOfEncodedSize(t, valid, MaxEnvelopeBytes+1), NowMs: 1000}},
			}
			for _, tc := range cases {
				_, err := box.Enqueue(context.Background(), tc.req)
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("%s must be refused with ErrInvalidRequest, got %v", tc.name, err)
				}
			}
			if _, err := box.Get(context.Background(), valid); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a refused enqueue must write nothing, got %v", err)
			}
			pending, err := box.CountPending(context.Background())
			if err != nil {
				t.Fatalf("count pending: %v", err)
			}
			if pending != 0 {
				t.Fatalf("a refused enqueue must leave no pending task, got %d", pending)
			}
		},
	},
	{
		name: "the digest is computed from the envelope",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			res := mustEnqueue(t, box, key, envelope, 1000)
			digest := res.Task.EnvelopeDigest
			if len(digest) != 64 || digest != strings.ToLower(digest) {
				t.Fatalf("the digest must be 64 lower case hexadecimal characters, got %q", digest)
			}
			if digest != digestOf(envelope) {
				t.Fatalf("the digest must be the SHA-256 of the envelope")
			}
		},
	},
	{
		name: "concurrent enqueues of one key create one task",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			const workers = 16
			var created int64
			var wg sync.WaitGroup
			for i := 0; i < workers; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					res, err := box.Enqueue(context.Background(), EnqueueRequest{Key: key, Envelope: envelope, NowMs: 1000})
					if err != nil {
						t.Errorf("enqueue: %v", err)
						return
					}
					if res.Created {
						atomic.AddInt64(&created, 1)
					}
					if res.Task.EnvelopeDigest != digestOf(envelope) {
						t.Errorf("every attempt must see the same digest")
					}
				}()
			}
			wg.Wait()
			if created != 1 {
				t.Fatalf("exactly one attempt must create the task, got %d", created)
			}
			pending, err := box.CountPending(context.Background())
			if err != nil || pending != 1 {
				t.Fatalf("one key must leave one pending task, got %d (%v)", pending, err)
			}
		},
	},
	{
		name: "a finished task is never made pending again",
		run: func(t *testing.T, box Outbox) {
			published := testKey("published")
			cancelled := testKey("cancelled")
			mustEnqueue(t, box, published, testEnvelopeFor(published, "ciphertext-1"), 1000)
			mustEnqueue(t, box, cancelled, testEnvelopeFor(cancelled, "ciphertext-1"), 1000)
			mustAcquire(t, box, published, "w1", 1000, 5000)
			mustAcquire(t, box, cancelled, "w1", 1000, 5000)
			if applied, err := box.MarkPublished(context.Background(), published, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			if applied, err := box.MarkCancelled(context.Background(), cancelled, "w1", 2000, "deleted"); err != nil || !applied {
				t.Fatalf("mark cancelled: %v (%v)", applied, err)
			}
			for _, tc := range []struct {
				key  Key
				want State
			}{{published, StatePublished}, {cancelled, StateCancelled}} {
				res := mustEnqueue(t, box, tc.key, testEnvelopeFor(tc.key, "ciphertext-1"), 3000)
				if res.Created {
					t.Fatalf("a finished task must never be created again")
				}
				if res.Task.State != tc.want {
					t.Fatalf("the finished task must stay %q, got %q", tc.want, res.Task.State)
				}
				if !res.Task.Envelope.IsZero() {
					t.Fatalf("a finished task must not carry an envelope again")
				}
			}
		},
	},
	{
		name: "get reports not found and rejects a malformed key",
		run: func(t *testing.T, box Outbox) {
			if _, err := box.Get(context.Background(), testKey("missing")); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			if _, err := box.Get(context.Background(), Key{SendID: "u1"}); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a malformed key must be ErrInvalidRequest, got %v", err)
			}
		},
	},
	{
		name: "publishing clears the envelope and is idempotent",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			task := mustGet(t, box, key)
			if task.State != StatePublished || !task.Envelope.IsZero() || task.PublishedAt != 2000 {
				t.Fatalf("a published task must lose its envelope and fix its time, got %q/%d/%d", task.State, len(task.Envelope.Ciphertext), task.PublishedAt)
			}
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 3000); err != nil || applied {
				t.Fatalf("a second mark published must be a no-op, got %v (%v)", applied, err)
			}
			task = mustGet(t, box, key)
			if task.PublishedAt != 2000 || task.UpdatedAt != 2000 {
				t.Fatalf("a second mark published must keep the first time, got %d/%d", task.PublishedAt, task.UpdatedAt)
			}
			if _, err := box.MarkPublished(context.Background(), testKey("missing"), "w1", 2000); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			if _, err := box.MarkPublished(context.Background(), Key{SendID: "u1"}, "w1", 2000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a malformed key must be ErrInvalidRequest, got %v", err)
			}
		},
	},
	{
		name: "a cancelled task can never be published",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if applied, err := box.MarkCancelled(context.Background(), key, "w1", 2000, "deleted"); err != nil || !applied {
				t.Fatalf("mark cancelled: %v (%v)", applied, err)
			}
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 3000); !errors.Is(err, ErrNotPending) || applied {
				t.Fatalf("publishing a cancelled task must be ErrNotPending, got %v (%v)", applied, err)
			}
			if task := mustGet(t, box, key); task.State != StateCancelled {
				t.Fatalf("the cancelled task must stay cancelled, got %q", task.State)
			}
		},
	},
	{
		name: "cancelling clears the envelope and is idempotent",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if applied, err := box.MarkCancelled(context.Background(), key, "w1", 2000, "deleted"); err != nil || !applied {
				t.Fatalf("mark cancelled: %v (%v)", applied, err)
			}
			task := mustGet(t, box, key)
			if task.State != StateCancelled || !task.Envelope.IsZero() || task.CancelledAt != 2000 || task.CancelReason != "deleted" {
				t.Fatalf("a cancelled task must lose its envelope and keep its reason, got %q/%d/%d/%q", task.State, len(task.Envelope.Ciphertext), task.CancelledAt, task.CancelReason)
			}
			if applied, err := box.MarkCancelled(context.Background(), key, "w1", 3000, "other"); err != nil || applied {
				t.Fatalf("a second cancel must be a no-op, got %v (%v)", applied, err)
			}
			task = mustGet(t, box, key)
			if task.CancelledAt != 2000 || task.CancelReason != "deleted" {
				t.Fatalf("a second cancel must keep the first reason and time, got %d/%q", task.CancelledAt, task.CancelReason)
			}
			if _, err := box.MarkCancelled(context.Background(), testKey("missing"), "w1", 2000, "x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			if _, err := box.MarkCancelled(context.Background(), key, "w1", 4000, strings.Repeat("r", MaxCancelReasonBytes+1)); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an oversized reason must be ErrInvalidRequest, got %v", err)
			}
		},
	},
	{
		name: "a published task can never be cancelled",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			if applied, err := box.MarkCancelled(context.Background(), key, "w1", 3000, "deleted"); !errors.Is(err, ErrNotPending) || applied {
				t.Fatalf("cancelling a published task must be ErrNotPending, got %v (%v)", applied, err)
			}
			if task := mustGet(t, box, key); task.State != StatePublished {
				t.Fatalf("the published task must stay published, got %q", task.State)
			}
		},
	},
	{
		name: "retry later records the attempt and releases the lease",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			if ok, err := box.Acquire(context.Background(), key, "w1", 1000, 5000); err != nil || !ok {
				t.Fatalf("acquire: %v (%v)", ok, err)
			}
			if err := box.RetryLater(context.Background(), key, "w1", 2000, 5000, "boom"); err != nil {
				t.Fatalf("retry later: %v", err)
			}
			task := mustGet(t, box, key)
			if task.Attempts != 1 || task.NextAttemptAt != 5000 || task.LastError != "boom" {
				t.Fatalf("the attempt must be recorded, got %d/%d/%q", task.Attempts, task.NextAttemptAt, task.LastError)
			}
			if task.LeaseOwner != "" || task.LeaseUntil != 0 {
				t.Fatalf("a retry must release the lease, got %q/%d", task.LeaseOwner, task.LeaseUntil)
			}
			if task.State != StatePending || task.Envelope.IsZero() {
				t.Fatalf("a retry must keep the task pending with its envelope")
			}
			// The retry released the lease, so the next attempt takes it again
			// with its own token before it may record the second failure.
			mustAcquire(t, box, key, "w1", 6000, 5000)
			if err := box.RetryLater(context.Background(), key, "w1", 6000, 9000, "boom again"); err != nil {
				t.Fatalf("a second retry later: %v", err)
			}
			if task := mustGet(t, box, key); task.Attempts != 2 || task.NextAttemptAt != 9000 {
				t.Fatalf("the second attempt must be recorded, got %d/%d", task.Attempts, task.NextAttemptAt)
			}
			if err := box.RetryLater(context.Background(), key, "w1", 9000, 8000, "backwards"); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a next attempt before now must be ErrInvalidRequest, got %v", err)
			}
			if err := box.RetryLater(context.Background(), key, "w1", 9000, 9500, strings.Repeat("e", MaxLastErrorBytes+1)); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an oversized error must be ErrInvalidRequest, got %v", err)
			}
			if task := mustGet(t, box, key); task.Attempts != 2 || task.NextAttemptAt != 9000 {
				t.Fatalf("a refused retry must change nothing")
			}
			if err := box.RetryLater(context.Background(), testKey("missing"), "w1", 2000, 3000, "x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			mustAcquire(t, box, key, "w1", 10000, 5000)
			if _, err := box.MarkPublished(context.Background(), key, "w1", 10000); err != nil {
				t.Fatalf("mark published: %v", err)
			}
			if err := box.RetryLater(context.Background(), key, "w1", 11000, 12000, "late"); !errors.Is(err, ErrNotPending) {
				t.Fatalf("a retry on a published task must be ErrNotPending, got %v", err)
			}
		},
	},
	{
		name: "a due pending task is claimed and leased",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, envelope, 1000)
			tasks, err := box.ClaimDue(context.Background(), 1000, 5000, "w1", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 1 {
				t.Fatalf("the due task must be claimed, got %d", len(tasks))
			}
			if !tasks[0].Envelope.Equal(envelope) || tasks[0].State != StatePending {
				t.Fatalf("a claimed task must carry its envelope and stay pending")
			}
			if tasks[0].LeaseOwner != "w1" || tasks[0].LeaseUntil != 6000 {
				t.Fatalf("claiming must take the lease, got %q/%d", tasks[0].LeaseOwner, tasks[0].LeaseUntil)
			}
			stored := mustGet(t, box, key)
			if stored.LeaseOwner != "w1" || stored.LeaseUntil != 6000 {
				t.Fatalf("the lease must be durable, got %q/%d", stored.LeaseOwner, stored.LeaseUntil)
			}
		},
	},
	{
		name: "a task under an unexpired lease of another owner is not claimed",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			if _, err := box.ClaimDue(context.Background(), 1000, 5000, "w1", 10); err != nil {
				t.Fatalf("claim due: %v", err)
			}
			tasks, err := box.ClaimDue(context.Background(), 2000, 5000, "w2", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 0 {
				t.Fatalf("a leased task must not be claimed again, got %d", len(tasks))
			}
		},
	},
	{
		name: "an expired lease can be taken over",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			if _, err := box.ClaimDue(context.Background(), 1000, 5000, "w1", 10); err != nil {
				t.Fatalf("claim due: %v", err)
			}
			tasks, err := box.ClaimDue(context.Background(), 6000, 5000, "w2", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 1 || tasks[0].LeaseOwner != "w2" || tasks[0].LeaseUntil != 11000 {
				t.Fatalf("an expired lease must be taken over, got %d tasks", len(tasks))
			}
		},
	},
	{
		name: "claim due is ordered and limited",
		run: func(t *testing.T, box Outbox) {
			for i, id := range []string{"a", "b", "c"} {
				mustEnqueue(t, box, testKey(id), testEnvelopeFor(testKey(id), "ciphertext-"+id), int64(1000+i*1000))
			}
			tasks, err := box.ClaimDue(context.Background(), 5000, 1000, "w1", 2)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 2 {
				t.Fatalf("the limit must be honoured, got %d", len(tasks))
			}
			if tasks[0].Key.ClientMsgID != "a" || tasks[1].Key.ClientMsgID != "b" {
				t.Fatalf("the oldest tasks must come first, got %q/%q", tasks[0].Key.ClientMsgID, tasks[1].Key.ClientMsgID)
			}
			// Another worker must not be able to take the two leased tasks.
			rest, err := box.ClaimDue(context.Background(), 5000, 1000, "w2", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(rest) != 1 || rest[0].Key.ClientMsgID != "c" {
				t.Fatalf("only the unclaimed task must remain, got %d", len(rest))
			}
		},
	},
	{
		name: "claim due rejects invalid arguments",
		run: func(t *testing.T, box Outbox) {
			cases := []struct {
				name    string
				nowMs   int64
				leaseMs int64
				owner   string
				limit   int
			}{
				{"zero limit", 1000, 1000, "w1", 0},
				{"negative limit", 1000, 1000, "w1", -1},
				{"negative lease", 1000, -1, "w1", 10},
				{"empty owner", 1000, 1000, "", 10},
				{"zero time", 0, 1000, "w1", 10},
			}
			for _, tc := range cases {
				if _, err := box.ClaimDue(context.Background(), tc.nowMs, tc.leaseMs, tc.owner, tc.limit); !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("%s must be ErrInvalidRequest, got %v", tc.name, err)
				}
			}
		},
	},
	{
		name: "acquire reports whether the lease was taken",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			if ok, err := box.Acquire(context.Background(), key, "w1", 1000, 5000); err != nil || !ok {
				t.Fatalf("the first acquire must take the lease, got %v (%v)", ok, err)
			}
			if ok, err := box.Acquire(context.Background(), key, "w1", 2000, 5000); err != nil || !ok {
				t.Fatalf("the owner must be able to take its own lease again, got %v (%v)", ok, err)
			}
			if ok, err := box.Acquire(context.Background(), key, "w2", 3000, 5000); err != nil || ok {
				t.Fatalf("another owner must not take an unexpired lease, got %v (%v)", ok, err)
			}
			if ok, err := box.Acquire(context.Background(), key, "w2", 7000, 5000); err != nil || !ok {
				t.Fatalf("an expired lease must be taken over, got %v (%v)", ok, err)
			}
			if _, err := box.Acquire(context.Background(), key, "", 8000, 5000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an empty owner must be ErrInvalidRequest, got %v", err)
			}
			if _, err := box.Acquire(context.Background(), key, "w1", 8000, -1); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a negative lease must be ErrInvalidRequest, got %v", err)
			}
			if _, err := box.Acquire(context.Background(), testKey("missing"), "w1", 8000, 5000); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			if _, err := box.MarkPublished(context.Background(), key, "w2", 9000); err != nil {
				t.Fatalf("mark published: %v", err)
			}
			if _, err := box.Acquire(context.Background(), key, "w1", 10000, 5000); !errors.Is(err, ErrNotPending) {
				t.Fatalf("acquiring a finished task must be ErrNotPending, got %v", err)
			}
		},
	},
	{
		name: "claiming does not change the state or the attempts",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, envelope, 1000)
			if _, err := box.ClaimDue(context.Background(), 1000, 5000, "w1", 10); err != nil {
				t.Fatalf("claim due: %v", err)
			}
			task := mustGet(t, box, key)
			if task.State != StatePending || task.Attempts != 0 || !task.Envelope.Equal(envelope) {
				t.Fatalf("claiming must only take a lease, got %q/%d/%d", task.State, task.Attempts, len(task.Envelope.Ciphertext))
			}
		},
	},
	{
		name: "count pending counts only pending tasks",
		run: func(t *testing.T, box Outbox) {
			for _, id := range []string{"a", "b", "c"} {
				mustEnqueue(t, box, testKey(id), testEnvelopeFor(testKey(id), "ciphertext-"+id), 1000)
			}
			mustAcquire(t, box, testKey("a"), "w1", 1000, 5000)
			mustAcquire(t, box, testKey("b"), "w1", 1000, 5000)
			if _, err := box.MarkPublished(context.Background(), testKey("a"), "w1", 2000); err != nil {
				t.Fatalf("mark published: %v", err)
			}
			if _, err := box.MarkCancelled(context.Background(), testKey("b"), "w1", 2000, "deleted"); err != nil {
				t.Fatalf("mark cancelled: %v", err)
			}
			pending, err := box.CountPending(context.Background())
			if err != nil {
				t.Fatalf("count pending: %v", err)
			}
			if pending != 1 {
				t.Fatalf("only the pending task must be counted, got %d", pending)
			}
		},
	},
	{
		name: "an envelope at the size limit is accepted",
		run: func(t *testing.T, box Outbox) {
			envelope := envelopeOfEncodedSize(t, testKey("m1"), MaxEnvelopeBytes)
			res := mustEnqueue(t, box, testKey("m1"), envelope, 1000)
			if len(res.Task.Envelope.Encode()) != MaxEnvelopeBytes {
				t.Fatalf("an envelope at the limit must be stored whole, got %d bytes", len(res.Task.Envelope.Encode()))
			}
		},
	},
	{
		name: "a task scheduled in the future is not claimed",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if err := box.RetryLater(context.Background(), key, "w1", 1000, 9000, "boom"); err != nil {
				t.Fatalf("retry later: %v", err)
			}
			tasks, err := box.ClaimDue(context.Background(), 2000, 1000, "w1", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 0 {
				t.Fatalf("a task that is not due must not be claimed, got %d", len(tasks))
			}
			tasks, err = box.ClaimDue(context.Background(), 9000, 1000, "w1", 10)
			if err != nil {
				t.Fatalf("claim due: %v", err)
			}
			if len(tasks) != 1 {
				t.Fatalf("a due task must be claimed, got %d", len(tasks))
			}
		},
	},
	{
		name: "a terminal write by a non-holder of the lease is refused",
		run: func(t *testing.T, box Outbox) {
			// A task whose lease is held by another token.
			held := testKey("held")
			mustEnqueue(t, box, held, testEnvelopeFor(held, "ciphertext-1"), 1000)
			mustAcquire(t, box, held, "w1", 1000, 5000)
			// A task that carries no lease at all.
			unleased := testKey("unleased")
			mustEnqueue(t, box, unleased, testEnvelopeFor(unleased, "ciphertext-1"), 1000)
			for _, tc := range []struct {
				name  string
				key   Key
				owner string
			}{{"another token", held, "w2"}, {"no lease at all", unleased, "w2"}} {
				before := mustGet(t, box, tc.key)
				if _, err := box.MarkPublished(context.Background(), tc.key, tc.owner, 2000); !errors.Is(err, ErrLeaseLost) {
					t.Fatalf("%s: publishing must be ErrLeaseLost, got %v", tc.name, err)
				}
				if _, err := box.MarkCancelled(context.Background(), tc.key, tc.owner, 2000, "deleted"); !errors.Is(err, ErrLeaseLost) {
					t.Fatalf("%s: cancelling must be ErrLeaseLost, got %v", tc.name, err)
				}
				if err := box.RetryLater(context.Background(), tc.key, tc.owner, 2000, 3000, "boom"); !errors.Is(err, ErrLeaseLost) {
					t.Fatalf("%s: retrying must be ErrLeaseLost, got %v", tc.name, err)
				}
				after := mustGet(t, box, tc.key)
				if after.State != StatePending || !after.Envelope.Equal(testEnvelopeFor(tc.key, "ciphertext-1")) {
					t.Fatalf("%s: a refused write must leave the task pending with its envelope, got %q/%d", tc.name, after.State, len(after.Envelope.Ciphertext))
				}
				if after.Attempts != before.Attempts || after.NextAttemptAt != before.NextAttemptAt || after.LastError != before.LastError {
					t.Fatalf("%s: a refused write must not touch the attempts or the schedule", tc.name)
				}
				if after.UpdatedAt != before.UpdatedAt || after.PublishedAt != 0 || after.CancelledAt != 0 || after.CancelReason != "" {
					t.Fatalf("%s: a refused write must not touch any timestamp or terminal field", tc.name)
				}
				if after.LeaseOwner != before.LeaseOwner || after.LeaseUntil != before.LeaseUntil {
					t.Fatalf("%s: a refused write must not touch the lease, got %q/%d", tc.name, after.LeaseOwner, after.LeaseUntil)
				}
			}
		},
	},
	{
		name: "an expired lease taken over fences the previous holder out",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, envelope, 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			// The lease of w1 expired at 6000 and w2 took it over.
			mustAcquire(t, box, key, "w2", 6000, 5000)
			if _, err := box.MarkPublished(context.Background(), key, "w1", 7000); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the previous holder must not publish, got %v", err)
			}
			if _, err := box.MarkCancelled(context.Background(), key, "w1", 7000, "deleted"); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the previous holder must not cancel, got %v", err)
			}
			if err := box.RetryLater(context.Background(), key, "w1", 7000, 8000, "boom"); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the previous holder must not schedule a retry, got %v", err)
			}
			task := mustGet(t, box, key)
			if task.State != StatePending || !task.Envelope.Equal(envelope) {
				t.Fatalf("the task must stay pending with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
			}
			if task.LeaseOwner != "w2" || task.LeaseUntil != 11000 {
				t.Fatalf("the lease of the takeover must be untouched, got %q/%d", task.LeaseOwner, task.LeaseUntil)
			}
			if task.Attempts != 0 || task.UpdatedAt != 1000 || task.PublishedAt != 0 || task.CancelledAt != 0 {
				t.Fatalf("a fenced out write must change nothing, got %d/%d/%d/%d", task.Attempts, task.UpdatedAt, task.PublishedAt, task.CancelledAt)
			}
			// The holder of the lease is the only one that may finish it.
			if _, err := box.MarkPublished(context.Background(), key, "w2", 7000); err != nil {
				t.Fatalf("the new holder must be able to publish: %v", err)
			}

			// The same rule holds for a cancellation: the previous holder is
			// refused, the new holder succeeds.
			other := testKey("m2")
			mustEnqueue(t, box, other, testEnvelopeFor(other, "ciphertext-1"), 1000)
			mustAcquire(t, box, other, "w1", 1000, 5000)
			mustAcquire(t, box, other, "w2", 6000, 5000)
			if _, err := box.MarkCancelled(context.Background(), other, "w1", 7000, "deleted"); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the previous holder must not cancel after a takeover, got %v", err)
			}
			if task := mustGet(t, box, other); task.State != StatePending || task.Envelope.IsZero() {
				t.Fatalf("the refused cancel of the previous holder must change nothing, got %q/%d", task.State, len(task.Envelope.Ciphertext))
			}
			if _, err := box.MarkCancelled(context.Background(), other, "w2", 7000, "deleted"); err != nil {
				t.Fatalf("the new holder must be able to cancel: %v", err)
			}
		},
	},
	{
		name: "a terminal write requires a lease token",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if _, err := box.MarkPublished(context.Background(), key, "", 2000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("publishing with an empty owner must be ErrInvalidRequest, got %v", err)
			}
			if _, err := box.MarkCancelled(context.Background(), key, "", 2000, "deleted"); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("cancelling with an empty owner must be ErrInvalidRequest, got %v", err)
			}
			if err := box.RetryLater(context.Background(), key, "", 2000, 3000, "boom"); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("retrying with an empty owner must be ErrInvalidRequest, got %v", err)
			}
			if _, err := box.MarkPublished(context.Background(), testKey("missing"), "", 2000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an empty owner must be refused before the task is looked up, got %v", err)
			}
			task := mustGet(t, box, key)
			if task.State != StatePending || task.Envelope.IsZero() || task.LeaseOwner != "w1" || task.LeaseUntil != 6000 {
				t.Fatalf("a write without a token must change nothing, got %q/%d/%q/%d", task.State, len(task.Envelope.Ciphertext), task.LeaseOwner, task.LeaseUntil)
			}
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			// Validation precedes the idempotent no-op: an empty owner is
			// refused even when the task is already in the target state.
			if _, err := box.MarkPublished(context.Background(), key, "", 3000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an empty owner on a published task must be ErrInvalidRequest, got %v", err)
			}
		},
	},
	{
		name: "a repeated terminal write is idempotent whatever its lease is",
		run: func(t *testing.T, box Outbox) {
			published := testKey("published")
			cancelled := testKey("cancelled")
			mustEnqueue(t, box, published, testEnvelopeFor(published, "ciphertext-1"), 1000)
			mustEnqueue(t, box, cancelled, testEnvelopeFor(cancelled, "ciphertext-1"), 1000)
			mustAcquire(t, box, published, "w1", 1000, 5000)
			mustAcquire(t, box, cancelled, "w1", 1000, 5000)
			if applied, err := box.MarkPublished(context.Background(), published, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			if applied, err := box.MarkCancelled(context.Background(), cancelled, "w1", 2000, "first"); err != nil || !applied {
				t.Fatalf("mark cancelled: %v (%v)", applied, err)
			}
			// A repeat carries no lease and another token, and is still a
			// no-op that keeps the first time and the first reason.
			if applied, err := box.MarkPublished(context.Background(), published, "w2", 3000); err != nil || applied {
				t.Fatalf("a repeated mark published must be a no-op, got %v (%v)", applied, err)
			}
			task := mustGet(t, box, published)
			if task.PublishedAt != 2000 || task.UpdatedAt != 2000 || task.State != StatePublished || !task.Envelope.IsZero() {
				t.Fatalf("a repeated publish must keep the first time, got %d/%d/%q/%d", task.PublishedAt, task.UpdatedAt, task.State, len(task.Envelope.Ciphertext))
			}
			if applied, err := box.MarkCancelled(context.Background(), cancelled, "w2", 3000, "second"); err != nil || applied {
				t.Fatalf("a repeated mark cancelled must be a no-op, got %v (%v)", applied, err)
			}
			task = mustGet(t, box, cancelled)
			if task.CancelledAt != 2000 || task.CancelReason != "first" || task.State != StateCancelled || !task.Envelope.IsZero() {
				t.Fatalf("a repeated cancel must keep the first reason and time, got %d/%q/%q/%d", task.CancelledAt, task.CancelReason, task.State, len(task.Envelope.Ciphertext))
			}
		},
	},
	{
		name: "mark publish started records the first start and never overwrites",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			envelope := testEnvelopeFor(key, "ciphertext-1")
			mustEnqueue(t, box, key, envelope, 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 2000); err != nil {
				t.Fatalf("mark publish started: %v", err)
			}
			task := mustGet(t, box, key)
			if task.PublishStartedAt != 2000 {
				t.Fatalf("the first publish start must be recorded, got %d", task.PublishStartedAt)
			}
			if task.State != StatePending || task.Attempts != 0 || !task.Envelope.Equal(envelope) {
				t.Fatalf("a publish start must not touch the state, the attempts or the envelope, got %q/%d/%d", task.State, task.Attempts, len(task.Envelope.Ciphertext))
			}
			if task.LeaseOwner != "w1" || task.LeaseUntil != 6000 {
				t.Fatalf("a publish start must not touch the lease, got %q/%d", task.LeaseOwner, task.LeaseUntil)
			}
			if task.CreatedAt != 1000 || task.UpdatedAt != 1000 || task.PublishedAt != 0 || task.CancelledAt != 0 || task.CancelReason != "" {
				t.Fatalf("a publish start must not touch any other timestamp or terminal field, got %d/%d/%d/%d/%q", task.CreatedAt, task.UpdatedAt, task.PublishedAt, task.CancelledAt, task.CancelReason)
			}
			// The first attempt wins: a repeat keeps the first start time.
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 3000); err != nil {
				t.Fatalf("a repeated mark publish started must be a no-op, got %v", err)
			}
			task = mustGet(t, box, key)
			if task.PublishStartedAt != 2000 || task.UpdatedAt != 1000 {
				t.Fatalf("a repeated publish start must keep the first time, got %d/%d", task.PublishStartedAt, task.UpdatedAt)
			}
			// Another token must not record a start while the lease is held.
			if err := box.MarkPublishStarted(context.Background(), key, "w2", 4000); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("another token must be refused with ErrLeaseLost, got %v", err)
			}
			task = mustGet(t, box, key)
			if task.PublishStartedAt != 2000 {
				t.Fatalf("a refused publish start must change nothing, got %d", task.PublishStartedAt)
			}
		},
	},
	{
		name: "mark publish started requires a lease and a pending task",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			// A pending task that carries no lease at all.
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 2000); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("a publish start without a lease must be ErrLeaseLost, got %v", err)
			}
			// Validation precedes the task lookup.
			if err := box.MarkPublishStarted(context.Background(), testKey("missing"), "", 2000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("an empty owner must be refused before the task is looked up, got %v", err)
			}
			if err := box.MarkPublishStarted(context.Background(), testKey("missing"), "w1", 2000); !errors.Is(err, ErrNotFound) {
				t.Fatalf("an unknown key must be ErrNotFound, got %v", err)
			}
			if err := box.MarkPublishStarted(context.Background(), Key{SendID: "u1"}, "w1", 2000); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a malformed key must be ErrInvalidRequest, got %v", err)
			}
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 0); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("a zero time must be ErrInvalidRequest, got %v", err)
			}
			if task := mustGet(t, box, key); task.PublishStartedAt != 0 {
				t.Fatalf("a refused publish start must write nothing, got %d", task.PublishStartedAt)
			}
			// A finished task is not pending.
			mustAcquire(t, box, key, "w1", 1000, 5000)
			if applied, err := box.MarkPublished(context.Background(), key, "w1", 2000); err != nil || !applied {
				t.Fatalf("mark published: %v (%v)", applied, err)
			}
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 3000); !errors.Is(err, ErrNotPending) {
				t.Fatalf("a finished task must be ErrNotPending, got %v", err)
			}
		},
	},
	{
		name: "an expired lease taken over fences the previous holder out of the publish start",
		run: func(t *testing.T, box Outbox) {
			key := testKey("m1")
			mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-1"), 1000)
			mustAcquire(t, box, key, "w1", 1000, 5000)
			mustAcquire(t, box, key, "w2", 6000, 5000)
			if err := box.MarkPublishStarted(context.Background(), key, "w1", 7000); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("the previous holder must not record a publish start, got %v", err)
			}
			task := mustGet(t, box, key)
			if task.PublishStartedAt != 0 || task.LeaseOwner != "w2" || task.LeaseUntil != 11000 || task.UpdatedAt != 1000 {
				t.Fatalf("a refused publish start must change nothing, got %d/%q/%d/%d", task.PublishStartedAt, task.LeaseOwner, task.LeaseUntil, task.UpdatedAt)
			}
			if err := box.MarkPublishStarted(context.Background(), key, "w2", 7000); err != nil {
				t.Fatalf("the new holder must record the publish start: %v", err)
			}
			if task := mustGet(t, box, key); task.PublishStartedAt != 7000 {
				t.Fatalf("the new holder's start must be recorded, got %d", task.PublishStartedAt)
			}
		},
	},
}

// TestOutboxContract runs every rule against every backend.
func TestOutboxContract(t *testing.T) {
	for _, backend := range contractBackends(t) {
		for _, rule := range rules {
			t.Run(backend.name+"/"+rule.name, func(t *testing.T) {
				rule.run(t, backend.open(t))
			})
		}
	}
}
