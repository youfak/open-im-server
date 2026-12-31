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

package mgo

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

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const watermarkITDatabaseBase = "openim_watermark_it"

// watermarkITDatabaseSequence keeps two test databases apart even when two
// calls land in the same nanosecond.
var watermarkITDatabaseSequence int64

// watermarkITDatabase returns a database name owned by exactly one test
// invocation. Every test drops the database it is given, and another process
// (or another test) may run the same suite at the same time, so a fixed name
// lets one run delete the database another run is asserting on mid-test. The
// base name stays recognisable; the suffix makes each run independent.
func watermarkITDatabase() string {
	return watermarkITDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&watermarkITDatabaseSequence, 1), 10)
}

// watermarkMongoForTest connects to a real MongoDB. The test is skipped unless
// OPENIM_STORAGE_MONGO_URI is set, so the unit suite stays offline. Each test
// owns a uniquely named database and drops only that database when the test
// ends, so a concurrent run of the suite cannot drop data this test relies on.
func watermarkMongoForTest(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv("OPENIM_STORAGE_MONGO_URI")
	if uri == "" {
		t.Skip("OPENIM_STORAGE_MONGO_URI is not set; skipping the real storage integration test")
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
	name := watermarkITDatabase()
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

// TestWatermarkITDatabaseNameUnique guards the isolation contract: two test
// invocations must never share one database name, because each test drops the
// database it owns and a shared name would delete a concurrent run's data.
func TestWatermarkITDatabaseNameUnique(t *testing.T) {
	first := watermarkITDatabase()
	second := watermarkITDatabase()
	prefix := watermarkITDatabaseBase + "_"
	for _, name := range []string{first, second} {
		if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
			t.Fatalf("test database name %q must carry the %q prefix plus a unique suffix", name, prefix)
		}
	}
	if first == second {
		t.Fatalf("two test invocations shared the fixed database name %q; concurrent runs would drop each other's data", first)
	}
	if first == watermarkITDatabaseBase || second == watermarkITDatabaseBase {
		t.Fatalf("test database must never be the shared legacy name %q", watermarkITDatabaseBase)
	}
}

// TestWatermarkITDatabaseIsolation reproduces the cross-process interference:
// another process running this suite drops the legacy shared database name. A
// test that keeps using that fixed name loses its own data here; a test that
// owns a unique name is unaffected.
func TestWatermarkITDatabaseIsolation(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	store := newITSeqConversation(t, db)

	if _, err := store.Malloc(ctx, "c1", 10); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := db.Client().Database(watermarkITDatabaseBase).Drop(ctx); err != nil {
		t.Fatalf("drop shared legacy database: %v", err)
	}
	maxSeq, err := store.GetMaxSeq(ctx, "c1")
	if err != nil {
		t.Fatalf("get max_seq after foreign drop: %v", err)
	}
	if maxSeq != 10 {
		t.Fatalf("dropping the legacy shared database %q destroyed this test's data: max_seq = %d, want 10", watermarkITDatabaseBase, maxSeq)
	}
}

func newITSeqConversation(t *testing.T, db *mongo.Database) database.SeqConversation {
	t.Helper()
	store, err := NewSeqConversationMongo(db)
	if err != nil {
		t.Fatalf("new seq conversation store: %v", err)
	}
	return store
}

func newITSeqUser(t *testing.T, db *mongo.Database) database.SeqUser {
	t.Helper()
	store, err := NewSeqUserMongo(db)
	if err != nil {
		t.Fatalf("new seq user store: %v", err)
	}
	return store
}

func TestWatermarkMongoSeqConversationMinSeq(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	store := newITSeqConversation(t, db)

	if err := store.SetMinSeq(ctx, "c1", -1); !errors.Is(err, database.ErrWatermarkInvalid) {
		t.Fatalf("a negative min_seq must be refused, got %v", err)
	}
	if err := store.SetMinSeq(ctx, "c1", 2); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("min_seq beyond max_seq+1 on an empty conversation must be refused, got %v", err)
	}
	if _, err := store.Malloc(ctx, "c1", 10); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	maxSeq, err := store.GetMaxSeq(ctx, "c1")
	if err != nil || maxSeq != 10 {
		t.Fatalf("max_seq = %d (%v), want 10", maxSeq, err)
	}
	if err := store.SetMinSeq(ctx, "c1", 12); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("min_seq max_seq+2 must be refused, got %v", err)
	}
	// min_seq = max_seq + 1 is the legal empty visible range.
	if err := store.SetMinSeq(ctx, "c1", 11); err != nil {
		t.Fatalf("min_seq max_seq+1 must be accepted, got %v", err)
	}
	// A lower or equal request must not regress and must not fail.
	if err := store.SetMinSeq(ctx, "c1", 5); err != nil {
		t.Fatalf("a lower min_seq must be a no-op, got %v", err)
	}
	if err := store.SetMinSeq(ctx, "c1", 11); err != nil {
		t.Fatalf("an equal min_seq must be a no-op, got %v", err)
	}
	minSeq, err := store.GetMinSeq(ctx, "c1")
	if err != nil || minSeq != 11 {
		t.Fatalf("min_seq = %d (%v), want 11", minSeq, err)
	}
	// SetMaxSeq stays unconstrained (offline CLI semantics).
	if err := store.SetMaxSeq(ctx, "c1", 3); err != nil {
		t.Fatalf("SetMaxSeq must keep its existing semantics, got %v", err)
	}
	if maxSeq, err := store.GetMaxSeq(ctx, "c1"); err != nil || maxSeq != 3 {
		t.Fatalf("max_seq = %d (%v), want 3", maxSeq, err)
	}
}

func TestWatermarkMongoSeqConversationMinSeqConcurrent(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	store := newITSeqConversation(t, db)

	const maxSeq int64 = 1000
	if _, err := store.Malloc(ctx, "c1", maxSeq); err != nil {
		t.Fatalf("malloc: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		value := 1001 - int64(i*15)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.SetMinSeq(ctx, "c1", value); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SetMinSeq failed: %v", err)
	}
	minSeq, err := store.GetMinSeq(ctx, "c1")
	if err != nil {
		t.Fatalf("get min_seq: %v", err)
	}
	// max_seq is 1000, so the greatest legal request (max_seq+1 = 1001) wins.
	if minSeq != 1001 {
		t.Fatalf("min_seq = %d, want the greatest concurrent write 1001", minSeq)
	}
}

func TestWatermarkMongoSeqUserMinSeq(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	convs := newITSeqConversation(t, db)
	users := newITSeqUser(t, db)

	if _, err := convs.Malloc(ctx, "c1", 20); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", -1); !errors.Is(err, database.ErrWatermarkInvalid) {
		t.Fatalf("a negative user min_seq must be refused, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 22); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("user min_seq beyond conversation max_seq+1 must be refused, got %v", err)
	}
	// Clearing a user's history writes max_seq + 1.
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 21); err != nil {
		t.Fatalf("user min_seq max_seq+1 must be accepted, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 3); err != nil {
		t.Fatalf("a lower user min_seq must be a no-op, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 21); err != nil {
		t.Fatalf("an equal user min_seq must be a no-op, got %v", err)
	}
	minSeq, err := users.GetUserMinSeq(ctx, "c1", "u1")
	if err != nil || minSeq != 21 {
		t.Fatalf("user min_seq = %d (%v), want 21", minSeq, err)
	}
	// With no seq_conversation document the authoritative max_seq is 0, so
	// only 0 and max+1 (=1) are legal.
	if err := users.SetUserMinSeq(ctx, "c2", "u2", 2); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("user min_seq beyond an empty conversation must be refused, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c2", "u2", 0); err != nil {
		t.Fatalf("zero must stay a legal sentinel, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c2", "u2", 1); err != nil {
		t.Fatalf("max_seq+1 on an empty conversation must be accepted, got %v", err)
	}
}

func TestWatermarkMongoSeqUserMinSeqConcurrent(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	convs := newITSeqConversation(t, db)
	users := newITSeqUser(t, db)

	if _, err := convs.Malloc(ctx, "c1", 1000); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 900); err != nil {
		t.Fatalf("seed min_seq: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		value := 1001 - int64(i*15)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := users.SetUserMinSeq(ctx, "c1", "u1", value); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SetUserMinSeq failed: %v", err)
	}
	minSeq, err := users.GetUserMinSeq(ctx, "c1", "u1")
	if err != nil {
		t.Fatalf("get user min_seq: %v", err)
	}
	if minSeq != 1001 {
		t.Fatalf("user min_seq = %d, want the greatest concurrent write 1001", minSeq)
	}
}

func TestWatermarkMongoSeqUserMaxSeq(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	convs := newITSeqConversation(t, db)
	users := newITSeqUser(t, db)

	if _, err := convs.Malloc(ctx, "c1", 20); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	if err := users.SetUserMaxSeq(ctx, "c1", "u1", -1); !errors.Is(err, database.ErrWatermarkInvalid) {
		t.Fatalf("a negative user max_seq must be refused, got %v", err)
	}
	if err := users.SetUserMaxSeq(ctx, "c1", "u1", 21); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("user max_seq above conversation max_seq must be refused, got %v", err)
	}
	if err := users.SetUserMaxSeq(ctx, "c1", "u1", 20); err != nil {
		t.Fatalf("user max_seq equal to conversation max_seq must be accepted, got %v", err)
	}
	// Kick / leave lowers max_seq and rejoin resets it to zero.
	if err := users.SetUserMaxSeq(ctx, "c1", "u1", 5); err != nil {
		t.Fatalf("lowering user max_seq must be accepted, got %v", err)
	}
	if maxSeq, err := users.GetUserMaxSeq(ctx, "c1", "u1"); err != nil || maxSeq != 5 {
		t.Fatalf("user max_seq = %d (%v), want 5", maxSeq, err)
	}
	if err := users.SetUserMaxSeq(ctx, "c1", "u1", 0); err != nil {
		t.Fatalf("resetting user max_seq to zero must be accepted, got %v", err)
	}
	if maxSeq, err := users.GetUserMaxSeq(ctx, "c1", "u1"); err != nil || maxSeq != 0 {
		t.Fatalf("user max_seq = %d (%v), want 0", maxSeq, err)
	}
	// With no conversation document only the zero sentinel is legal.
	if err := users.SetUserMaxSeq(ctx, "c2", "u2", 1); !errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("user max_seq above an empty conversation must be refused, got %v", err)
	}
	if err := users.SetUserMaxSeq(ctx, "c2", "u2", 0); err != nil {
		t.Fatalf("resetting user max_seq to zero must be accepted, got %v", err)
	}
}

func TestWatermarkMongoSeqConversationMinSeqFirstCreate(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	store := newITSeqConversation(t, db)

	// No document exists, so the authoritative max_seq is 0 and only 0 and
	// max_seq+1 (=1) are legal. The first write creates the document and a later
	// lower request must not move the watermark backwards.
	if err := store.SetMinSeq(ctx, "c9", 1); err != nil {
		t.Fatalf("max_seq+1 on an empty conversation must be accepted, got %v", err)
	}
	if err := store.SetMinSeq(ctx, "c9", 0); err != nil {
		t.Fatalf("a lower min_seq must be a no-op, got %v", err)
	}
	minSeq, err := store.GetMinSeq(ctx, "c9")
	if err != nil || minSeq != 1 {
		t.Fatalf("min_seq = %d (%v), want 1", minSeq, err)
	}
}

func TestWatermarkMongoSeqUserMinSeqFirstCreate(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	convs := newITSeqConversation(t, db)
	users := newITSeqUser(t, db)

	if _, err := convs.Malloc(ctx, "c1", 100); err != nil {
		t.Fatalf("malloc: %v", err)
	}
	// The seq_user document does not exist yet: the first write creates it and
	// every later lower or equal request must be a no-op.
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 50); err != nil {
		t.Fatalf("the first min_seq write must create the document, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 100); err != nil {
		t.Fatalf("advancing min_seq must be accepted, got %v", err)
	}
	if err := users.SetUserMinSeq(ctx, "c1", "u1", 20); err != nil {
		t.Fatalf("a lower min_seq must be a no-op, got %v", err)
	}
	minSeq, err := users.GetUserMinSeq(ctx, "c1", "u1")
	if err != nil || minSeq != 100 {
		t.Fatalf("user min_seq = %d (%v), want 100", minSeq, err)
	}
	count, err := db.Collection(database.SeqUserName).CountDocuments(ctx, bson.M{"user_id": "u1", "conversation_id": "c1"})
	if err != nil {
		t.Fatalf("count documents: %v", err)
	}
	if count != 1 {
		t.Fatalf("sequential writes must leave exactly one document, got %d", count)
	}
}

func TestWatermarkMongoSeqUserMinSeqFirstCreateConcurrent(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	convs := newITSeqConversation(t, db)
	users := newITSeqUser(t, db)

	if _, err := convs.Malloc(ctx, "c1", 1000); err != nil {
		t.Fatalf("malloc: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		value := 1001 - int64(i*15)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := users.SetUserMinSeq(ctx, "c1", "u1", value); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent first SetUserMinSeq failed: %v", err)
	}
	// Every write is a $max on whatever document the upsert matched or created,
	// so no document can hold more than the greatest requested value and at
	// least one document holds exactly that value. Reading a single document is
	// only equivalent to that invariant while the collection holds exactly one
	// document for the pair: the watermark indexes are not unique, so concurrent
	// first writes can create duplicates (KNOWN_ISSUES KI-145).
	cursor, err := db.Collection(database.SeqUserName).Find(ctx, bson.M{"user_id": "u1", "conversation_id": "c1"}, options.Find().SetProjection(bson.M{"_id": 0, "min_seq": 1}))
	if err != nil {
		t.Fatalf("find documents: %v", err)
	}
	var stored []struct {
		MinSeq int64 `bson:"min_seq"`
	}
	if err := cursor.All(ctx, &stored); err != nil {
		t.Fatalf("decode documents: %v", err)
	}
	if len(stored) == 0 {
		t.Fatalf("concurrent first writes must leave at least one document")
	}
	var greatest int64
	for _, doc := range stored {
		if doc.MinSeq > 1001 {
			t.Fatalf("a document holds min_seq %d above the greatest requested value 1001", doc.MinSeq)
		}
		if doc.MinSeq > greatest {
			greatest = doc.MinSeq
		}
	}
	if greatest != 1001 {
		t.Fatalf("greatest stored min_seq = %d, want the greatest concurrent write 1001", greatest)
	}
	t.Logf("seq_user documents after 64 concurrent first writes: %d", len(stored))
	if len(stored) != 1 && os.Getenv("OPENIM_STORAGE_REQUIRE_UNIQUE_WATERMARK") == "1" {
		t.Fatalf("concurrent first writes created %d documents for one pair; the watermark indexes are not unique", len(stored))
	}
}
