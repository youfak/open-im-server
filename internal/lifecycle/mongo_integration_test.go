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

package lifecycle

import (
	"context"
	"errors"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const lifecycleITDatabaseBase = "openim_lifecycle_it"

// lifecycleITDatabaseSequence keeps two test databases apart even when two
// calls land in the same nanosecond.
var lifecycleITDatabaseSequence int64

// lifecycleITDatabase returns a database name owned by exactly one test
// invocation. Every test drops the database it is given, and another process
// (or another test) may run the same suite at the same time, so a fixed name
// lets one run delete the database another run is asserting on mid-test. The
// base name stays recognisable; the suffix makes each run independent.
func lifecycleITDatabase() string {
	return lifecycleITDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&lifecycleITDatabaseSequence, 1), 10)
}

// lifecycleMongoDatabaseForTest connects to a real MongoDB and returns a
// database owned by this test invocation only. The test is skipped unless
// OPENIM_LIFECYCLE_MONGO_URI is set, so the unit suite stays offline.
//
// Each test owns a uniquely named database and drops only that database when
// the test ends, so a concurrent run of the suite cannot drop data this test
// relies on.
func lifecycleMongoDatabaseForTest(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv("OPENIM_LIFECYCLE_MONGO_URI")
	if uri == "" {
		t.Skip("OPENIM_LIFECYCLE_MONGO_URI is not set; skipping the real storage integration test")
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
	name := lifecycleITDatabase()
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

func mongoStoreForTest(t *testing.T) *MongoStore {
	t.Helper()
	db := lifecycleMongoDatabaseForTest(t)
	store, err := NewMongoStore(db)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return store
}

func TestMongoAppendVersionsAndReplay(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	first, err := s.Append(ctx, forMe("op1", 1, 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 3))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if second.DeleteVersion <= first.DeleteVersion {
		t.Fatalf("a delete version must never decrease: %d then %d", first.DeleteVersion, second.DeleteVersion)
	}
	// Replaying the same operation with identical parameters returns the
	// original result and writes nothing.
	replay, err := s.Append(ctx, forMe("op1", 1, 2))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("a replay must return the original result, got %+v", replay)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if version != second.DeleteVersion {
		t.Fatalf("a replay must not allocate a version: got %d want %d", version, second.DeleteVersion)
	}
	// The same identifier with different parameters must be refused.
	if _, err := s.Append(ctx, forMe("op1", 1, 2, 3)); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("a reused identifier with different parameters must be refused, got %v", err)
	}
}

func TestMongoScopeForMeIsIsolated(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	res, err := s.Append(ctx, forMe("op1", 7))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(res.Tombstones) != 1 || len(res.Tombstones[0].VisibleTo) != 1 || res.Tombstones[0].VisibleTo[0] != "u1" {
		t.Fatalf("a deletion for me must be isolated to the actor, got %+v", res.Tombstones)
	}
	mine, err := s.Hidden(ctx, "c1", "u1", []int64{7})
	if err != nil || !mine[7] {
		t.Fatalf("the actor must not see the message, got %v (%v)", mine, err)
	}
	theirs, err := s.Hidden(ctx, "c1", "u2", []int64{7})
	if err != nil || theirs[7] {
		t.Fatalf("the other party must still see the message, got %v (%v)", theirs, err)
	}
	// Another account's private deletion is never disclosed by List either.
	page, err := s.List(ctx, "c1", "u2", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Tombstones) != 0 {
		t.Fatalf("another account's private deletion must not be listed, got %+v", page.Tombstones)
	}
}

func TestMongoUnknownScopeHides(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	// A record that cannot be interpreted must never be read as visible.
	if _, err := s.tombstones.InsertOne(ctx, tombstoneDoc{
		ConversationID: "c1",
		Seq:            9,
		Scope:          0,
		Reason:         int32(ReasonUserDeleted),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	hidden, err := s.Hidden(ctx, "c1", "u1", []int64{9})
	if err != nil || !hidden[9] {
		t.Fatalf("an unknown scope must hide for everybody, got %v (%v)", hidden, err)
	}
}

func TestMongoListNeverSplitsAVersion(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	if _, err := s.Append(ctx, forEveryone("op1", 1, 2)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 3)); err != nil {
		t.Fatalf("append: %v", err)
	}
	// A limit of one still returns the whole first version, because splitting
	// it would let a caller apply half of one deletion operation.
	page, err := s.List(ctx, "c1", "u1", 0, 1)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Tombstones) != 2 {
		t.Fatalf("a page must never split a version, got %d tombstones", len(page.Tombstones))
	}
	if !page.HasMore || page.NextSince != page.DeleteVersion {
		t.Fatalf("the page must report more and a cursor at its own version, got %+v", page)
	}
	next, err := s.List(ctx, "c1", "u1", page.NextSince, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(next.Tombstones) != 1 || next.HasMore {
		t.Fatalf("the second page must hold the remaining version, got %+v", next)
	}
}

func TestMongoCompactKeepsOperationRecords(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	first, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, forEveryone("op2", 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	removed, err := s.Compact(ctx, second.DeleteVersion)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if removed != 1 {
		t.Fatalf("compact must remove exactly the older version, removed %d", removed)
	}
	// The window only moves forward.
	if again, err := s.Compact(ctx, first.DeleteVersion); err != nil || again != 0 {
		t.Fatalf("the window must never move backwards, got %d (%v)", again, err)
	}
	// A cursor behind the window must ask for a full snapshot.
	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !page.NeedsFullSnapshot {
		t.Fatalf("a cursor behind the retention window must require a full snapshot, got %+v", page)
	}
	// The operation record survives compaction, so a replay still returns the
	// original result instead of writing a second tombstone.
	replay, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("replay after compact: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("compaction must not drop an operation record, got %+v", replay)
	}
}

func TestMongoInvalidOperationWritesNothing(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)

	bad := forMe("op1", 1)
	bad.Scope = ScopeUnspecified
	if _, err := s.Append(ctx, bad); !errors.Is(err, ErrScopeNotAllowed) {
		t.Fatalf("an unknown scope must be refused, got %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if version != 0 {
		t.Fatalf("a refused operation must not allocate a version, got %d", version)
	}
	count, err := s.tombstones.CountDocuments(ctx, bson.M{})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("a refused operation must write nothing, found %d tombstones", count)
	}
}
