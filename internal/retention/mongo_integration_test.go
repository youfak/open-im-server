// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package retention

import (
	"context"
	"errors"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// mongoTestDB returns a database for the integration tests, or skips when no
// instance is configured.
//
// These tests are the only real verification of the production stores. When
// RETENTION_MONGO_URI is unset they are skipped, and every statement about
// the Mongo behaviour of this package stays unverified until they have run
// against a real instance.
//
// Every run uses its own database, so a test never depends on what an earlier
// run left behind, and the database is dropped when the test ends so a run
// does not leak one. RETENTION_MONGO_DB is only a base name: a unique suffix
// is always appended, because these tests assert on whole collections and a
// shared database would make them depend on leftover documents.
func mongoTestDB(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv("RETENTION_MONGO_URI")
	if uri == "" {
		t.Skip("RETENTION_MONGO_URI is not set: the production stores need a real MongoDB instance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping: %v", err)
	}
	name := os.Getenv("RETENTION_MONGO_DB")
	if name == "" {
		name = "retention_test"
	}
	name += "_" + strconv.FormatInt(time.Now().UnixNano(), 10) +
		"_" + strconv.FormatInt(atomic.AddInt64(&mongoTestDBSequence, 1), 10)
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

// mongoTestDBSequence keeps two databases apart even when two calls land in
// the same nanosecond.
var mongoTestDBSequence int64

func uniqueConversation(prefix string) string {
	return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
}

func applyChange(conversationID string, expectedVersion int64, maxSeq int64, nowMs int64) Change {
	return Change{
		ConversationID:      conversationID,
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             true,
		Mode:                ModeAfterSend,
		TTLSeconds:          3600,
		ActorUserID:         "u1",
		ExpectedVersion:     expectedVersion,
		AuthoritativeMaxSeq: maxSeq,
		NowMs:               nowMs,
	}
}

func TestMongoPolicyStoreRoundTrip(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	store, err := NewMongoStore(db)
	if err != nil {
		t.Fatalf("NewMongoStore: %v", err)
	}
	conv := uniqueConversation("it-policy")

	if _, err := store.Get(ctx, conv); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get without a policy = %v, want ErrNotFound", err)
	}
	if v, err := store.Version(ctx, conv); !errors.Is(err, ErrNotFound) || v != 0 {
		t.Fatalf("Version without a policy = (%d, %v), want (0, ErrNotFound)", v, err)
	}

	v1, err := store.Apply(ctx, applyChange(conv, 0, 0, 1000))
	if err != nil {
		t.Fatalf("Apply v1: %v", err)
	}
	if v1.PolicyVersion != 1 || v1.EffectiveFromSeq != 1 {
		t.Fatalf("v1 = %+v", v1)
	}

	if _, err := store.Apply(ctx, applyChange(conv, 0, 5, 1500)); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("a stale expected version = %v, want ErrVersionConflict", err)
	}

	v2, err := store.Apply(ctx, Change{
		ConversationID:      conv,
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             false,
		ActorUserID:         "u1",
		ExpectedVersion:     v1.PolicyVersion,
		AuthoritativeMaxSeq: 10,
		NowMs:               2000,
	})
	if err != nil {
		t.Fatalf("Apply v2: %v", err)
	}
	if v2.PolicyVersion != 2 || v2.EffectiveFromSeq != 11 {
		t.Fatalf("v2 = %+v", v2)
	}

	if _, err := store.Apply(ctx, applyChange(conv, v2.PolicyVersion, 5, 3000)); !errors.Is(err, ErrBoundaryMovedBackwards) {
		t.Fatalf("a boundary that moves backwards = %v, want ErrBoundaryMovedBackwards", err)
	}

	// A later change only ever adds a version, so the newest version is the
	// disabled one and the first version still governs the sequences below its
	// boundary.
	stored, err := store.Get(ctx, conv)
	if err != nil || stored.PolicyVersion != v2.PolicyVersion || stored.Enabled {
		t.Fatalf("Get = (%+v, %v), want the disabled second version", stored, err)
	}

	before, err := store.Governing(ctx, conv, 5)
	if err != nil || before.PolicyVersion != v1.PolicyVersion || !before.Enabled {
		t.Fatalf("Governing(5) = (%+v, %v), want the enabled first version", before, err)
	}
	after, err := store.Governing(ctx, conv, 12)
	if err != nil || after.PolicyVersion != v2.PolicyVersion {
		t.Fatalf("Governing(12) = (%+v, %v), want version %d", after, err, v2.PolicyVersion)
	}
	if _, err := store.Governing(ctx, conv, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Governing(0) = %v, want ErrInvalidArgument", err)
	}

	view := store.ReadOnly()
	got, err := view.Get(ctx, conv)
	if err != nil || got.PolicyVersion != v2.PolicyVersion {
		t.Fatalf("read-only view Get = (%+v, %v)", got, err)
	}
}

func TestMongoPolicyStoreConcurrentApplyHasOneWinner(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	store, err := NewMongoStore(db)
	if err != nil {
		t.Fatalf("NewMongoStore: %v", err)
	}
	conv := uniqueConversation("it-policy-race")

	const writers = 8
	results := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.Apply(ctx, applyChange(conv, 0, 0, 1000))
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	winners := 0
	for err := range results {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrVersionConflict):
			// The loser read the same absence of a policy and lost the race.
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("%d writers won, want exactly one", winners)
	}
	p, err := store.Get(ctx, conv)
	if err != nil || p.PolicyVersion != 1 {
		t.Fatalf("Get = (%+v, %v), want version 1", p, err)
	}
}

func TestMongoExpiryRecordsAndTaskIndex(t *testing.T) {
	db := mongoTestDB(t)
	ctx := context.Background()
	records, err := NewMongoRecordStore(db)
	if err != nil {
		t.Fatalf("NewMongoRecordStore: %v", err)
	}
	index, err := NewMongoTaskIndex(db)
	if err != nil {
		t.Fatalf("NewMongoTaskIndex: %v", err)
	}
	conv := uniqueConversation("it-expiry")

	e1 := mustExpiry(t, conv, 1, 1, 1000, 60)
	e2 := mustExpiry(t, conv, 1, 2, 1000, 60)
	if err := records.Put(ctx, []Expiry{e1, e2}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := records.Put(ctx, []Expiry{e1, e2}); err != nil {
		t.Fatalf("an exact replay must be a no-op, got %v", err)
	}
	conflict := mustExpiry(t, conv, 1, 1, 2000, 60)
	if err := records.Put(ctx, []Expiry{conflict}); !errors.Is(err, ErrRecordConflict) {
		t.Fatalf("a different deadline for the same message = %v, want ErrRecordConflict", err)
	}
	if err := records.Put(ctx, []Expiry{e1, conflict}); !errors.Is(err, ErrRecordConflict) {
		t.Fatalf("a batch that contradicts itself = %v, want ErrRecordConflict", err)
	}

	got, err := records.GetBySeqs(ctx, conv, []int64{1, 2, 3})
	if err != nil {
		t.Fatalf("GetBySeqs: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("GetBySeqs returned %d records, want 2", len(got))
	}
	seen := map[int64]bool{}
	for _, e := range got {
		if e.ConversationID() != conv || e.Mode() != ModeAfterSend {
			t.Fatalf("record = %+v", e)
		}
		seen[e.Seq()] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("GetBySeqs returned sequences %v, want 1 and 2", seen)
	}

	// Page through the whole scan with the smallest page, so the cursor has to
	// advance and no record may be skipped or repeated.
	collected := map[int64]bool{}
	cursor := ""
	pages := 0
	emptyPages := 0
	for {
		page, next, err := records.ScanExpiries(ctx, cursor, 1)
		if err != nil {
			t.Fatalf("ScanExpiries: %v", err)
		}
		if len(page) == 0 {
			// A full page always reports a next cursor, so the scan ends on an
			// empty page that carries an empty cursor. An empty page that still
			// reports a cursor would mean the scan never ends.
			if next != "" {
				t.Fatalf("an empty page reported the cursor %q, want the end of the scan", next)
			}
			emptyPages++
			break
		}
		if len(page) != 1 {
			t.Fatalf("a page of limit 1 returned %d records", len(page))
		}
		if page[0].ConversationID() != conv {
			t.Fatalf("the scan returned a record of %q", page[0].ConversationID())
		}
		if collected[page[0].Seq()] {
			t.Fatalf("sequence %d was returned twice", page[0].Seq())
		}
		collected[page[0].Seq()] = true
		pages++
		if next == "" {
			break
		}
		if next == cursor {
			t.Fatalf("the cursor did not advance: %q", next)
		}
		cursor = next
	}
	if pages != 2 || !collected[1] || !collected[2] {
		t.Fatalf("the scan returned %d pages and sequences %v, want 2 pages with 1 and 2", pages, collected)
	}
	if emptyPages > 1 {
		t.Fatalf("the scan ended with %d empty pages, want at most one", emptyPages)
	}

	added, err := index.Rebuild(ctx, records)
	if err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if added != 2 {
		t.Fatalf("Rebuild added %d tasks, want 2", added)
	}
	// A second rebuild is idempotent: the deterministic identifiers already
	// exist with identical fields.
	if again, err := index.Rebuild(ctx, records); err != nil || again != 0 {
		t.Fatalf("second Rebuild = (%d, %v), want (0, nil)", again, err)
	}

	due, err := index.Due(ctx, e1.ExpiresAtMs(), 100)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 2 {
		t.Fatalf("Due returned %d tasks, want 2", len(due))
	}
	for _, task := range due {
		if task.ConversationID != conv {
			t.Fatalf("Due returned a task of %q", task.ConversationID)
		}
	}

	if err := index.Complete(ctx, []string{TaskIDFor(conv, 1, 1), TaskIDFor(conv, 2, 1)}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if err := index.Complete(ctx, []string{TaskIDFor(conv, 1, 1)}); err != nil {
		t.Fatalf("a repeated completion must be a no-op, got %v", err)
	}
	if rest, err := index.Due(ctx, e1.ExpiresAtMs(), 100); err != nil || len(rest) != 0 {
		t.Fatalf("Due after Complete = (%d, %v), want (0, nil)", len(rest), err)
	}
}
