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

import (
	"context"
	"os"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

// documentedLedgerFields is the complete set of fields a ledger document may
// carry (ADR 0032 section 10.1). A field outside this set would be a place
// where a message body, a ciphertext copy or a session secret could hide.
var documentedLedgerFields = map[string]bool{
	"_id":                true,
	"tenant_id":          true,
	"send_id":            true,
	"conversation_id":    true,
	"client_msg_id":      true,
	"raw_key_present":    true,
	"accepted_time":      true,
	"server_msg_id":      true,
	"envelope_digest":    true,
	"state":              true,
	"terminal_at":        true,
	"compacted_at":       true,
	"marker":             true,
	"marker_key_version": true,
	"marker_encoding":    true,
	"created_at":         true,
}

// compactedFieldsMustBeGone are the fields a compacted record must no longer
// carry: they are what would tell the server who sent what to whom.
var compactedFieldsMustBeGone = []string{
	"tenant_id", "send_id", "conversation_id", "client_msg_id", "raw_key_present",
	"accepted_time", "server_msg_id", "envelope_digest", "terminal_at", "created_at",
}

// compactedFieldsMustStay are the fields a compacted record must keep.
var compactedFieldsMustStay = []string{
	"marker", "marker_key_version", "marker_encoding", "state", "compacted_at",
}

// TestMongoLedgerDocumentCarriesNothingBeyondTheDocumentedFields asserts the
// storage boundary on the documents themselves rather than on the Go type,
// because a field that is written and never read back is exactly what a
// storage boundary must catch.
func TestMongoLedgerDocumentCarriesNothingBeyondTheDocumentedFields(t *testing.T) {
	if os.Getenv(acceptanceMongoURIVar) == "" {
		t.Skipf("%s is not set; skipping the storage boundary run", acceptanceMongoURIVar)
	}
	db := acceptanceMongoDatabase(t)
	ledger, err := NewMongo(db, newTestKeyRing(1))
	if err != nil {
		t.Fatalf("new mongo ledger: %v", err)
	}
	ctx := context.Background()

	key := Key{TenantID: "t1", SendID: "u1", ConversationID: "c1", ClientMsgID: "m1"}
	if _, err := ledger.Accept(ctx, AcceptRequest{Key: key, EnvelopeDigest: digest("e1"), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}

	docs := rawLedgerDocuments(t, ctx, db)
	if len(docs) != 1 {
		t.Fatalf("one acceptance must store one document, got %d", len(docs))
	}
	for name := range docs[0] {
		if !documentedLedgerFields[name] {
			t.Fatalf("the ledger document carries an undocumented field %q", name)
		}
	}

	if err := ledger.MarkTerminal(ctx, key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(ctx, 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction: %d (%v)", n, err)
	}

	docs = rawLedgerDocuments(t, ctx, db)
	if len(docs) != 1 {
		t.Fatalf("compaction must never delete a document, got %d", len(docs))
	}
	for _, name := range compactedFieldsMustBeGone {
		if _, ok := docs[0][name]; ok {
			t.Fatalf("a compacted document must not keep %q", name)
		}
	}
	for _, name := range compactedFieldsMustStay {
		if _, ok := docs[0][name]; !ok {
			t.Fatalf("a compacted document must keep %q", name)
		}
	}
	for name := range docs[0] {
		if !documentedLedgerFields[name] {
			t.Fatalf("a compacted document carries an undocumented field %q", name)
		}
	}
}

func rawLedgerDocuments(t *testing.T, ctx context.Context, db *mongo.Database) []bson.M {
	t.Helper()
	cursor, err := db.Collection(ledgerCollectionName).Find(ctx, bson.M{})
	if err != nil {
		t.Fatalf("read the ledger collection: %v", err)
	}
	defer cursor.Close(ctx)
	var docs []bson.M
	if err := cursor.All(ctx, &docs); err != nil {
		t.Fatalf("decode the ledger collection: %v", err)
	}
	return docs
}
