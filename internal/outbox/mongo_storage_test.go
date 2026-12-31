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

import (
	"context"
	"os"
	"testing"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
)

// documentedTaskFields is the complete set of fields a task document may
// carry. A field outside this set would be a place where a plaintext body, a
// key or a second acceptance time could hide.
var documentedTaskFields = map[string]bool{
	"_id":                true,
	"tenant_id":          true,
	"send_id":            true,
	"conversation_id":    true,
	"client_msg_id":      true,
	"envelope":           true,
	"envelope_digest":    true,
	"state":              true,
	"attempts":           true,
	"next_attempt_at":    true,
	"publish_started_at": true,
	"lease_owner":        true,
	"lease_until":        true,
	"last_error":         true,
	"cancel_reason":      true,
	"created_at":         true,
	"updated_at":         true,
	"published_at":       true,
	"cancelled_at":       true,
}

// documentedEnvelopeFields is the complete set of fields the nested envelope
// document may carry (DEC-39 whitelist). The envelope is stored as a structured
// document, not as an opaque serialized MsgData, so the whitelist is asserted
// directly on the stored document.
var documentedEnvelopeFields = map[string]bool{
	"version":       true,
	"send_id":       true,
	"client_msg_id": true,
	"recv_id":       true,
	"group_id":      true,
	"session_type":  true,
	"content_type":  true,
	"options":       true,
	"send_time":     true,
	"ciphertext":    true,
}

// envelopeFieldsThatMustNeverExist are the sensitive or non necessary fields
// that must never reach the stored envelope: no plaintext body, no ex or
// attachedInfo passthrough, no offline push text, no recipient list, no key
// material, no acceptance time, no server message ID and no sequence number.
var envelopeFieldsThatMustNeverExist = []string{
	"content", "ex", "attached_info", "offline_push_info", "at_user_id_list",
	"accepted_time", "server_msg_id", "seq", "private_key", "session_key",
	"attachment_key", "plaintext", "msg_data",
}

// documentedEnvelopeOptions is the necessary subset of message options the
// envelope may store.
var documentedEnvelopeOptions = map[string]bool{
	"history":                  true,
	"persistent":               true,
	"unreadCount":              true,
	"conversationUpdate":       true,
	"offlinePush":              true,
	"senderSync":               true,
	"notPrivate":               true,
	"senderConversationUpdate": true,
}

// fieldsThatMustNeverExist are what a task document must never carry: the
// acceptance time and the server message ID belong to the ledger alone.
var fieldsThatMustNeverExist = []string{"accepted_time", "server_msg_id", "marker"}

// TestMongoOutboxDocumentCarriesNothingBeyondTheDocumentedFields asserts the
// storage boundary on the documents themselves rather than on the Go type,
// because a field that is written and never read back is exactly what a
// storage boundary must catch.
func TestMongoOutboxDocumentCarriesNothingBeyondTheDocumentedFields(t *testing.T) {
	if os.Getenv(outboxMongoURIVar) == "" {
		t.Skipf("%s is not set; skipping the storage boundary run", outboxMongoURIVar)
	}
	db := outboxMongoDatabase(t)
	box, err := NewMongo(db)
	if err != nil {
		t.Fatalf("new mongo outbox: %v", err)
	}
	ctx := context.Background()

	published := testKey("published")
	cancelled := testKey("cancelled")
	pending := testKey("pending")
	for _, key := range []Key{published, cancelled, pending} {
		mustEnqueue(t, box, key, testEnvelopeFor(key, "ciphertext-"+key.ClientMsgID), 1000)
	}
	mustAcquire(t, box, published, "w1", 1000, 5000)
	mustAcquire(t, box, cancelled, "w1", 1000, 5000)
	mustAcquire(t, box, pending, "w1", 1000, 5000)
	if err := box.MarkPublishStarted(ctx, pending, "w1", 1500); err != nil {
		t.Fatalf("mark publish started: %v", err)
	}
	if applied, err := box.MarkPublished(ctx, published, "w1", 2000); err != nil || !applied {
		t.Fatalf("mark published: %v (%v)", applied, err)
	}
	if applied, err := box.MarkCancelled(ctx, cancelled, "w1", 2000, "deleted"); err != nil || !applied {
		t.Fatalf("mark cancelled: %v (%v)", applied, err)
	}

	docs := rawTaskDocuments(t, ctx, db)
	if len(docs) != 3 {
		t.Fatalf("three tasks must store three documents, got %d", len(docs))
	}
	for _, doc := range docs {
		for name := range doc {
			if !documentedTaskFields[name] {
				t.Fatalf("the task document carries an undocumented field %q", name)
			}
		}
		for _, name := range fieldsThatMustNeverExist {
			if _, ok := doc[name]; ok {
				t.Fatalf("the task document must never carry %q", name)
			}
		}
		if rawEnvelope, ok := doc["envelope"]; ok {
			envelope := documentFieldMap(t, rawEnvelope)
			for name := range envelope {
				if !documentedEnvelopeFields[name] {
					t.Fatalf("the stored envelope carries a field outside the whitelist: %q", name)
				}
			}
			for _, name := range envelopeFieldsThatMustNeverExist {
				if _, ok := envelope[name]; ok {
					t.Fatalf("the stored envelope must never carry %q", name)
				}
			}
			for _, name := range []string{"version", "send_id", "client_msg_id", "session_type", "content_type", "send_time", "ciphertext"} {
				if _, ok := envelope[name]; !ok {
					t.Fatalf("the stored envelope is missing the whitelist field %q", name)
				}
			}
			if rawOptions, ok := envelope["options"]; ok {
				for name := range documentFieldMap(t, rawOptions) {
					if !documentedEnvelopeOptions[name] {
						t.Fatalf("the stored envelope carries an option outside the whitelist: %q", name)
					}
				}
			}
		}
	}

	byKey := make(map[string]bson.M, len(docs))
	for _, doc := range docs {
		byKey[doc["client_msg_id"].(string)] = doc
	}
	if _, ok := byKey["pending"]["envelope"]; !ok {
		t.Fatalf("a pending task must still carry its envelope")
	}
	if started, ok := byKey["pending"]["publish_started_at"].(int64); !ok || started != 1500 {
		t.Fatalf("a pending task must record the publish start, got %v", byKey["pending"]["publish_started_at"])
	}
	for _, id := range []string{"published", "cancelled"} {
		if _, ok := byKey[id]["envelope"]; ok {
			t.Fatalf("a finished task (%s) must not keep its ciphertext", id)
		}
	}
}

// documentFieldMap returns the fields of a stored nested document. The BSON
// decoder yields a primitive.D for an embedded document inside a bson.M scan
// and a bson.M when the value was already mapped, so both are accepted.
func documentFieldMap(t *testing.T, value any) map[string]any {
	t.Helper()
	switch document := value.(type) {
	case bson.M:
		return document
	case primitive.D:
		fields := make(map[string]any, len(document))
		for _, element := range document {
			fields[element.Key] = element.Value
		}
		return fields
	default:
		t.Fatalf("the envelope must be stored as a structured document, got %T", value)
		return nil
	}
}

func rawTaskDocuments(t *testing.T, ctx context.Context, db *mongo.Database) []bson.M {
	t.Helper()
	cursor, err := db.Collection(taskCollectionName).Find(ctx, bson.M{})
	if err != nil {
		t.Fatalf("read the task collection: %v", err)
	}
	defer cursor.Close(ctx)
	var docs []bson.M
	if err := cursor.All(ctx, &docs); err != nil {
		t.Fatalf("decode the task collection: %v", err)
	}
	return docs
}
