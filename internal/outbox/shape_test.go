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
	"reflect"
	"strings"
	"testing"
)

// A delivery task must not become a second source of truth for the acceptance.
// The acceptance time and the server message ID belong to the acceptance
// ledger alone (DEC-35), so a field of that kind on a task would let two
// independent values describe one acceptance.
func TestTaskCarriesNoAcceptanceMetadata(t *testing.T) {
	typ := reflect.TypeOf(Task{})
	want := []string{
		"Key", "Envelope", "EnvelopeDigest", "State", "Attempts", "NextAttemptAt",
		"PublishStartedAt", "LeaseOwner", "LeaseUntil", "LastError", "CancelReason",
		"CreatedAt", "UpdatedAt", "PublishedAt", "CancelledAt",
	}
	if typ.NumField() != len(want) {
		t.Fatalf("a task must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		if field := typ.Field(i); field.Name != name {
			t.Fatalf("field %d must be %s, got %s", i, name, field.Name)
		}
	}
	for i := 0; i < typ.NumField(); i++ {
		lower := strings.ToLower(typ.Field(i).Name)
		if strings.Contains(lower, "accept") || strings.Contains(lower, "servermsg") {
			t.Fatalf("a task must not carry %q: the acceptance ledger is the only authority for it", typ.Field(i).Name)
		}
	}
}

// The digest of an envelope is computed by the outbox. A caller supplied
// digest could disagree with the stored envelope, and the ledger would then
// compare a digest of something else.
func TestEnqueueRequestCarriesNoDigest(t *testing.T) {
	typ := reflect.TypeOf(EnqueueRequest{})
	want := []string{"Key", "Envelope", "NowMs"}
	kinds := []reflect.Kind{reflect.Struct, reflect.Struct, reflect.Int64}
	if typ.NumField() != len(want) {
		t.Fatalf("an enqueue request must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		field := typ.Field(i)
		if field.Name != name {
			t.Fatalf("field %d must be %s, got %s", i, name, field.Name)
		}
		if field.Type.Kind() != kinds[i] {
			t.Fatalf("field %s must be %s, got %s", name, kinds[i], field.Type.Kind())
		}
	}
}

// A submission must not be able to carry a client supplied acceptance time.
func TestSubmitRequestCarriesNoClientSuppliedAcceptanceTime(t *testing.T) {
	typ := reflect.TypeOf(SubmitRequest{})
	want := []string{"Key", "Envelope", "NowMs"}
	kinds := []reflect.Kind{reflect.Struct, reflect.Struct, reflect.Int64}
	if typ.NumField() != len(want) {
		t.Fatalf("a submit request must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		field := typ.Field(i)
		if field.Name != name {
			t.Fatalf("field %d must be %s, got %s", i, name, field.Name)
		}
		if field.Type.Kind() != kinds[i] {
			t.Fatalf("field %s must be %s, got %s", name, kinds[i], field.Type.Kind())
		}
	}
}

// The driver configuration may not smuggle an acceptance time either.
func TestDriverConfigCarriesNoAcceptanceTime(t *testing.T) {
	typ := reflect.TypeOf(Config{})
	want := []string{"Owner", "MaxPending", "LeaseMs", "RetryBaseMs", "RetryMaxMs"}
	if typ.NumField() != len(want) {
		t.Fatalf("a driver configuration must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		if field := typ.Field(i); field.Name != name {
			t.Fatalf("field %d must be %s, got %s", i, name, field.Name)
		}
	}
}
