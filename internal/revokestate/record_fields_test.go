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

package revokestate

import (
	"reflect"
	"strings"
	"testing"
)

// TestRecordCarriesNoContent guards the field names of Record. A revocation
// record must never carry the original body, an attachment secret or key
// material, so an unexpected field is a security regression.
func TestRecordCarriesNoContent(t *testing.T) {
	allowed := map[string]bool{
		"ConversationID": true,
		"Seq":            true,
		"OperationID":    true,
		"ActorID":        true,
		"ActorKind":      true,
		"Permission":     true,
		"Reason":         true,
		"Version":        true,
		"RevokedAt":      true,
	}
	typ := reflect.TypeOf(Record{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if !allowed[name] {
			t.Fatalf("Record carries an unexpected field %q: a revocation record must never carry message content, an attachment secret or key material", name)
		}
	}
}

// TestStoreHasNoDeletionSemantics guards the shape of the interface. A
// revocation keeps the message in place and replaces it with a notice, so
// the package must never grow deletion or per-account visibility semantics.
func TestStoreHasNoDeletionSemantics(t *testing.T) {
	store := reflect.TypeOf((*Store)(nil)).Elem()
	banned := []string{"Hide", "Hidden", "Visible", "Delete", "Remove", "Scope"}
	for i := 0; i < store.NumMethod(); i++ {
		name := store.Method(i).Name
		for _, word := range banned {
			if strings.Contains(name, word) {
				t.Fatalf("Store exposes %q: a revocation record must never provide deletion or per-account visibility semantics", name)
			}
		}
	}
	typ := reflect.TypeOf(Record{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if name == "Scope" || name == "VisibleTo" {
			t.Fatalf("Record must not carry %q: a revocation applies to the whole conversation", name)
		}
	}
	operation := reflect.TypeOf(Operation{})
	for i := 0; i < operation.NumField(); i++ {
		name := operation.Field(i).Name
		if name == "Scope" || name == "VisibleTo" {
			t.Fatalf("Operation must not carry %q: a revocation applies to the whole conversation", name)
		}
	}
}
