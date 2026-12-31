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
	"reflect"
	"testing"
)

// The business key must stay exactly the four approved components (ADR 0032
// section 5, Q2). A device ID, a platform ID, a session ID, an operation ID, a
// send time, an acceptance time, a server message ID or a queue offset added
// here would silently split one message into two acceptances.
func TestBusinessKeyHasExactlyTheApprovedComponents(t *testing.T) {
	typ := reflect.TypeOf(Key{})
	want := []string{"TenantID", "SendID", "ConversationID", "ClientMsgID"}
	if typ.NumField() != len(want) {
		t.Fatalf("the business key must have exactly %d components, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		field := typ.Field(i)
		if field.Name != name {
			t.Fatalf("component %d must be %s, got %s", i, name, field.Name)
		}
		if field.Type.Kind() != reflect.String {
			t.Fatalf("component %s must be a string, got %s", name, field.Type.Kind())
		}
	}
}

// An acceptance request must not be able to carry a client supplied
// acceptance time (DEC-35). The only time it may carry is the server clock
// the caller passes for this attempt.
func TestAcceptRequestCarriesNoClientSuppliedAcceptanceTime(t *testing.T) {
	typ := reflect.TypeOf(AcceptRequest{})
	want := []string{"Key", "EnvelopeDigest", "NowMs"}
	if typ.NumField() != len(want) {
		t.Fatalf("an acceptance request must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	kinds := []reflect.Kind{reflect.Struct, reflect.String, reflect.Int64}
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
