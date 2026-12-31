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

package retention

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

func methodNames(t reflect.Type) []string {
	out := make([]string, 0, t.NumMethod())
	for i := 0; i < t.NumMethod(); i++ {
		out = append(out, t.Method(i).Name)
	}
	sort.Strings(out)
	return out
}

func fieldNames(t reflect.Type) []string {
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		out = append(out, t.Field(i).Name)
	}
	sort.Strings(out)
	return out
}

func equalNames(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestReaderHasNoWriteMethod(t *testing.T) {
	// The message service may only read a policy. The restriction is structural:
	// the interface it holds has no write method at all.
	got := methodNames(reflect.TypeOf((*Reader)(nil)).Elem())
	want := []string{"Get", "Version"}
	if !equalNames(got, want) {
		t.Fatalf("Reader methods = %v, want %v", got, want)
	}
}

func TestReadOnlyViewHasNoWriteMethod(t *testing.T) {
	got := methodNames(reflect.TypeOf(readOnly{}))
	want := []string{"Get", "Version"}
	if !equalNames(got, want) {
		t.Fatalf("read-only view methods = %v, want %v", got, want)
	}
}

func TestCacheExposesNoProbeFreeRead(t *testing.T) {
	// Every read of the cache must verify the authoritative version or bypass
	// the cache, so no method may return a policy without that check.
	got := methodNames(reflect.TypeOf(&Cache{}))
	want := []string{"Authoritative", "Invalidate", "InvalidateAll", "Resolve"}
	if !equalNames(got, want) {
		t.Fatalf("Cache methods = %v, want %v", got, want)
	}
}

func TestExpiryFieldsAreUnexported(t *testing.T) {
	rt := reflect.TypeOf(Expiry{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.PkgPath == "" {
			t.Fatalf("Expiry field %q is exported; a client could populate it", f.Name)
		}
		lower := strings.ToLower(f.Name)
		for _, forbidden := range []string{"client", "request", "body", "content", "secret", "key"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("Expiry field %q must not carry %q", f.Name, forbidden)
			}
		}
	}
}

func TestPolicyCarriesNoContent(t *testing.T) {
	got := fieldNames(reflect.TypeOf(Policy{}))
	want := []string{
		"ActorUserID",
		"ConversationID",
		"ConversationKind",
		"EffectiveFromSeq",
		"Enabled",
		"Mode",
		"PolicyVersion",
		"TTLSeconds",
		"UpdatedAtMs",
	}
	if !equalNames(got, want) {
		t.Fatalf("Policy fields = %v, want %v", got, want)
	}
}

func TestTaskCarriesNoContent(t *testing.T) {
	got := fieldNames(reflect.TypeOf(Task{}))
	want := []string{"ConversationID", "DueAtMs", "PolicyVersion", "Seq", "TaskID"}
	if !equalNames(got, want) {
		t.Fatalf("Task fields = %v, want %v", got, want)
	}
}

func TestTaskIndexHasNoDeletionMethod(t *testing.T) {
	// The index schedules work; it must never hide or delete a message itself.
	got := methodNames(reflect.TypeOf((*TaskIndex)(nil)).Elem())
	want := []string{"Add", "Complete", "Due", "Rebuild"}
	if !equalNames(got, want) {
		t.Fatalf("TaskIndex methods = %v, want %v", got, want)
	}
}

func TestGoverningReaderHasNoWriteMethod(t *testing.T) {
	// Resolving the governing version is still a read: the surface the message
	// service holds must not gain a write method.
	got := methodNames(reflect.TypeOf((*GoverningReader)(nil)).Elem())
	want := []string{"Get", "Governing", "Version"}
	if !equalNames(got, want) {
		t.Fatalf("GoverningReader methods = %v, want %v", got, want)
	}
}

func TestGoverningReadOnlyViewHasNoWriteMethod(t *testing.T) {
	got := methodNames(reflect.TypeOf(governingReadOnly{}))
	want := []string{"Get", "Governing", "Version"}
	if !equalNames(got, want) {
		t.Fatalf("governing read-only view methods = %v, want %v", got, want)
	}
}

func TestMongoReadOnlyViewHasNoWriteMethod(t *testing.T) {
	got := methodNames(reflect.TypeOf(mongoReadOnly{}))
	want := []string{"Get", "Governing", "Version"}
	if !equalNames(got, want) {
		t.Fatalf("mongo read-only view methods = %v, want %v", got, want)
	}
}

func TestRecordStoreHasNoDeletionMethod(t *testing.T) {
	// The record store holds the authoritative deadline of a message. It may
	// store and read records and page them for a rebuild; it must never delete
	// a message or a record on its own.
	got := methodNames(reflect.TypeOf((*RecordStore)(nil)).Elem())
	want := []string{"GetBySeqs", "Put", "ScanExpiries"}
	if !equalNames(got, want) {
		t.Fatalf("RecordStore methods = %v, want %v", got, want)
	}
}
