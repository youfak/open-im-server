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

package stableerrs

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/openimsdk/tools/errs"
)

// contractTable is the authoritative list of DEC-47 stable error codes and
// their disposal actions, transcribed verbatim from docs/contracts/errors.txt
// and docs/contracts/errors.v1.json, in the listing order of errors.txt.
//
// It is duplicated here on purpose: this test is the drift guard between the
// Go definition and this transcription. DEC-47 §5.2 forbids adding, deleting,
// renaming or reinterpreting any of the 18 names or actions, so a change in
// the Go definition fails here.
//
// The test deliberately does not read docs/contracts/errors.txt or
// docs/contracts/errors.v1.json, because docs/ is outside the server module.
// A change made only in the contract files is therefore not detected here and
// has to be synchronised into this table by hand.
var contractTable = []struct {
	name   string
	action string
}{
	{"INVALID_ARGUMENT", "STOP"},
	{"INVALID_FILTER", "STOP"},
	{"UNSUPPORTED_CAPABILITY", "STOP"},
	{"PERMISSION_DENIED", "STOP"},
	{"DEVICE_REVOKED", "STOP"},
	{"CURSOR_EXPIRED", "RESET"},
	{"RESYNC_REQUIRED", "RESET"},
	{"NETWORK_UNAVAILABLE", "BACKOFF"},
	{"RATE_LIMITED", "BACKOFF"},
	{"STORAGE_FULL", "WAIT"},
	{"AUTH_REQUIRED", "WAIT"},
	{"REFERENCE_EXPIRED", "STOP"},
	{"REFERENCE_REVOKED", "STOP"},
	{"INTEGRITY_FAILED", "STOP"},
	{"SECURITY_BLOCKED", "STOP"},
	{"CONFLICT", "QUERY"},
	{"UNKNOWN_OUTCOME", "QUERY"},
	{"CANCELLED", "STOP"},
}

// textCause is an error whose text is chosen by the test. It exists so the
// tests can prove that a stable code is never derived from error text.
type textCause struct {
	msg string
}

func (c *textCause) Error() string { return c.msg }

func TestAllCodesMatchesTheContract(t *testing.T) {
	all := AllCodes()
	if len(all) != 18 {
		t.Fatalf("the contract defines exactly 18 stable codes, got %d", len(all))
	}
	if len(all) != len(contractTable) {
		t.Fatalf("AllCodes returned %d codes, the contract table has %d", len(all), len(contractTable))
	}
	seen := make(map[Code]bool, len(all))
	for i, row := range contractTable {
		if string(all[i]) != row.name {
			t.Fatalf("position %d is %q, the contract lists %q", i, string(all[i]), row.name)
		}
		if seen[all[i]] {
			t.Fatalf("code %q is defined twice", row.name)
		}
		seen[all[i]] = true
	}
}

func TestAllCodesReturnsACopy(t *testing.T) {
	first := AllCodes()
	first[0] = Code("TAMPERED")
	second := AllCodes()
	if string(second[0]) != contractTable[0].name {
		t.Fatalf("AllCodes exposed the internal table: got %q", string(second[0]))
	}
}

func TestActionOfMatchesTheContract(t *testing.T) {
	counts := make(map[string]int)
	for _, row := range contractTable {
		code := Code(row.name)
		if !code.IsValid() {
			t.Fatalf("%q must be one of the approved codes", row.name)
		}
		action, ok := ActionOf(code)
		if !ok {
			t.Fatalf("%q must have a disposal action", row.name)
		}
		if string(action) != row.action {
			t.Fatalf("%q has action %q, the contract says %q", row.name, string(action), row.action)
		}
		if !action.IsValid() {
			t.Fatalf("%q has action %q, which is not one of the five approved actions", row.name, string(action))
		}
		counts[row.action]++
	}
	want := map[string]int{"STOP": 10, "RESET": 2, "BACKOFF": 2, "WAIT": 2, "QUERY": 2}
	if !reflect.DeepEqual(counts, want) {
		t.Fatalf("action distribution is %v, the contract says %v", counts, want)
	}
}

func TestZeroValuesAreNotContractValues(t *testing.T) {
	if Code("").IsValid() {
		t.Fatal("the zero code must not be one of the approved codes")
	}
	if Action("").IsValid() {
		t.Fatal("the zero action must not be one of the five approved actions")
	}
}

func TestUnknownCodeHasNoAction(t *testing.T) {
	for _, code := range []Code{"", "conflict", "NOT_A_CODE", "CONFLICT ", "CONFLICTX"} {
		if code.IsValid() {
			t.Fatalf("%q must not be an approved code", string(code))
		}
		action, ok := ActionOf(code)
		if ok {
			t.Fatalf("%q must not have a disposal action", string(code))
		}
		if action != "" {
			t.Fatalf("%q returned action %q; an unclassified code must not resolve to any action", string(code), string(action))
		}
		if action.IsValid() {
			t.Fatalf("%q resolved to an approved action; an unknown error must never be mapped to one", string(code))
		}
	}
}

func TestParseCodeIsExact(t *testing.T) {
	for _, row := range contractTable {
		code, ok := ParseCode(row.name)
		if !ok {
			t.Fatalf("ParseCode(%q) must accept the contract name", row.name)
		}
		if string(code) != row.name {
			t.Fatalf("ParseCode(%q) returned %q", row.name, string(code))
		}
	}
	rejected := []string{
		"", " ", "conflict", "Conflict", "CONFLICT ", " CONFLICT", "CONFLICT\n",
		"XCONFLICT", "CONFLICTX", "CONFLIC", "CONFLICT,UNKNOWN_OUTCOME",
		"INVALID ARGUMENT", "unknown", "未知",
	}
	for _, s := range rejected {
		code, ok := ParseCode(s)
		if ok {
			t.Fatalf("ParseCode(%q) must be rejected, got %q", s, string(code))
		}
		if code != "" {
			t.Fatalf("ParseCode(%q) must return the zero code, got %q", s, string(code))
		}
	}
}

func TestWrapRefusesNonContractInput(t *testing.T) {
	cause := &textCause{msg: "original"}
	cases := []struct {
		what  string
		code  Code
		cause error
	}{
		{"the zero code", Code(""), cause},
		{"an unknown code", Code("NOT_A_CODE"), cause},
		{"a lowercase code", Code("conflict"), cause},
		{"a padded code", Code("CONFLICT "), cause},
		{"a nil original error", CodeConflict, nil},
	}
	for _, tc := range cases {
		got, err := Wrap(tc.code, tc.cause)
		if err == nil {
			t.Fatalf("%s: Wrap must refuse", tc.what)
		}
		if got != nil {
			t.Fatalf("%s: Wrap must not return a classified error", tc.what)
		}
	}
}

func TestWrapRefusesDoubleClassification(t *testing.T) {
	inner, err := Wrap(CodeConflict, &textCause{msg: "original"})
	if err != nil {
		t.Fatalf("the inner classification must succeed: %v", err)
	}
	outer, err := Wrap(CodeUnknownOutcome, inner)
	if err == nil {
		t.Fatal("Wrap must refuse an original error that already carries a stable code")
	}
	if outer != nil {
		t.Fatal("Wrap must not return a second classification")
	}
}

func TestWrapKeepsTheOriginalError(t *testing.T) {
	cause := &textCause{msg: "original"}
	got, err := Wrap(CodeSecurityBlocked, cause)
	if err != nil {
		t.Fatalf("Wrap must accept an approved code: %v", err)
	}
	if got == nil {
		t.Fatal("Wrap must return a classified error")
	}
	if got.StableCode() != CodeSecurityBlocked {
		t.Fatalf("StableCode returned %q", string(got.StableCode()))
	}
	if unwrapped := errors.Unwrap(got); unwrapped != error(cause) {
		t.Fatalf("Unwrap must return the original error, got %v", unwrapped)
	}
	if !errors.Is(got, cause) {
		t.Fatal("the original error must stay reachable through errors.Is")
	}
	code, ok := CodeOf(got)
	if !ok || code != CodeSecurityBlocked {
		t.Fatalf("CodeOf returned (%q, %v)", string(code), ok)
	}
	outer := fmt.Errorf("outer: %w", got)
	code, ok = CodeOf(outer)
	if !ok || code != CodeSecurityBlocked {
		t.Fatalf("CodeOf through a standard wrapper returned (%q, %v)", string(code), ok)
	}
}

func TestErrorTextCarriesNoOriginalErrorText(t *testing.T) {
	cause := &textCause{msg: "message body ciphertext raw token private key attachment secret"}
	got, err := Wrap(CodeSecurityBlocked, cause)
	if err != nil {
		t.Fatalf("Wrap must accept an approved code: %v", err)
	}
	if strings.Contains(got.Error(), cause.msg) {
		t.Fatalf("the classified error text must not carry the original error text: %q", got.Error())
	}
	if !strings.Contains(got.Error(), "SECURITY_BLOCKED") {
		t.Fatalf("the classified error text must name the stable code: %q", got.Error())
	}
}

func TestCodeOfNeverReadsErrorText(t *testing.T) {
	if code, ok := CodeOf(&textCause{msg: "CONFLICT"}); ok || code != "" {
		t.Fatalf("an unclassified error whose text names a code must stay unclassified, got (%q, %v)", string(code), ok)
	}
	got, err := Wrap(CodeUnknownOutcome, &textCause{msg: "CONFLICT"})
	if err != nil {
		t.Fatalf("Wrap must accept an approved code: %v", err)
	}
	code, ok := CodeOf(got)
	if !ok || code != CodeUnknownOutcome {
		t.Fatalf("a classified error must keep its own code, got (%q, %v)", string(code), ok)
	}
}

func TestCodeOfOnUnclassifiedErrors(t *testing.T) {
	if code, ok := CodeOf(nil); ok || code != "" {
		t.Fatalf("a nil error must not be classified, got (%q, %v)", string(code), ok)
	}
	if code, ok := CodeOf(errors.New("plain")); ok || code != "" {
		t.Fatalf("a plain error must not be classified, got (%q, %v)", string(code), ok)
	}
}

// TestCodeOfRejectsAnErrorValueWithoutAnApprovedCode covers the zero value of
// Error, which is constructible from outside the package and carries no
// approved code: it must not be reported as classified.
func TestCodeOfRejectsAnErrorValueWithoutAnApprovedCode(t *testing.T) {
	code, ok := CodeOf(&Error{})
	if ok {
		t.Fatalf("an error value without an approved code must not be classified, got (%q, %v)", string(code), ok)
	}
	if code != "" {
		t.Fatalf("CodeOf must return the zero code, got %q", string(code))
	}
	if action, ok := ActionOf(code); ok || action != "" {
		t.Fatalf("an unclassified error must not resolve to any action, got (%q, %v)", string(action), ok)
	}
}

func TestClassifiedErrorIsNotANumericServerError(t *testing.T) {
	var classified error = &Error{}
	if _, ok := classified.(errs.CodeError); ok {
		t.Fatal("a classified error must not be usable as a numeric server error code")
	}
	if _, ok := classified.(errs.ErrWrapper); ok {
		t.Fatal("a classified error must not be usable as a tools error wrapper")
	}
	if _, ok := classified.(errs.Error); ok {
		t.Fatal("a classified error must not be usable as a tools error")
	}
}

// TestExportedMethodSetsArePinned pins the exported method set of every type
// in this package. DEC-47 §5.3 forbids mapping an unknown error to success or
// to a safely retryable state, and the contract does not define a retryable
// flag per code, so no method may report success or retry safety. Adding such a
// method must fail here instead of silently changing the contract meaning.
//
// The guard covers the exported method sets of these four types only. A new
// package level function, variable or constant is not covered by it.
func TestExportedMethodSetsArePinned(t *testing.T) {
	want := map[reflect.Type][]string{
		reflect.TypeOf(Code("")):   {"IsValid"},
		reflect.TypeOf(Action("")): {"IsValid"},
		reflect.TypeOf(Error{}):    {},
		reflect.TypeOf(&Error{}):   {"Error", "StableCode", "Unwrap"},
	}
	for typ, names := range want {
		got := make([]string, 0, typ.NumMethod())
		for i := 0; i < typ.NumMethod(); i++ {
			got = append(got, typ.Method(i).Name)
		}
		sort.Strings(got)
		wantNames := make([]string, 0, len(names))
		wantNames = append(wantNames, names...)
		sort.Strings(wantNames)
		if !reflect.DeepEqual(got, wantNames) {
			t.Fatalf("%s has exported methods %v, expected %v", typ, got, wantNames)
		}
	}
}
