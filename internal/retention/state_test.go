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
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestPolicyStateIsIndependentOfMode(t *testing.T) {
	// Guard: the tri-state must be its own type, not a reuse of Mode, and the
	// zero value must be UNKNOWN so an unset state fails closed.
	if reflect.TypeOf(PolicyStateUnknown) == reflect.TypeOf(ModeAfterSend) {
		t.Fatal("PolicyState must not reuse Mode")
	}
	if PolicyStateUnknown != 0 {
		t.Fatalf("zero PolicyState = %d, want PolicyStateUnknown", int(PolicyStateUnknown))
	}
	if PolicyStateEnabled == PolicyStateDisabled || PolicyStateEnabled == PolicyStateUnknown || PolicyStateDisabled == PolicyStateUnknown {
		t.Fatal("the three states must be distinct")
	}
	want := map[PolicyState]string{
		PolicyStateUnknown:  "UNKNOWN",
		PolicyStateEnabled:  "ENABLED",
		PolicyStateDisabled: "DISABLED",
		PolicyState(9):      "UNKNOWN",
	}
	for state, name := range want {
		if got := state.String(); got != name {
			t.Fatalf("state %d String = %q, want %q", int(state), got, name)
		}
	}
}

func TestRecordExpiryRequiresThePolicyState(t *testing.T) {
	// Guard: the deadline computation must take the tri-state as its first
	// argument so no caller can compute a deadline without declaring whether
	// the policy is ENABLED, DISABLED or UNKNOWN.
	rt := reflect.TypeOf(RecordExpiry)
	if rt.NumIn() != 4 {
		t.Fatalf("RecordExpiry takes %d arguments, want 4", rt.NumIn())
	}
	if rt.In(0) != reflect.TypeOf(PolicyStateUnknown) {
		t.Fatalf("RecordExpiry first argument = %v, want PolicyState", rt.In(0))
	}
	if rt.In(1) != reflect.TypeOf(Policy{}) {
		t.Fatalf("RecordExpiry second argument = %v, want Policy", rt.In(1))
	}
	if rt.NumOut() != 3 {
		t.Fatalf("RecordExpiry returns %d values, want 3", rt.NumOut())
	}
}

func TestPolicyErrorSentinelsAreDistinct(t *testing.T) {
	sentinels := []error{ErrNotFound, ErrStoreFailure, ErrUnreadableRecord, ErrPolicyUnknown}
	for i := range sentinels {
		if sentinels[i] == nil {
			t.Fatalf("sentinel %d is nil", i)
		}
		for j := range sentinels {
			if i != j && errors.Is(sentinels[i], sentinels[j]) {
				t.Fatalf("sentinel %d matches sentinel %d", i, j)
			}
		}
	}
	if wrapStoreFailure(nil) != nil || wrapUnreadableRecord(nil) != nil {
		t.Fatal("wrapping nil must stay nil")
	}
	cause := errors.New("connection refused")
	wrapped := wrapStoreFailure(cause)
	if !errors.Is(wrapped, ErrStoreFailure) || !errors.Is(wrapped, cause) {
		t.Fatalf("wrapStoreFailure lost the sentinel or the cause: %v", wrapped)
	}
	corrupt := wrapUnreadableRecord(cause)
	if !errors.Is(corrupt, ErrUnreadableRecord) || !errors.Is(corrupt, cause) {
		t.Fatalf("wrapUnreadableRecord lost the sentinel or the cause: %v", corrupt)
	}
}

func TestClassifyPolicyTriState(t *testing.T) {
	enabled := validPolicy()
	disabled := validPolicy()
	disabled.Enabled = false
	if state, failure := ClassifyPolicy(enabled, nil); state != PolicyStateEnabled || failure != PolicyFailureNone {
		t.Fatalf("enabled policy = (%v, %v)", state, failure)
	}
	if state, failure := ClassifyPolicy(disabled, nil); state != PolicyStateDisabled || failure != PolicyFailureNone {
		t.Fatalf("disabled policy = (%v, %v)", state, failure)
	}
	// A record that cannot be interpreted is never a confirmed policy.
	broken := validPolicy()
	broken.TTLSeconds = 0
	if state, failure := ClassifyPolicy(broken, nil); state != PolicyStateUnknown || failure != PolicyFailureCorruption {
		t.Fatalf("uninterpretable policy = (%v, %v)", state, failure)
	}
	if state, failure := ClassifyPolicy(validPolicy(), ErrInvalidArgument); state != PolicyStateUnknown || failure != PolicyFailureOther {
		t.Fatalf("policy with an argument error = (%v, %v)", state, failure)
	}
}

func TestPolicyFailuresAreDistinguishableAndAllUnknown(t *testing.T) {
	cases := []struct {
		name    string
		err     error
		failure PolicyFailure
	}{
		{"missing", ErrNotFound, PolicyFailureMissing},
		{"database", wrapStoreFailure(errors.New("connection refused")), PolicyFailureDatabase},
		{"corruption", wrapUnreadableRecord(errors.New("cannot decode document")), PolicyFailureCorruption},
		{"other", ErrInvalidArgument, PolicyFailureOther},
	}
	seen := map[PolicyFailure]string{}
	for _, tc := range cases {
		if state, failure := ClassifyPolicy(validPolicy(), tc.err); state != PolicyStateUnknown || failure != tc.failure {
			t.Fatalf("%s = (%v, %v), want (UNKNOWN, %v)", tc.name, state, failure, tc.failure)
		}
		if state := PolicyStateOf(validPolicy(), tc.err); state != PolicyStateUnknown {
			t.Fatalf("%s state = %v, want UNKNOWN", tc.name, state)
		}
		if prior, dup := seen[tc.failure]; dup {
			t.Fatalf("%s and %s share failure kind %v", tc.name, prior, tc.failure)
		}
		seen[tc.failure] = tc.name
	}
}

func TestMissingRecordIsUnknownNeverDisabled(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	p, err := s.Get(ctx, "c1")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get without a policy = %v, want ErrNotFound", err)
	}
	if state, failure := ClassifyPolicy(p, err); state != PolicyStateUnknown || failure != PolicyFailureMissing {
		t.Fatalf("Get without a policy = (%v, %v), want (UNKNOWN, missing)", state, failure)
	}

	v, err := s.Version(ctx, "c1")
	if v != 0 || !errors.Is(err, ErrNotFound) {
		t.Fatalf("Version without a policy = (%d, %v), want (0, ErrNotFound)", v, err)
	}
	if state, failure := ClassifyPolicy(Policy{}, err); state != PolicyStateUnknown || failure != PolicyFailureMissing {
		t.Fatalf("Version without a policy = (%v, %v), want (UNKNOWN, missing)", state, failure)
	}

	g, err := s.Governing(ctx, "c1", 1)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Governing without a policy = %v, want ErrNotFound", err)
	}
	if state, failure := ClassifyPolicy(g, err); state != PolicyStateUnknown || failure != PolicyFailureMissing {
		t.Fatalf("Governing without a policy = (%v, %v), want (UNKNOWN, missing)", state, failure)
	}
}

func TestNoGoverningVersionIsUnknownNotEmptyPolicy(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	// baseChange has AuthoritativeMaxSeq 10, so its boundary is 11.
	if _, err := s.Apply(ctx, baseChange()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	p, err := s.Governing(ctx, "c1", 10)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Governing below every boundary = %v, want ErrNotFound", err)
	}
	if state, failure := ClassifyPolicy(p, err); state != PolicyStateUnknown || failure != PolicyFailureMissing {
		t.Fatalf("Governing below every boundary = (%v, %v), want (UNKNOWN, missing)", state, failure)
	}
}

func TestCorruptRecordIsUnknownNeverDisabled(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	reserved := governingPolicy("c1", 1, 1, 60)
	reserved.Mode = ModeAfterRead
	s.mu.Lock()
	s.current["c1"] = reserved
	s.history["c1"] = []Policy{reserved}
	s.mu.Unlock()

	for name, call := range map[string]func() (Policy, error){
		"Get":       func() (Policy, error) { return s.Get(ctx, "c1") },
		"Governing": func() (Policy, error) { return s.Governing(ctx, "c1", 5) },
	} {
		p, err := call()
		if !errors.Is(err, ErrUnreadableRecord) {
			t.Fatalf("%s corrupt record = %v, want ErrUnreadableRecord", name, err)
		}
		if state, failure := ClassifyPolicy(p, err); state != PolicyStateUnknown || failure != PolicyFailureCorruption {
			t.Fatalf("%s corrupt record = (%v, %v), want (UNKNOWN, corruption)", name, state, failure)
		}
	}
	if _, err := s.Version(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Version corrupt record = %v, want ErrUnreadableRecord", err)
	}
}

func TestDatabaseFailureIsUnknownNeverDisabled(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	cause := errors.New("connection refused")
	f.versionErr = wrapStoreFailure(cause)
	p, err := c.Resolve(ctx, "c1")
	if !errors.Is(err, ErrStoreFailure) || !errors.Is(err, cause) {
		t.Fatalf("Resolve with a failing store = %v, want ErrStoreFailure and the cause", err)
	}
	if state, failure := ClassifyPolicy(p, err); state != PolicyStateUnknown || failure != PolicyFailureDatabase {
		t.Fatalf("database failure = (%v, %v), want (UNKNOWN, database)", state, failure)
	}
}

func TestResolveProbeNotFoundInvalidatesAndIsUnknown(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	f.versionErr = ErrNotFound
	p, err := c.Resolve(ctx, "c1")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve after the policy disappears = %v, want ErrNotFound", err)
	}
	if state, failure := ClassifyPolicy(p, err); state != PolicyStateUnknown || failure != PolicyFailureMissing {
		t.Fatalf("missing probe = (%v, %v), want (UNKNOWN, missing)", state, failure)
	}
	c.mu.Lock()
	_, cached := c.entries["c1"]
	c.mu.Unlock()
	if cached {
		t.Fatal("a missing policy must not stay cached")
	}
}

func TestRecordExpiryRefusesUnknownState(t *testing.T) {
	enabled := validPolicy()
	disabled := validPolicy()
	disabled.Enabled = false
	// Even with a policy that looks enabled or disabled, UNKNOWN must be
	// refused: it is never treated as DISABLED and never silently skipped.
	for name, p := range map[string]Policy{"enabled policy": enabled, "disabled policy": disabled} {
		e, outcome, err := RecordExpiry(PolicyStateUnknown, p, 1, 1000)
		if !errors.Is(err, ErrPolicyUnknown) {
			t.Fatalf("%s with UNKNOWN state = %v, want ErrPolicyUnknown", name, err)
		}
		if outcome == OutcomePolicyDisabled {
			t.Fatalf("%s with UNKNOWN state = OutcomePolicyDisabled; UNKNOWN must never be treated as DISABLED", name)
		}
		if outcome != OutcomePolicyUnknown {
			t.Fatalf("%s with UNKNOWN state outcome = %d, want OutcomePolicyUnknown", name, outcome)
		}
		if e.Valid() {
			t.Fatalf("%s with UNKNOWN state produced a deadline", name)
		}
	}
	// An undefined state value is refused the same way.
	if _, outcome, err := RecordExpiry(PolicyState(9), enabled, 1, 1000); !errors.Is(err, ErrPolicyUnknown) || outcome != OutcomePolicyUnknown {
		t.Fatalf("undefined state = (%d, %v), want OutcomePolicyUnknown and ErrPolicyUnknown", outcome, err)
	}
}

func TestRecordExpiryRefusesStateMismatch(t *testing.T) {
	enabled := validPolicy()
	disabled := validPolicy()
	disabled.Enabled = false
	if _, _, err := RecordExpiry(PolicyStateDisabled, enabled, 1, 1000); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DISABLED state with an enabled policy = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := RecordExpiry(PolicyStateEnabled, disabled, 1, 1000); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ENABLED state with a disabled policy = %v, want ErrInvalidArgument", err)
	}
}

func TestRecordExpiryAcceptsConfirmedStates(t *testing.T) {
	enabled := validPolicy()
	if _, outcome, err := RecordExpiry(PolicyStateEnabled, enabled, 1, 1000); err != nil || outcome != OutcomeRecorded {
		t.Fatalf("ENABLED = (%d, %v), want OutcomeRecorded", outcome, err)
	}
	disabled := validPolicy()
	disabled.Enabled = false
	if _, outcome, err := RecordExpiry(PolicyStateDisabled, disabled, 1, 1000); err != nil || outcome != OutcomePolicyDisabled {
		t.Fatalf("DISABLED = (%d, %v), want OutcomePolicyDisabled", outcome, err)
	}
}
