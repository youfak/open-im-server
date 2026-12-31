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
	"testing"
)

// fakeReader is an authoritative reader whose answers the test controls. It
// counts the calls so a test can prove that the cache still probes the
// authoritative version on every resolution.
type fakeReader struct {
	policy       Policy
	version      int64
	getErr       error
	versionErr   error
	getCalls     int
	versionCalls int
}

func (f *fakeReader) Get(_ context.Context, conversationID string) (Policy, error) {
	f.getCalls++
	if f.getErr != nil {
		return Policy{}, f.getErr
	}
	if conversationID == "" {
		return Policy{}, ErrInvalidArgument
	}
	return f.policy, nil
}

func (f *fakeReader) Version(_ context.Context, conversationID string) (int64, error) {
	f.versionCalls++
	if f.versionErr != nil {
		return 0, f.versionErr
	}
	if conversationID == "" {
		return 0, ErrInvalidArgument
	}
	return f.version, nil
}

func newFakeReader() *fakeReader {
	return &fakeReader{policy: validPolicy(), version: 1}
}

func TestResolveAlwaysProbesTheAuthoritativeVersion(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)

	first, err := c.Resolve(ctx, "c1")
	if err != nil {
		t.Fatalf("first Resolve: %v", err)
	}
	second, err := c.Resolve(ctx, "c1")
	if err != nil {
		t.Fatalf("second Resolve: %v", err)
	}
	if first != second {
		t.Fatalf("cached policy differs: %+v vs %+v", first, second)
	}
	if f.versionCalls != 2 {
		t.Fatalf("authoritative version probes = %d, want 2", f.versionCalls)
	}
	if f.getCalls != 1 {
		t.Fatalf("authoritative body reads = %d, want 1", f.getCalls)
	}
}

func TestResolveFailsClosedOnProbeError(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	f.versionErr = errors.New("store unavailable")
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, f.versionErr) {
		t.Fatalf("Resolve with a failing probe = %v, want the probe error", err)
	}
}

func TestResolveEvictsOnVersionChange(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	updated := validPolicy()
	updated.PolicyVersion = 2
	updated.TTLSeconds = 60
	f.policy = updated
	f.version = 2
	p, err := c.Resolve(ctx, "c1")
	if err != nil {
		t.Fatalf("Resolve after change: %v", err)
	}
	if p.PolicyVersion != 2 || p.TTLSeconds != 60 {
		t.Fatalf("Resolve returned a stale policy: %+v", p)
	}
}

func TestResolveRefusesAnInconsistentStore(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	f.version = 2
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Resolve with disagreeing answers = %v, want ErrUnreadableRecord", err)
	}
}

func TestResolveReportsNotFoundAndDropsTheEntry(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	f.version = 0
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve without a policy = %v, want ErrNotFound", err)
	}
	c.mu.Lock()
	_, stillCached := c.entries["c1"]
	c.mu.Unlock()
	if stillCached {
		t.Fatal("a deleted policy must not stay cached")
	}
}

func TestResolveEvictsAnUninterpretableCachedRecord(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	broken := validPolicy()
	broken.PolicyVersion = 1
	broken.TTLSeconds = 0
	c.mu.Lock()
	c.entries["c1"] = broken
	c.mu.Unlock()
	p, err := c.Resolve(ctx, "c1")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if p.TTLSeconds != validPolicy().TTLSeconds {
		t.Fatalf("Resolve returned the uninterpretable cached record: %+v", p)
	}
}

func TestAuthoritativeBypassesTheCache(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	updated := validPolicy()
	updated.PolicyVersion = 2
	f.policy = updated
	f.version = 2
	p, err := c.Authoritative(ctx, "c1")
	if err != nil {
		t.Fatalf("Authoritative: %v", err)
	}
	if p.PolicyVersion != 2 {
		t.Fatalf("Authoritative returned %+v, want version 2", p)
	}
}

func TestAuthoritativeRefusesAnUninterpretableRecord(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	f.policy.TTLSeconds = 0
	c := NewCache(f)
	// An uninterpretable stored record is data corruption (UNKNOWN), never a
	// confirmed policy and never a raw validation error from another layer.
	if _, err := c.Authoritative(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Authoritative = %v, want ErrUnreadableRecord", err)
	}
	if _, failure := ClassifyPolicy(Policy{}, ErrUnreadableRecord); failure != PolicyFailureCorruption {
		t.Fatalf("failure = %v, want PolicyFailureCorruption", failure)
	}
}

func TestResolveRefusesAnotherConversationsPolicy(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	// The store answers with the policy of "c1" whatever was asked, which is
	// what a wrong key mapping or a broken filter in a future read-only
	// repository would look like.
	if _, err := c.Resolve(ctx, "c2"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Resolve with another conversation's policy = %v, want ErrUnreadableRecord", err)
	}
	c.mu.Lock()
	_, cached := c.entries["c2"]
	c.mu.Unlock()
	if cached {
		t.Fatal("a record of another conversation must never be cached")
	}
	if _, err := c.Authoritative(ctx, "c2"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Authoritative with another conversation's policy = %v, want ErrUnreadableRecord", err)
	}
}

func TestResolveRefusesANegativeVersion(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	f.version = -1
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Resolve with a negative version = %v, want ErrUnreadableRecord", err)
	}

	// A store that answers consistently with a negative version is a damaged
	// record, not an absent policy: it must be reported as unreadable instead of
	// being reported as "no policy" or leaking the validation error of another
	// layer.
	f.policy.PolicyVersion = -1
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Resolve with a consistently negative version = %v, want ErrUnreadableRecord", err)
	}
	c.mu.Lock()
	_, cached := c.entries["c1"]
	c.mu.Unlock()
	if cached {
		t.Fatal("a damaged record must never be cached")
	}
}

func TestInvalidateAndInvalidateAll(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	c := NewCache(f)
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	c.Invalidate("c1")
	c.mu.Lock()
	_, cached := c.entries["c1"]
	c.mu.Unlock()
	if cached {
		t.Fatal("Invalidate must drop the entry")
	}
	if _, err := c.Resolve(ctx, "c1"); err != nil {
		t.Fatalf("Resolve after Invalidate: %v", err)
	}
	c.InvalidateAll()
	c.mu.Lock()
	left := len(c.entries)
	c.mu.Unlock()
	if left != 0 {
		t.Fatalf("InvalidateAll left %d entries", left)
	}
}

func TestNilReaderAndEmptyArgumentFailClosed(t *testing.T) {
	ctx := context.Background()
	c := NewCache(nil)
	if _, err := c.Resolve(ctx, "c1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Resolve without a reader = %v, want ErrNotConfigured", err)
	}
	if _, err := c.Authoritative(ctx, "c1"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Authoritative without a reader = %v, want ErrNotConfigured", err)
	}
	configured := NewCache(newFakeReader())
	if _, err := configured.Resolve(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Resolve(\"\") = %v, want ErrInvalidArgument", err)
	}
	if _, err := configured.Authoritative(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Authoritative(\"\") = %v, want ErrInvalidArgument", err)
	}
}
