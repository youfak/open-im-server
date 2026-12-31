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
	"testing"
)

func TestPolicyIDForMatchesThePolicyIdentifier(t *testing.T) {
	p := governingPolicy("c1", 3, 1, 60)
	if p.PolicyID() != policyIDFor("c1", 3) {
		t.Fatalf("PolicyID = %q, want %q", p.PolicyID(), policyIDFor("c1", 3))
	}
}

func TestStoredExpiryRefusesEveryUninterpretableRecord(t *testing.T) {
	cases := []struct {
		name           string
		conversationID string
		seq            int64
		expiresAtMs    int64
		policyID       string
		policyVersion  int64
		mode           Mode
	}{
		{"empty conversation", "", 1, 100, "c1@1", 1, ModeAfterSend},
		{"zero sequence", "c1", 0, 100, "c1@1", 1, ModeAfterSend},
		{"zero deadline", "c1", 1, 0, "c1@1", 1, ModeAfterSend},
		{"empty policy identifier", "c1", 1, 100, "", 1, ModeAfterSend},
		{"zero policy version", "c1", 1, 100, "c1@0", 0, ModeAfterSend},
		{"unknown mode", "c1", 1, 100, "c1@1", 1, Mode(9)},
		{"reserved read mode", "c1", 1, 100, "c1@1", 1, ModeAfterRead},
		{"reserved view once mode", "c1", 1, 100, "c1@1", 1, ModeViewOnce},
		{"identifier of another conversation", "c1", 1, 100, "other@1", 1, ModeAfterSend},
		{"identifier of another version", "c1", 1, 100, "c1@2", 1, ModeAfterSend},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := storedExpiry(tc.conversationID, tc.seq, tc.expiresAtMs, tc.policyID, tc.policyVersion, tc.mode); !errors.Is(err, ErrUnreadableRecord) {
				t.Fatalf("err = %v, want ErrUnreadableRecord", err)
			}
		})
	}
}

func TestStoredExpiryAcceptsAnEnabledRecord(t *testing.T) {
	e, err := storedExpiry("c1", 7, 123456, policyIDFor("c1", 2), 2, ModeAfterSend)
	if err != nil {
		t.Fatalf("storedExpiry: %v", err)
	}
	if !e.Valid() || e.ConversationID() != "c1" || e.Seq() != 7 || e.ExpiresAtMs() != 123456 {
		t.Fatalf("record = %+v", e)
	}
	if e.PolicyVersion() != 2 || e.Mode() != ModeAfterSend || e.PolicyID() != policyIDFor("c1", 2) {
		t.Fatalf("record policy = (%d, %d, %q)", e.PolicyVersion(), e.Mode(), e.PolicyID())
	}
}

func TestCursorRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		conversationID string
		seq            int64
	}{{"si_a_b", 42}, {"g:a:b", 7}, {"c1", 1}} {
		conversationID, seq, err := parseCursor(formatCursor(tc.conversationID, tc.seq))
		if err != nil {
			t.Fatalf("parseCursor: %v", err)
		}
		if conversationID != tc.conversationID || seq != tc.seq {
			t.Fatalf("cursor = (%q, %d), want (%q, %d)", conversationID, seq, tc.conversationID, tc.seq)
		}
	}
	for _, bad := range []string{"", "abc", "abc:", ":5", "abc:x", "abc:0", "abc:-1"} {
		if _, _, err := parseCursor(bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("parseCursor(%q) err = %v, want ErrInvalidArgument", bad, err)
		}
	}
}

func TestRebuildFromCountsWhatTheIndexAdded(t *testing.T) {
	src := &fakeSource{
		pages: map[string][]Expiry{
			"":     {mustExpiry(t, "c1", 1, 1, 1000, 60), mustExpiry(t, "c1", 1, 2, 1000, 60)},
			"c1:2": {mustExpiry(t, "c1", 1, 3, 1000, 60)},
		},
		next: map[string]string{"": "c1:2", "c1:2": ""},
	}
	var pages int
	added, err := rebuildFrom(context.Background(), src, func(_ context.Context, tasks []Task) (int, error) {
		pages++
		return len(tasks), nil
	})
	if err != nil {
		t.Fatalf("rebuildFrom: %v", err)
	}
	if added != 3 || pages != 2 {
		t.Fatalf("added = %d, pages = %d, want 3 and 2", added, pages)
	}
}

func TestRebuildFromAbortsOnAnUninterpretableRecord(t *testing.T) {
	src := &fakeSource{pages: map[string][]Expiry{"": {{}}}}
	called := false
	if _, err := rebuildFrom(context.Background(), src, func(context.Context, []Task) (int, error) {
		called = true
		return 0, nil
	}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("err = %v, want ErrUnreadableRecord", err)
	}
	if called {
		t.Fatal("an uninterpretable record must abort before anything is indexed")
	}
}

func TestRebuildFromAbortsOnASourceThatDoesNotAdvance(t *testing.T) {
	src := &fakeSource{
		pages: map[string][]Expiry{
			"":     {mustExpiry(t, "c1", 1, 1, 1000, 60)},
			"c1:1": {mustExpiry(t, "c1", 1, 2, 1000, 60)},
		},
		next: map[string]string{"": "c1:1", "c1:1": "c1:1"},
	}
	if _, err := rebuildFrom(context.Background(), src, func(context.Context, []Task) (int, error) {
		return 0, nil
	}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("err = %v, want ErrUnreadableRecord", err)
	}
}

func TestRebuildFromPropagatesTheIndexError(t *testing.T) {
	src := &fakeSource{pages: map[string][]Expiry{"": {mustExpiry(t, "c1", 1, 1, 1000, 60)}}}
	sentinel := errors.New("index refused")
	if _, err := rebuildFrom(context.Background(), src, func(context.Context, []Task) (int, error) {
		return 0, sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the index error", err)
	}
}

func TestRebuildFromRefusesAMissingSource(t *testing.T) {
	if _, err := rebuildFrom(context.Background(), nil, func(context.Context, []Task) (int, error) {
		return 0, nil
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestMemoryIndexRebuildUsesTheSharedRules(t *testing.T) {
	idx := NewMemoryTaskIndex()
	src := &fakeSource{pages: map[string][]Expiry{"": {
		mustExpiry(t, "c1", 1, 1, 1000, 60),
		mustExpiry(t, "c1", 2, 2, 1000, 60),
	}}}
	added, err := idx.Rebuild(context.Background(), src)
	if err != nil || added != 2 {
		t.Fatalf("Rebuild = (%d, %v), want (2, nil)", added, err)
	}
	// A second rebuild is idempotent: the deterministic identifiers already
	// exist with identical fields, so nothing is added.
	added, err = idx.Rebuild(context.Background(), src)
	if err != nil || added != 0 {
		t.Fatalf("second Rebuild = (%d, %v), want (0, nil)", added, err)
	}
	if idx.Len() != 2 {
		t.Fatalf("index holds %d tasks, want 2", idx.Len())
	}
}

func TestMemoryStoreRefusesAnUninterpretableStoredPolicy(t *testing.T) {
	// The Reader contract forbids answering with a record that cannot be
	// interpreted, and the production store applies the same rule, so the
	// in-memory reference implementation must apply it too.
	ctx := context.Background()
	s := NewMemoryStore()
	reserved := governingPolicy("c1", 1, 1, 60)
	reserved.Mode = ModeAfterRead
	foreign := governingPolicy("other", 1, 1, 60)
	s.mu.Lock()
	s.current["c1"] = reserved
	s.history["c1"] = []Policy{reserved}
	s.current["c2"] = foreign
	s.history["c2"] = []Policy{foreign}
	s.mu.Unlock()

	if _, err := s.Get(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Get(reserved mode) = %v, want ErrUnreadableRecord", err)
	}
	if _, err := s.Version(ctx, "c1"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Version(reserved mode) = %v, want ErrUnreadableRecord", err)
	}
	if _, err := s.Governing(ctx, "c1", 5); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Governing(reserved mode) = %v, want ErrUnreadableRecord", err)
	}
	if _, err := s.Get(ctx, "c2"); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Get(policy of another conversation) = %v, want ErrUnreadableRecord", err)
	}
}

func TestRebuildFromEndsOnAnEmptyPageWithAnEmptyCursor(t *testing.T) {
	// A source reports a next cursor whenever a page is full, so the last page of
	// a scan can be empty. The rebuild must stop on the empty cursor, must not
	// treat the empty page as an error, and must not hand it to the index.
	src := &fakeSource{
		pages: map[string][]Expiry{
			"": {mustExpiry(t, "c1", 1, 1, 1000, 60), mustExpiry(t, "c1", 1, 2, 1000, 60)},
		},
		next: map[string]string{"": "c1:2"},
	}
	var calls int
	added, err := rebuildFrom(context.Background(), src, func(_ context.Context, tasks []Task) (int, error) {
		calls++
		if len(tasks) == 0 {
			t.Fatal("an empty page must never be handed to the index")
		}
		return len(tasks), nil
	})
	if err != nil {
		t.Fatalf("rebuildFrom: %v", err)
	}
	if added != 2 || calls != 1 {
		t.Fatalf("added = %d, calls = %d, want 2 and 1", added, calls)
	}
}
