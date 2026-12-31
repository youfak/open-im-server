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

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

func governingPolicy(conversationID string, version int64, boundary int64, ttlSeconds int64) Policy {
	return Policy{
		ConversationID:   conversationID,
		ConversationKind: lifecycle.ConversationSingle,
		Enabled:          true,
		Mode:             ModeAfterSend,
		TTLSeconds:       ttlSeconds,
		PolicyVersion:    version,
		EffectiveFromSeq: boundary,
		ActorUserID:      "u1",
		UpdatedAtMs:      1000,
	}
}

func TestGoverningVersionPicksTheHighestApplicableVersion(t *testing.T) {
	versions := []Policy{
		governingPolicy("c1", 1, 1, 3600),
		governingPolicy("c1", 2, 10, 60),
		governingPolicy("c1", 3, 20, 30),
	}
	for _, tc := range []struct {
		seq     int64
		version int64
	}{{5, 1}, {10, 2}, {15, 2}, {20, 3}, {25, 3}} {
		p, found := governingVersion(versions, tc.seq)
		if !found {
			t.Fatalf("seq %d: no governing version", tc.seq)
		}
		if p.PolicyVersion != tc.version {
			t.Fatalf("seq %d: version = %d, want %d", tc.seq, p.PolicyVersion, tc.version)
		}
	}
}

func TestGoverningVersionIgnoresVersionsAboveTheSequence(t *testing.T) {
	versions := []Policy{governingPolicy("c1", 1, 10, 60)}
	if _, found := governingVersion(versions, 9); found {
		t.Fatal("a sequence below every effective boundary must not be governed")
	}
	if _, found := governingVersion(versions, 0); found {
		t.Fatal("a non-positive sequence must not be governed")
	}
}

func TestGoverningVersionPrefersTheNewestOfEqualBoundaries(t *testing.T) {
	// An equal boundary is allowed when no message was accepted since the
	// previous version, so the newest version must win for that sequence.
	versions := []Policy{governingPolicy("c1", 1, 5, 3600), governingPolicy("c1", 2, 5, 60)}
	p, found := governingVersion(versions, 5)
	if !found || p.PolicyVersion != 2 {
		t.Fatalf("governing version = (%d, %v), want (2, true)", p.PolicyVersion, found)
	}
}

func TestResolveGoverningRejectsAMalformedArgument(t *testing.T) {
	if _, err := resolveGoverning("", 1, governingPolicy("c1", 1, 1, 60), true); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
	if _, err := resolveGoverning("c1", 0, governingPolicy("c1", 1, 1, 60), true); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
}

func TestResolveGoverningReportsAnUngovernedSequence(t *testing.T) {
	p, err := resolveGoverning("c1", 1, Policy{}, false)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	// DEC-23: an ungoverned sequence is UNKNOWN (missing), never DISABLED and
	// never "keep the original semantics".
	if state := PolicyStateOf(p, err); state != PolicyStateUnknown {
		t.Fatalf("state = %v, want UNKNOWN", state)
	}
	if failure := PolicyFailureOf(err); failure != PolicyFailureMissing {
		t.Fatalf("failure = %v, want PolicyFailureMissing", failure)
	}
}

func TestResolveGoverningRejectsAnotherConversationsPolicy(t *testing.T) {
	p := governingPolicy("other", 1, 1, 60)
	if _, err := resolveGoverning("c1", 5, p, true); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("err = %v, want ErrUnreadableRecord", err)
	}
}

func TestMemoryStoreGoverningFollowsTheEffectiveBoundary(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	if p, err := s.Governing(ctx, "c1", 1); !errors.Is(err, ErrNotFound) || PolicyStateOf(p, err) != PolicyStateUnknown {
		t.Fatalf("Governing without a policy = (%v, %v), want UNKNOWN and ErrNotFound", p, err)
	}
	if _, err := s.Governing(ctx, "", 1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Governing(ctx, "c1", 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v, want ErrInvalidArgument", err)
	}

	v1, err := s.Apply(ctx, Change{
		ConversationID:      "c1",
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             true,
		Mode:                ModeAfterSend,
		TTLSeconds:          3600,
		ActorUserID:         "u1",
		ExpectedVersion:     0,
		AuthoritativeMaxSeq: 0,
		NowMs:               1000,
	})
	if err != nil {
		t.Fatalf("Apply v1: %v", err)
	}
	v2, err := s.Apply(ctx, Change{
		ConversationID:      "c1",
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             false,
		ActorUserID:         "u1",
		ExpectedVersion:     v1.PolicyVersion,
		AuthoritativeMaxSeq: 10,
		NowMs:               2000,
	})
	if err != nil {
		t.Fatalf("Apply v2: %v", err)
	}

	// A message accepted before the second change keeps the first version,
	// even though the persistence run reads the policy after the change.
	before, err := s.Governing(ctx, "c1", 5)
	if err != nil {
		t.Fatalf("Governing(5): %v", err)
	}
	if before.PolicyVersion != v1.PolicyVersion || !before.Enabled {
		t.Fatalf("Governing(5) = %+v, want the enabled first version", before)
	}
	after, err := s.Governing(ctx, "c1", 12)
	if err != nil {
		t.Fatalf("Governing(12): %v", err)
	}
	if after.PolicyVersion != v2.PolicyVersion || after.Enabled {
		t.Fatalf("Governing(12) = %+v, want the disabled second version", after)
	}

	view := s.GoverningReadOnly()
	viaView, err := view.Governing(ctx, "c1", 5)
	if err != nil || viaView.PolicyVersion != v1.PolicyVersion {
		t.Fatalf("read-only view Governing(5) = (%+v, %v)", viaView, err)
	}
}

func TestMemoryStoreGoverningFailsClosedOnAnUninterpretableVersion(t *testing.T) {
	s := NewMemoryStore()
	reserved := governingPolicy("c1", 2, 1, 60)
	reserved.Mode = ModeAfterRead
	s.mu.Lock()
	s.history["c1"] = []Policy{governingPolicy("c1", 1, 1, 3600), reserved}
	s.current["c1"] = reserved
	s.mu.Unlock()

	// The newest applicable version cannot be interpreted. Falling back to the
	// older one would compute a deadline nobody authorized for this sequence.
	if _, err := s.Governing(context.Background(), "c1", 5); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("err = %v, want ErrUnreadableRecord", err)
	}
}
