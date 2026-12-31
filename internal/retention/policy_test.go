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
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

func validPolicy() Policy {
	return Policy{
		ConversationID:   "c1",
		ConversationKind: lifecycle.ConversationSingle,
		Enabled:          true,
		Mode:             ModeAfterSend,
		TTLSeconds:       3600,
		PolicyVersion:    1,
		EffectiveFromSeq: 1,
		ActorUserID:      "u1",
		UpdatedAtMs:      1000,
	}
}

func TestPolicyValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(p *Policy)
		want   error
	}{
		{"valid", func(p *Policy) {}, nil},
		{"empty conversation", func(p *Policy) { p.ConversationID = "" }, ErrInvalidArgument},
		{"empty actor", func(p *Policy) { p.ActorUserID = "" }, ErrInvalidArgument},
		{"unknown kind", func(p *Policy) { p.ConversationKind = lifecycle.ConversationUnknown }, ErrInvalidArgument},
		{"notification kind", func(p *Policy) { p.ConversationKind = lifecycle.ConversationNotification }, ErrInvalidArgument},
		{"zero version", func(p *Policy) { p.PolicyVersion = 0 }, ErrInvalidArgument},
		{"negative version", func(p *Policy) { p.PolicyVersion = -1 }, ErrInvalidArgument},
		{"zero boundary", func(p *Policy) { p.EffectiveFromSeq = 0 }, ErrInvalidArgument},
		{"zero time", func(p *Policy) { p.UpdatedAtMs = 0 }, ErrInvalidArgument},
		{"negative ttl", func(p *Policy) { p.TTLSeconds = -1 }, ErrInvalidArgument},
		{"ttl too large", func(p *Policy) { p.TTLSeconds = MaxTTLSeconds + 1 }, ErrInvalidArgument},
		{"unknown mode", func(p *Policy) { p.Mode = Mode(9) }, ErrInvalidArgument},
		{"reserved mode", func(p *Policy) { p.Mode = ModeAfterRead }, ErrModeNotEnabled},
		{"reserved view once", func(p *Policy) { p.Mode = ModeViewOnce }, ErrModeNotEnabled},
		{"enabled without ttl", func(p *Policy) { p.TTLSeconds = 0 }, ErrInvalidArgument},
		{"disabled keeps version", func(p *Policy) { p.Enabled = false; p.Mode = ModeUnspecified; p.TTLSeconds = 0 }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			err := p.Validate()
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Validate() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestModeGating(t *testing.T) {
	if !ModeAfterSend.Enabled() {
		t.Fatal("ModeAfterSend must be enabled")
	}
	for _, m := range []Mode{ModeUnspecified, ModeAfterRead, ModeViewOnce, Mode(9)} {
		if m.Enabled() {
			t.Fatalf("mode %d must not be enabled", int32(m))
		}
	}
	if ModeUnspecified.Known() {
		t.Fatal("the zero mode must not be known")
	}
	for _, m := range []Mode{ModeAfterSend, ModeAfterRead, ModeViewOnce} {
		if !m.Known() {
			t.Fatalf("mode %d must be known", int32(m))
		}
	}
}

func TestAppliesToUsesTheEffectiveBoundary(t *testing.T) {
	p := validPolicy()
	p.EffectiveFromSeq = 10
	for seq, want := range map[int64]bool{0: false, 1: false, 9: false, 10: true, 11: true} {
		if got := p.AppliesTo(seq); got != want {
			t.Fatalf("AppliesTo(%d) = %v, want %v", seq, got, want)
		}
	}
}

func TestPolicyIDIsStableAndCarriesNoContent(t *testing.T) {
	p := validPolicy()
	if got, want := p.PolicyID(), "c1@1"; got != want {
		t.Fatalf("PolicyID() = %q, want %q", got, want)
	}
}

func baseChange() Change {
	return Change{
		ConversationID:      "c1",
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             true,
		Mode:                ModeAfterSend,
		TTLSeconds:          60,
		ActorUserID:         "u1",
		ExpectedVersion:     0,
		AuthoritativeMaxSeq: 10,
		NowMs:               1000,
	}
}

func TestApplyAssignsMonotonicVersionAndBoundary(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	p1, err := s.Apply(ctx, baseChange())
	if err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if p1.PolicyVersion != 1 {
		t.Fatalf("first version = %d, want 1", p1.PolicyVersion)
	}
	if p1.EffectiveFromSeq != 11 {
		t.Fatalf("first boundary = %d, want 11", p1.EffectiveFromSeq)
	}

	second := baseChange()
	second.ExpectedVersion = 1
	second.AuthoritativeMaxSeq = 20
	second.NowMs = 2000
	p2, err := s.Apply(ctx, second)
	if err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if p2.PolicyVersion != 2 {
		t.Fatalf("second version = %d, want 2", p2.PolicyVersion)
	}
	if p2.EffectiveFromSeq != 21 {
		t.Fatalf("second boundary = %d, want 21", p2.EffectiveFromSeq)
	}

	// A stale expected version must lose instead of overwriting a newer one.
	stale := baseChange()
	stale.ExpectedVersion = 1
	stale.AuthoritativeMaxSeq = 30
	if _, err := s.Apply(ctx, stale); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale Apply = %v, want ErrVersionConflict", err)
	}
	current, err := s.Get(ctx, "c1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if current.PolicyVersion != 2 || current.EffectiveFromSeq != 21 {
		t.Fatalf("a refused change must not be applied: %+v", current)
	}

	// Creating a policy that does not exist must not claim a version.
	create := baseChange()
	create.ConversationID = "c2"
	create.ExpectedVersion = 3
	if _, err := s.Apply(ctx, create); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("create with version = %v, want ErrVersionConflict", err)
	}
	if _, err := s.Get(ctx, "c2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after refused create = %v, want ErrNotFound", err)
	}
}

func TestApplyRefusesBoundaryMovingBackwards(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Apply(ctx, baseChange()); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	backwards := baseChange()
	backwards.ExpectedVersion = 1
	backwards.AuthoritativeMaxSeq = 5
	if _, err := s.Apply(ctx, backwards); !errors.Is(err, ErrBoundaryMovedBackwards) {
		t.Fatalf("backwards Apply = %v, want ErrBoundaryMovedBackwards", err)
	}
}

func TestApplyRefusesUninterpretableChange(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		mutate func(c *Change)
		want   error
	}{
		{"empty conversation", func(c *Change) { c.ConversationID = "" }, ErrInvalidArgument},
		{"empty actor", func(c *Change) { c.ActorUserID = "" }, ErrInvalidArgument},
		{"unknown kind", func(c *Change) { c.ConversationKind = lifecycle.ConversationUnknown }, ErrInvalidArgument},
		{"negative expected version", func(c *Change) { c.ExpectedVersion = -1 }, ErrInvalidArgument},
		{"negative max seq", func(c *Change) { c.AuthoritativeMaxSeq = -1 }, ErrInvalidArgument},
		{"zero now", func(c *Change) { c.NowMs = 0 }, ErrInvalidArgument},
		{"negative ttl", func(c *Change) { c.TTLSeconds = -1 }, ErrInvalidArgument},
		{"reserved mode", func(c *Change) { c.Mode = ModeAfterRead }, ErrModeNotEnabled},
		{"enabled without ttl", func(c *Change) { c.TTLSeconds = 0 }, ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemoryStore()
			c := baseChange()
			tc.mutate(&c)
			if _, err := s.Apply(ctx, c); !errors.Is(err, tc.want) {
				t.Fatalf("Apply() = %v, want %v", err, tc.want)
			}
			if _, err := s.Get(ctx, "c1"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a refused change must write nothing, Get = %v", err)
			}
		})
	}
}

func TestStoredVersionContentNeverChanges(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Apply(ctx, baseChange())
	if err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	second := baseChange()
	second.ExpectedVersion = 1
	second.AuthoritativeMaxSeq = 20
	second.TTLSeconds = 120
	second.ActorUserID = "u2"
	if _, err := s.Apply(ctx, second); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	history := s.History("c1")
	if len(history) != 2 {
		t.Fatalf("history length = %d, want 2", len(history))
	}
	if history[0] != first {
		t.Fatalf("the content of version 1 changed: %+v, want %+v", history[0], first)
	}
}

func TestDisabledPolicyRefusesAnUnknownMode(t *testing.T) {
	p := validPolicy()
	p.Enabled = false
	p.Mode = Mode(9)
	if err := p.Validate(); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a disabled policy with an unknown mode = %v, want ErrInvalidArgument", err)
	}
	// A reserved but known mode stays interpretable while the policy is off;
	// it simply computes nothing.
	p.Mode = ModeAfterRead
	if err := p.Validate(); err != nil {
		t.Fatalf("a disabled policy with a reserved mode = %v, want nil", err)
	}
}

func TestApplyAcceptsAnEqualBoundary(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Apply(ctx, baseChange()); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	// No message was accepted since the previous version, so the boundary
	// stays the same and the new version governs nothing new.
	same := baseChange()
	same.ExpectedVersion = 1
	same.AuthoritativeMaxSeq = 10
	same.TTLSeconds = 120
	p, err := s.Apply(ctx, same)
	if err != nil {
		t.Fatalf("Apply with an equal boundary: %v", err)
	}
	if p.PolicyVersion != 2 || p.EffectiveFromSeq != 11 {
		t.Fatalf("equal boundary result = %+v, want version 2 and boundary 11", p)
	}
}

func TestConcurrentApplyHasExactlyOneWinner(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	const writers = 8
	results := make([]error, writers)
	var wg sync.WaitGroup
	wg.Add(writers)
	for i := 0; i < writers; i++ {
		go func(i int) {
			defer wg.Done()
			_, err := s.Apply(ctx, baseChange())
			results[i] = err
		}(i)
	}
	wg.Wait()
	won, conflicted := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrVersionConflict):
			conflicted++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if won != 1 || conflicted != writers-1 {
		t.Fatalf("winners = %d, conflicts = %d, want 1 and %d", won, conflicted, writers-1)
	}
	current, err := s.Get(ctx, "c1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if current.PolicyVersion != 1 {
		t.Fatalf("stored version = %d, want 1", current.PolicyVersion)
	}
}

func TestReaderRejectsMalformedArgument(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Get(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Get(\"\") = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Version(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Version(\"\") = %v, want ErrInvalidArgument", err)
	}
	version, err := s.Version(ctx, "unknown")
	if !errors.Is(err, ErrNotFound) || version != 0 {
		t.Fatalf("Version(unknown) = (%d, %v), want (0, ErrNotFound)", version, err)
	}
	if state := PolicyStateOf(Policy{}, err); state != PolicyStateUnknown {
		t.Fatalf("Version(unknown) state = %v, want UNKNOWN", state)
	}
}

func TestReadOnlyViewReadsTheSameAuthoritativeState(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Apply(ctx, baseChange()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var reader Reader = s.ReadOnly()
	p, err := reader.Get(ctx, "c1")
	if err != nil {
		t.Fatalf("read-only Get: %v", err)
	}
	if p.PolicyVersion != 1 {
		t.Fatalf("read-only version = %d, want 1", p.PolicyVersion)
	}
	version, err := reader.Version(ctx, "c1")
	if err != nil || version != 1 {
		t.Fatalf("read-only Version = (%d, %v), want (1, nil)", version, err)
	}
}
