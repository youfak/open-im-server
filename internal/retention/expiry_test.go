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
	"errors"
	"math"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

func TestRecordExpiryComputesTheServerDeadline(t *testing.T) {
	p := validPolicy()
	p.EffectiveFromSeq = 5
	e, outcome, err := RecordExpiry(PolicyStateEnabled, p, 5, 1_000_000)
	if err != nil {
		t.Fatalf("RecordExpiry: %v", err)
	}
	if outcome != OutcomeRecorded {
		t.Fatalf("outcome = %d, want OutcomeRecorded", outcome)
	}
	if e.ExpiresAtMs() != 1_000_000+3600*1000 {
		t.Fatalf("deadline = %d, want %d", e.ExpiresAtMs(), 1_000_000+3600*1000)
	}
	if e.ConversationID() != p.ConversationID || e.Seq() != 5 {
		t.Fatalf("record identity = %q/%d", e.ConversationID(), e.Seq())
	}
	if e.PolicyVersion() != p.PolicyVersion || e.PolicyID() != p.PolicyID() {
		t.Fatalf("policy binding = %d/%q", e.PolicyVersion(), e.PolicyID())
	}
	if e.Mode() != ModeAfterSend {
		t.Fatalf("mode = %d, want ModeAfterSend", int32(e.Mode()))
	}
	if !e.Valid() {
		t.Fatal("a recorded expiry must be valid")
	}
}

func TestRecordExpiryRecordsNothingWhenThePolicyDoesNotGovern(t *testing.T) {
	disabled := validPolicy()
	disabled.Enabled = false
	if _, outcome, err := RecordExpiry(PolicyStateDisabled, disabled, 10, 1000); err != nil || outcome != OutcomePolicyDisabled {
		t.Fatalf("disabled policy = (%d, %v), want OutcomePolicyDisabled", outcome, err)
	}

	p := validPolicy()
	p.EffectiveFromSeq = 10
	for _, seq := range []int64{1, 9} {
		if _, outcome, err := RecordExpiry(PolicyStateEnabled, p, seq, 1000); err != nil || outcome != OutcomeBeforeBoundary {
			t.Fatalf("seq %d = (%d, %v), want OutcomeBeforeBoundary", seq, outcome, err)
		}
	}
}

func TestRecordExpiryRefusesWhatItCannotInterpret(t *testing.T) {
	reserved := validPolicy()
	reserved.Mode = ModeViewOnce
	if _, _, err := RecordExpiry(PolicyStateEnabled, reserved, 10, 1000); !errors.Is(err, ErrModeNotEnabled) {
		t.Fatalf("reserved mode = %v, want ErrModeNotEnabled", err)
	}

	broken := validPolicy()
	broken.ConversationID = ""
	if _, _, err := RecordExpiry(PolicyStateEnabled, broken, 10, 1000); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("uninterpretable policy = %v, want ErrInvalidArgument", err)
	}

	p := validPolicy()
	p.EffectiveFromSeq = 1
	if _, _, err := RecordExpiry(PolicyStateEnabled, p, 0, 1000); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("zero seq = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := RecordExpiry(PolicyStateEnabled, p, 1, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("zero acceptance time = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := RecordExpiry(PolicyStateEnabled, p, 1, math.MaxInt64); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("overflowing deadline = %v, want ErrInvalidArgument", err)
	}
}

func TestExpiredAndMustHide(t *testing.T) {
	p := validPolicy()
	p.EffectiveFromSeq = 1
	e, outcome, err := RecordExpiry(PolicyStateEnabled, p, 1, 1000)
	if err != nil || outcome != OutcomeRecorded {
		t.Fatalf("RecordExpiry = (%d, %v)", outcome, err)
	}
	deadline := e.ExpiresAtMs()

	if e.Expired(deadline - 1) {
		t.Fatal("a message before its deadline must not be expired")
	}
	if !e.Expired(deadline) {
		t.Fatal("a message at its deadline must be expired")
	}
	if !e.Expired(deadline + 1) {
		t.Fatal("a message past its deadline must be expired")
	}
	if !e.MustHide(deadline) {
		t.Fatal("a read path must hide a message at its deadline")
	}

	// No usable server clock: the message must not be returned.
	if !e.MustHide(0) {
		t.Fatal("an unavailable server clock must hide the message")
	}

	// A record that cannot be interpreted must never be read as visible.
	var zero Expiry
	if zero.Valid() {
		t.Fatal("the zero record must not be valid")
	}
	if !zero.MustHide(1000) {
		t.Fatal("an uninterpretable record must hide the message")
	}
}

func TestDisabledPolicyStillGovernsNothing(t *testing.T) {
	// Switching automatic deletion off must not change a deadline that a
	// message already carries: the deadline lives on the message record.
	p := validPolicy()
	p.EffectiveFromSeq = 1
	e, outcome, err := RecordExpiry(PolicyStateEnabled, p, 1, 1000)
	if err != nil || outcome != OutcomeRecorded {
		t.Fatalf("RecordExpiry = (%d, %v)", outcome, err)
	}
	off := validPolicy()
	off.Enabled = false
	off.PolicyVersion = 2
	off.EffectiveFromSeq = 2
	if _, outcome, err := RecordExpiry(PolicyStateDisabled, off, 2, 2000); err != nil || outcome != OutcomePolicyDisabled {
		t.Fatalf("disabled policy = (%d, %v), want OutcomePolicyDisabled", outcome, err)
	}
	if e.ExpiresAtMs() != 1000+3600*1000 {
		t.Fatalf("an existing deadline changed to %d", e.ExpiresAtMs())
	}
}

func TestPolicyKindIsNotInvented(t *testing.T) {
	// The policy kind comes from the shared lifecycle enum instead of a second
	// enumeration of conversation kinds.
	p := validPolicy()
	if p.ConversationKind != lifecycle.ConversationSingle {
		t.Fatalf("kind = %d, want lifecycle.ConversationSingle", p.ConversationKind)
	}
}
