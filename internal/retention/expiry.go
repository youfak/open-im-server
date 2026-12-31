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

import "math"

// Outcome reports what RecordExpiry decided. Only OutcomeRecorded means an
// expiry record exists. OutcomePolicyDisabled is a confirmed DISABLED policy;
// OutcomePolicyUnknown is an unconfirmed UNKNOWN policy, which DEC-23 requires
// refusing instead of treating as disabled or silently writing no deadline.
// For every value other than OutcomeRecorded no deadline may be written.
type Outcome int

const (
	// OutcomeUnspecified is the zero value. It is not OutcomeRecorded, so a
	// caller that forgets to check still writes nothing.
	OutcomeUnspecified Outcome = iota
	// OutcomeRecorded means the deadline was computed and must be stored with
	// the message.
	OutcomeRecorded
	// OutcomePolicyDisabled means automatic deletion is switched off for the
	// conversation.
	OutcomePolicyDisabled
	// OutcomeBeforeBoundary means the message was accepted before the effective
	// boundary of the current policy version, so the current version does not
	// govern it.
	OutcomeBeforeBoundary
	// OutcomePolicyUnknown means the authoritative policy state is UNKNOWN, so
	// no deadline may be recorded and the message must not be delivered
	// (DEC-23). It is never OutcomePolicyDisabled.
	OutcomePolicyUnknown
)

// Expiry is the authoritative expiry record of one message.
//
// Its fields are unexported and it can only be produced by RecordExpiry, so a
// client request can never carry a deadline of its own: the server computes
// it from the policy and the server acceptance time. It carries no message
// body, no attachment secret and no key material.
type Expiry struct {
	conversationID string
	seq            int64
	expiresAtMs    int64
	policyID       string
	policyVersion  int64
	mode           Mode
}

// ConversationID reports the conversation of the message.
func (e Expiry) ConversationID() string { return e.conversationID }

// Seq reports the sequence of the message inside its conversation.
func (e Expiry) Seq() int64 { return e.seq }

// ExpiresAtMs reports the authoritative deadline in unix milliseconds.
func (e Expiry) ExpiresAtMs() int64 { return e.expiresAtMs }

// PolicyID reports the opaque identifier of the policy record that produced
// the deadline.
func (e Expiry) PolicyID() string { return e.policyID }

// PolicyVersion reports the policy version that produced the deadline.
func (e Expiry) PolicyVersion() int64 { return e.policyVersion }

// Mode reports the expiry mode that produced the deadline.
func (e Expiry) Mode() Mode { return e.mode }

// Valid reports whether the record can be interpreted at all.
func (e Expiry) Valid() bool {
	return e.conversationID != "" &&
		e.seq > 0 &&
		e.expiresAtMs > 0 &&
		e.policyID != "" &&
		e.policyVersion > 0 &&
		e.mode.Known()
}

// Expired reports whether the authoritative deadline has passed.
//
// An uninterpretable record and an unavailable server clock both report true:
// a read path must never return a message whose visibility cannot be decided.
func (e Expiry) Expired(nowMs int64) bool {
	if !e.Valid() || nowMs <= 0 {
		return true
	}
	return nowMs >= e.expiresAtMs
}

// MustHide reports whether a read path must not return the message. It is the
// read side of the rule that a message past its deadline stays invisible even
// when the scheduler is late.
func (e Expiry) MustHide(nowMs int64) bool { return e.Expired(nowMs) }

// RecordExpiry computes the authoritative deadline of one message from the
// tri-state result of the policy read (DEC-23, ADR 0026).
//
// Rules:
//   - state must be PolicyStateEnabled or PolicyStateDisabled; PolicyStateUnknown
//     and any undefined state are refused with ErrPolicyUnknown and
//     OutcomePolicyUnknown, never treated as a disabled policy and never
//     silently skipped;
//   - state must agree with p.Enabled, otherwise the call is refused;
//   - the policy must be interpretable, otherwise the call fails closed;
//   - seq must be positive and acceptedAtMs must be a positive server time;
//   - a confirmed disabled policy records nothing (OutcomePolicyDisabled);
//   - a message below the effective boundary records nothing
//     (OutcomeBeforeBoundary), because an earlier version, or no version at
//     all, governs it;
//   - a reserved mode is refused instead of approximated;
//   - the deadline is acceptedAtMs + TTLSeconds*1000 and must not overflow.
//
// No parameter of this function is a client supplied deadline: acceptedAtMs is
// the server acceptance time of the message.
func RecordExpiry(state PolicyState, p Policy, seq int64, acceptedAtMs int64) (Expiry, Outcome, error) {
	switch state {
	case PolicyStateEnabled:
		if !p.Enabled {
			return Expiry{}, OutcomeUnspecified, ErrInvalidArgument
		}
	case PolicyStateDisabled:
		if p.Enabled {
			return Expiry{}, OutcomeUnspecified, ErrInvalidArgument
		}
	default:
		// UNKNOWN (and any undefined state) is refused: DEC-23 forbids both
		// treating it as DISABLED and silently skipping the deadline.
		return Expiry{}, OutcomePolicyUnknown, ErrPolicyUnknown
	}
	if err := p.Validate(); err != nil {
		return Expiry{}, OutcomeUnspecified, err
	}
	if seq <= 0 || acceptedAtMs <= 0 {
		return Expiry{}, OutcomeUnspecified, ErrInvalidArgument
	}
	if !p.Enabled {
		return Expiry{}, OutcomePolicyDisabled, nil
	}
	if !p.AppliesTo(seq) {
		return Expiry{}, OutcomeBeforeBoundary, nil
	}
	if !p.Mode.Enabled() {
		return Expiry{}, OutcomeUnspecified, ErrModeNotEnabled
	}
	if p.TTLSeconds > math.MaxInt64/1000 {
		return Expiry{}, OutcomeUnspecified, ErrInvalidArgument
	}
	ttlMs := p.TTLSeconds * 1000
	if acceptedAtMs > math.MaxInt64-ttlMs {
		return Expiry{}, OutcomeUnspecified, ErrInvalidArgument
	}
	return Expiry{
		conversationID: p.ConversationID,
		seq:            seq,
		expiresAtMs:    acceptedAtMs + ttlMs,
		policyID:       p.PolicyID(),
		policyVersion:  p.PolicyVersion,
		mode:           p.Mode,
	}, OutcomeRecorded, nil
}
