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

// Package retention holds the authoritative conversation level auto-delete
// policy of the conversation domain, the restricted read-only view the message
// service may use, the server computed message expiry record and the
// rebuildable expiry task index (DEC-19, ADR 0021 section 22).
//
// The rules below are not advisory:
//
//   - the conversation domain owns policy creation and modification, the
//     identity and group role checks, the policy version, the effective
//     boundary and the policy change event;
//   - the message service may only READ a policy, through the restricted
//     read-only Reader; it must never modify a conversation policy;
//   - a policy version is monotonic, never reused, and the content of one
//     version never changes, so a cache entry whose version still matches the
//     authoritative version carries the authoritative content;
//   - a cache is never the only basis of a deletion: every resolution probes
//     the authoritative version first, and an unreadable or inconsistent
//     answer fails closed instead of guessing;
//   - the authoritative policy state is tri-state (DEC-23, ADR 0026):
//     ENABLED when an interpretable policy explicitly enables automatic
//     deletion, DISABLED when an interpretable policy explicitly disables it,
//     and UNKNOWN when the authoritative policy cannot be confirmed. A missing
//     record (ErrNotFound), a database failure (ErrStoreFailure) and data
//     corruption (ErrUnreadableRecord) are all UNKNOWN, never DISABLED, and
//     they stay distinguishable so they can be monitored and recovered;
//   - the expiry deadline of a message is computed by the server from the
//     policy and the server acceptance time; a client can never supply it;
//   - the expiry task index is managed by the message service and is
//     rebuildable from the authoritative message expiry records.
//
// Scope of this slice (P0-4 slice 2b-1): the rules, the authoritative model,
// the in-memory reference implementations the rules are asserted against, and
// the production Mongo persistence of the policy, of the authoritative
// message expiry records and of the rebuildable expiry task index. The
// message expiry record store has no in-memory reference implementation: its
// rules are asserted directly, and its Mongo implementation is only exercised
// when a real instance is configured. Nothing is wired: no conversation RPC
// creates or modifies a policy, no persistence path records a deadline, no
// scheduler runs, no read path filters by deadline and no audit persistence
// exists, so no caller may treat this package as an active expiry mechanism.
// Because no production writer of a policy exists yet, every conversation has
// no policy. Under DEC-23 that is the UNKNOWN state, not DISABLED: no caller
// may treat it as "automatic deletion is off" or as "the message is kept
// forever", and no message can receive a deadline until a policy is
// confirmed.
package retention

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrVersionConflict into a success would let two writers both
// believe they own the effective boundary of a conversation.
var (
	// ErrInvalidArgument means a required field is missing or malformed.
	ErrInvalidArgument = errors.New("retention: invalid argument")
	// ErrNotFound means the conversation has no policy record at all or, for
	// Governing, that no stored version governs the sequence. Under DEC-23 it
	// is not DISABLED: a missing record is UNKNOWN and must never be read as
	// "automatic deletion is off" or "the message is kept forever". It stays
	// distinguishable from ErrStoreFailure and ErrUnreadableRecord.
	ErrNotFound = errors.New("retention: policy not found")
	// ErrStoreFailure means the policy store could not be queried or written:
	// a database failure, not an absent record and not an uninterpretable one.
	// Under DEC-23 it is UNKNOWN, distinguishable from ErrNotFound and
	// ErrUnreadableRecord for monitoring and recovery.
	ErrStoreFailure = errors.New("retention: policy store unavailable")
	// ErrVersionConflict means the caller did not read the current version, so
	// its change must be refused instead of applied on top of a newer one.
	ErrVersionConflict = errors.New("retention: policy version conflict")
	// ErrModeNotEnabled means the requested expiry mode is reserved: it may be
	// modelled and carried in the protocol, but it must not compute a deadline
	// before its semantics and its security acceptance are complete.
	ErrModeNotEnabled = errors.New("retention: expiry mode is reserved and not enabled")
	// ErrUnreadableRecord means a stored record cannot be interpreted, or two
	// authoritative answers disagree. The caller must refuse instead of
	// guessing, because guessing would delete a message that is still due.
	// Under DEC-23 it is the data corruption case of UNKNOWN.
	ErrUnreadableRecord = errors.New("retention: stored record cannot be interpreted")
	// ErrPolicyUnknown means an operation was asked to act on an UNKNOWN policy
	// state. DEC-23 forbids guessing: UNKNOWN is refused and is never treated
	// as DISABLED and never silently skipped.
	ErrPolicyUnknown = errors.New("retention: policy state is unknown")
	// ErrBoundaryMovedBackwards means a change would apply to sequences that
	// an earlier version already governs, which would rewrite history.
	ErrBoundaryMovedBackwards = errors.New("retention: effective boundary moved backwards")
	// ErrNotConfigured means no authoritative reader was provided.
	ErrNotConfigured = errors.New("retention: policy reader is not configured")
	// ErrTaskConflict means a task identifier was reused with different fields.
	ErrTaskConflict = errors.New("retention: task identifier reused with different fields")
)

// PolicyState is the authoritative retention policy state of one conversation
// (DEC-23, ADR 0026). It is independent of Mode: Mode describes how an enabled
// policy computes a deadline, while PolicyState describes whether the
// authoritative policy is confirmed enabled, confirmed disabled, or cannot be
// determined. ErrNotFound must never be read as PolicyStateDisabled.
type PolicyState int

const (
	// PolicyStateUnknown is the zero value: the authoritative policy cannot be
	// confirmed. A missing record, a database failure and data corruption all
	// map here, and DEC-23 requires refusing delivery instead of guessing or
	// defaulting to permanent storage.
	PolicyStateUnknown PolicyState = iota
	// PolicyStateEnabled means an interpretable authoritative policy explicitly
	// enables automatic deletion.
	PolicyStateEnabled
	// PolicyStateDisabled means an interpretable authoritative policy explicitly
	// disables automatic deletion.
	PolicyStateDisabled
)

// String returns the stable name of the state. An undefined value reports
// UNKNOWN so an unexpected value can never be mistaken for a confirmed one.
func (s PolicyState) String() string {
	switch s {
	case PolicyStateEnabled:
		return "ENABLED"
	case PolicyStateDisabled:
		return "DISABLED"
	default:
		return "UNKNOWN"
	}
}

// PolicyFailure classifies why a policy read could not confirm a policy.
// Every non-None value maps to PolicyStateUnknown; the values stay
// distinguishable so missing records, database failures and data corruption
// can be monitored and recovered separately (DEC-23 requirement 5).
type PolicyFailure int

const (
	// PolicyFailureNone means the policy was confirmed.
	PolicyFailureNone PolicyFailure = iota
	// PolicyFailureMissing means no policy or no governing version exists
	// (ErrNotFound).
	PolicyFailureMissing
	// PolicyFailureDatabase means the store could not be queried or written
	// (ErrStoreFailure).
	PolicyFailureDatabase
	// PolicyFailureCorruption means a stored record cannot be interpreted or two
	// authoritative answers disagree (ErrUnreadableRecord).
	PolicyFailureCorruption
	// PolicyFailureOther means the read failed for another reason, such as a
	// malformed argument or an unconfigured reader.
	PolicyFailureOther
)

// PolicyFailureOf classifies an error returned by a policy read.
func PolicyFailureOf(err error) PolicyFailure {
	switch {
	case err == nil:
		return PolicyFailureNone
	case errors.Is(err, ErrNotFound):
		return PolicyFailureMissing
	case errors.Is(err, ErrStoreFailure):
		return PolicyFailureDatabase
	case errors.Is(err, ErrUnreadableRecord):
		return PolicyFailureCorruption
	default:
		return PolicyFailureOther
	}
}

// ClassifyPolicy turns the result of a policy read into the DEC-23 tri-state
// and the failure classification. A nil error only confirms a policy that can
// be interpreted; anything else is UNKNOWN and never DISABLED.
func ClassifyPolicy(p Policy, err error) (PolicyState, PolicyFailure) {
	if err != nil {
		return PolicyStateUnknown, PolicyFailureOf(err)
	}
	if p.Validate() != nil {
		// A record that cannot be interpreted is data corruption, never a
		// confirmed policy.
		return PolicyStateUnknown, PolicyFailureCorruption
	}
	if p.Enabled {
		return PolicyStateEnabled, PolicyFailureNone
	}
	return PolicyStateDisabled, PolicyFailureNone
}

// PolicyStateOf reports the DEC-23 tri-state of a policy read result.
func PolicyStateOf(p Policy, err error) PolicyState {
	state, _ := ClassifyPolicy(p, err)
	return state
}

// wrapStoreFailure marks a store error as a database failure while keeping
// the underlying cause inspectable with errors.Is.
func wrapStoreFailure(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrStoreFailure, err)
}

// wrapUnreadableRecord marks a stored record that cannot be interpreted as
// data corruption while keeping the underlying cause inspectable.
func wrapUnreadableRecord(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrUnreadableRecord, err)
}

// MaxTTLSeconds bounds a retention window so a deadline can never overflow a
// 64 bit millisecond timestamp. It is ten years.
const MaxTTLSeconds int64 = 10 * 365 * 24 * 3600

// Mode is the expiry mode of a policy. The numeric values of ModeAfterSend and
// ModeAfterRead mirror openim.lifecycle.ExpirationBasis and must not be
// renumbered. ModeViewOnce has no protocol value yet and must not be mapped
// to one before the protocol defines it.
type Mode int32

const (
	// ModeUnspecified is the zero value and must always be refused.
	ModeUnspecified Mode = 0
	// ModeAfterSend starts the retention window when the server accepts the
	// message. It is the only mode enabled today.
	ModeAfterSend Mode = 1
	// ModeAfterRead is reserved: the read event semantics are not accepted yet.
	ModeAfterRead Mode = 2
	// ModeViewOnce is reserved: the one time view semantics are not accepted yet.
	ModeViewOnce Mode = 3
)

// Known reports whether the value is one of the defined modes.
func (m Mode) Known() bool {
	switch m {
	case ModeAfterSend, ModeAfterRead, ModeViewOnce:
		return true
	default:
		return false
	}
}

// Enabled reports whether the mode may compute a deadline today. Only
// ModeAfterSend is enabled; a reserved mode must be refused rather than
// approximated by another mode.
func (m Mode) Enabled() bool { return m == ModeAfterSend }

// Policy is the authoritative auto-delete policy of one conversation.
//
// It carries no message body, no attachment secret and no key material; the
// field names are guarded by guard_test.go. It is conversation level: one
// record per conversation, never one copy per participant.
type Policy struct {
	ConversationID   string
	ConversationKind lifecycle.ConversationKind
	// Enabled is false when automatic deletion is switched off. Switching it
	// off never restores an already deleted message and never cancels the
	// deadline already recorded on a message: those deadlines live on the
	// message expiry record, not on the policy.
	Enabled bool
	// Mode and TTLSeconds describe how a NEW message accepted at or after
	// EffectiveFromSeq computes its deadline.
	Mode       Mode
	TTLSeconds int64
	// PolicyVersion is monotonic and never reused. The content of one version
	// never changes.
	PolicyVersion int64
	// EffectiveFromSeq is the first sequence this version governs. It is
	// resolved by the server from its own sequence counter and is never taken
	// from a client. Messages below it keep whatever deadline they already
	// carry, or none at all.
	EffectiveFromSeq int64
	// ActorUserID is the account whose authorized change produced this version.
	ActorUserID string
	// UpdatedAtMs is server time in unix milliseconds.
	UpdatedAtMs int64
}

// Validate refuses a policy that cannot be interpreted. A disabled policy
// keeps its version and its boundary but needs no usable mode and no positive
// window; an enabled policy must carry an enabled mode and a positive window.
func (p Policy) Validate() error {
	if p.ConversationID == "" || p.ActorUserID == "" {
		return ErrInvalidArgument
	}
	if p.ConversationKind != lifecycle.ConversationSingle && p.ConversationKind != lifecycle.ConversationGroup {
		return ErrInvalidArgument
	}
	if p.PolicyVersion <= 0 || p.EffectiveFromSeq <= 0 || p.UpdatedAtMs <= 0 {
		return ErrInvalidArgument
	}
	if p.TTLSeconds < 0 || p.TTLSeconds > MaxTTLSeconds {
		return ErrInvalidArgument
	}
	if !p.Enabled {
		// A disabled policy computes nothing, but a mode that cannot be
		// interpreted is still a record nobody can read back.
		if p.Mode != ModeUnspecified && !p.Mode.Known() {
			return ErrInvalidArgument
		}
		return nil
	}
	if !p.Mode.Known() {
		return ErrInvalidArgument
	}
	if !p.Mode.Enabled() {
		return ErrModeNotEnabled
	}
	if p.TTLSeconds <= 0 {
		return ErrInvalidArgument
	}
	return nil
}

// AppliesTo reports whether this version governs the given sequence. A
// sequence below the effective boundary keeps the deadline it already has.
func (p Policy) AppliesTo(seq int64) bool {
	return seq > 0 && seq >= p.EffectiveFromSeq
}

// PolicyID returns the opaque identifier of this exact policy record. It is
// derived from the conversation and the version, carries no content and is
// not a secret. The version is a decimal number without an "@", so the last
// field always identifies the version and two different records can never
// produce the same identifier.
func (p Policy) PolicyID() string {
	return p.ConversationID + "@" + strconv.FormatInt(p.PolicyVersion, 10)
}

// Change is one authorized policy modification request of the conversation
// domain. Every field is resolved by the server: ExpectedVersion comes from
// the version the caller read, AuthoritativeMaxSeq from the server sequence
// counter and NowMs from the server clock.
type Change struct {
	ConversationID   string
	ConversationKind lifecycle.ConversationKind
	Enabled          bool
	Mode             Mode
	TTLSeconds       int64
	ActorUserID      string
	// ExpectedVersion is the version the caller read. Zero means no policy
	// exists yet; any other mismatch is refused with ErrVersionConflict.
	ExpectedVersion int64
	// AuthoritativeMaxSeq is the highest sequence of the conversation at the
	// time of the change. The new boundary is AuthoritativeMaxSeq + 1, so a
	// policy only ever governs messages accepted after the change.
	AuthoritativeMaxSeq int64
	// NowMs is server time in unix milliseconds.
	NowMs int64
}

// validate refuses a change that cannot be interpreted. It does not look at
// the stored policy: the store still performs the version comparison.
func (c Change) validate() error {
	if c.ConversationID == "" || c.ActorUserID == "" {
		return ErrInvalidArgument
	}
	if c.ConversationKind != lifecycle.ConversationSingle && c.ConversationKind != lifecycle.ConversationGroup {
		return ErrInvalidArgument
	}
	if c.ExpectedVersion < 0 || c.AuthoritativeMaxSeq < 0 || c.NowMs <= 0 {
		return ErrInvalidArgument
	}
	if c.TTLSeconds < 0 || c.TTLSeconds > MaxTTLSeconds {
		return ErrInvalidArgument
	}
	return nil
}
