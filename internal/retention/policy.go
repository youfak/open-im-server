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
// no policy, which means no message can receive a deadline.
package retention

import (
	"errors"
	"strconv"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrVersionConflict into a success would let two writers both
// believe they own the effective boundary of a conversation.
var (
	// ErrInvalidArgument means a required field is missing or malformed.
	ErrInvalidArgument = errors.New("retention: invalid argument")
	// ErrNotFound means the conversation has no policy record at all.
	ErrNotFound = errors.New("retention: policy not found")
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
	ErrUnreadableRecord = errors.New("retention: stored record cannot be interpreted")
	// ErrBoundaryMovedBackwards means a change would apply to sequences that
	// an earlier version already governs, which would rewrite history.
	ErrBoundaryMovedBackwards = errors.New("retention: effective boundary moved backwards")
	// ErrNotConfigured means no authoritative reader was provided.
	ErrNotConfigured = errors.New("retention: policy reader is not configured")
	// ErrTaskConflict means a task identifier was reused with different fields.
	ErrTaskConflict = errors.New("retention: task identifier reused with different fields")
)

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
