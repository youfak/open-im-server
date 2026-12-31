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

// Package acceptance is the persistent acceptance ledger of the native E2EE
// server module (ADR 0032, DEC-36).
//
// It answers one question exactly once per business request: was this message
// already accepted, and if so, when, and with which server message ID. The
// answer must survive a lost response, a client retry, a message queue redelivery
// and a process crash, because a message that was accepted once must never be
// accepted a second time and must never come back after it was deleted or
// expired.
//
// The ledger stores no message body and no ciphertext copy: it stores the
// business key, a digest of the ciphertext envelope, the authoritative
// acceptance time, the server message ID and a keyed marker (ADR 0032
// section 10.1). Both implementations in this package (in-memory and Mongo)
// must behave identically, because the rule tests run against the in-memory one
// and deployments run the other.
package acceptance

import (
	"context"
	"errors"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrConflict into ErrNotFound would let a different envelope look
// like a first acceptance.
var (
	// ErrNotFound means no record exists for the business key.
	ErrNotFound = errors.New("acceptance: record not found")
	// ErrInvalidRequest means the request itself is malformed. Nothing was
	// written.
	ErrInvalidRequest = errors.New("acceptance: invalid request")
	// ErrConflict means a record with the same business key exists and carries
	// a different envelope digest. The stored record is never overwritten.
	ErrConflict = errors.New("acceptance: same business key with a different envelope")
	// ErrNotReacceptable means the record was compacted into its minimal
	// marker. The request can never be accepted again, and the original
	// acceptance time is no longer available.
	ErrNotReacceptable = errors.New("acceptance: the record was compacted and can never be accepted again")
	// ErrKeyUnavailable means a marker key version recorded in the ledger cannot
	// be resolved by this process. The operation fails closed: accepting without
	// it could accept a message that was already accepted under that version.
	ErrKeyUnavailable = errors.New("acceptance: a recorded marker key version cannot be resolved")
	// ErrInvalidMarkerKey means the marker key material is unusable.
	ErrInvalidMarkerKey = errors.New("acceptance: invalid marker key material")
	// ErrRandomSource means the system random source failed, so a unique server
	// message ID could not be generated. Nothing was accepted.
	ErrRandomSource = errors.New("acceptance: the system random source is unavailable")
	// ErrConcurrency means a concurrent write could not be resolved. The caller
	// may retry the same request; nothing was accepted twice.
	ErrConcurrency = errors.New("acceptance: concurrent write could not be resolved")
)

// Key is the business key of one acceptance (ADR 0032 section 5, Q2).
//
// It has exactly four components and nothing else. A device ID, a platform ID,
// a session ID, an operation ID, a send time, an acceptance time, a server
// message ID or a message queue offset must never become part of it: two
// retries of the same message from the same account must produce the same key,
// and a message that is resent on purpose must produce a new one.
//
// TenantID is trusted server state, never a value the client may choose. It is
// empty in a single tenant deployment.
type Key struct {
	TenantID       string
	SendID         string
	ConversationID string
	ClientMsgID    string
}

// State is the retention phase of a record (ADR 0032 section 5, Q1).
type State string

const (
	// StateAccepted is the full record of a message that was accepted and is
	// not known to have reached a terminal state yet. It is never compacted:
	// its full data is what a retry and a recovery scan need.
	StateAccepted State = "ACCEPTED"
	// StateTerminal is the full record of a message that reached its terminal
	// state. It is kept for the configured terminal retention window and is the
	// only state that may be compacted.
	StateTerminal State = "TERMINAL"
	// StateCompacted is the minimal idempotency marker. It keeps the keyed
	// marker and its key version and nothing else, and it has no expiry.
	StateCompacted State = "COMPACTED"
)

// Record is one ledger record.
//
// A compacted record carries only State, CompactedAt, Marker, MarkerKeyVersion
// and MarkerEncoding: Key, AcceptedTime, ServerMsgID, EnvelopeDigest and
// TerminalAt are cleared, because a compacted record must not keep telling the
// server who sent what to whom.
type Record struct {
	Key Key

	// AcceptedTime is the authoritative acceptance time in milliseconds, set by
	// the server at the first acceptance and never changed afterwards. It is not
	// a persistence time, not a queue consumption time and not a retry time.
	AcceptedTime int64
	// ServerMsgID is generated once, at the first acceptance, and is stable for
	// every retry and every redelivery of that message.
	ServerMsgID string
	// EnvelopeDigest is the hex SHA-256 digest of the ciphertext envelope. It is
	// a digest of ciphertext, never of plaintext: comparing it must not require
	// the server to decrypt anything and must not require the client to upload a
	// plaintext digest.
	EnvelopeDigest string

	State       State
	TerminalAt  int64
	CompactedAt int64

	// Marker is the keyed digest of the business key, established at the first
	// acceptance and stable for the life of the record.
	Marker string
	// MarkerKeyVersion is the marker key version the marker was computed with.
	MarkerKeyVersion int
	// MarkerEncoding is the version of the canonical marker input encoding.
	MarkerEncoding int

	CreatedAt int64
}

// AcceptRequest is one acceptance attempt.
type AcceptRequest struct {
	Key Key
	// EnvelopeDigest is the hex SHA-256 digest of the ciphertext envelope the
	// caller is about to deliver. It must be 64 hexadecimal characters.
	EnvelopeDigest string
	// NowMs is the authoritative server time in milliseconds. The caller must
	// pass the server clock, never a client supplied time.
	NowMs int64
}

// AcceptResult is the outcome of an acceptance attempt.
type AcceptResult struct {
	Record *Record
	// Created is true only for the acceptance that created the record. Every
	// later attempt of the same request returns false together with the record
	// of the first acceptance.
	Created bool
}

// MarkerKey is one marker key version.
type MarkerKey struct {
	Version int
	// Key is the HMAC key. It must be at least 32 bytes.
	Key []byte
}

// KeyRing supplies the marker key material of this process.
//
// It must be able to resolve every version the ledger has ever recorded. A
// version it cannot resolve must be reported as unavailable, never skipped:
// skipping it would let a retry of an already accepted message be accepted
// again.
type KeyRing interface {
	// Current returns the version new records are written with.
	Current() (MarkerKey, error)
	// Key returns the material of one version, and false when this process
	// cannot resolve it.
	Key(version int) (MarkerKey, bool)
}

// Ledger is the acceptance ledger.
//
// The rules below are not advisory: both implementations must enforce them,
// and the contract tests assert exactly them.
type Ledger interface {
	// Accept records the first acceptance of a business key, or returns the
	// record of the acceptance that already happened.
	//
	//   - The first acceptance returns Created true and fixes AcceptedTime and
	//     ServerMsgID.
	//   - A retry of the same request returns Created false and the record of
	//     the first acceptance, with the same AcceptedTime and the same
	//     ServerMsgID, whatever the time of the retry.
	//   - A request with the same business key and a different envelope digest
	//     is refused with ErrConflict. The stored record is never overwritten
	//     and the request never looks like a success.
	//   - A request whose record was compacted is refused with
	//     ErrNotReacceptable. A compacted record can never be accepted again.
	//   - A malformed request is refused with ErrInvalidRequest and writes
	//     nothing.
	//   - When a recorded marker key version cannot be resolved, or the marker
	//     key material is unusable, the call fails closed and writes nothing.
	//   - Two concurrent attempts of the same request produce exactly one
	//     record: one caller gets Created true, the others get the same record.
	Accept(ctx context.Context, req AcceptRequest) (*AcceptResult, error)

	// Get returns the record of a business key, or ErrNotFound. A compacted
	// record is returned with its marker and nothing else. It fails closed like
	// Accept when a recorded marker key version cannot be resolved.
	Get(ctx context.Context, key Key) (*Record, error)

	// MarkTerminal moves a record from ACCEPTED to TERMINAL and fixes
	// TerminalAt.
	//
	//   - It is idempotent: a second call returns nil and keeps the first
	//     TerminalAt.
	//   - It never moves a record back to ACCEPTED and never changes a
	//     compacted record.
	//   - A missing record is ErrNotFound.
	MarkTerminal(ctx context.Context, key Key, nowMs int64) error

	// CompactEligible replaces up to limit terminal records whose TerminalAt is
	// at or before nowMs-minAgeMs with their minimal marker, and returns how
	// many it compacted.
	//
	//   - A record that is not TERMINAL is never compacted, whatever its age.
	//   - A record younger than minAgeMs is never compacted, so a retry that is
	//     already in flight can never race a compaction of a fresh record.
	//   - Compaction is in place and keeps the marker, the marker key version
	//     and the marker encoding; it removes the business key, the acceptance
	//     time, the server message ID, the envelope digest and the timestamps.
	//   - It never deletes a record: the marker is what stops a deleted or
	//     expired message from coming back.
	//   - Eligible records are taken oldest first, and ties are broken by the
	//     marker, so the result does not depend on storage order.
	//   - limit must be positive and minAgeMs must not be negative.
	CompactEligible(ctx context.Context, nowMs, minAgeMs int64, limit int) (int, error)

	// KeyVersions returns every marker key version the ledger has recorded,
	// oldest first.
	KeyVersions(ctx context.Context) ([]int, error)

	// Close releases the resources of the ledger.
	Close(ctx context.Context) error
}
