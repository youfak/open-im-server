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

// Package revokestate holds the server side of the revocation state record
// (AGENTS.md sections 18 to 21, task T5.14, ADR 0021 section 14).
//
// A revocation record exists so that a revoked message keeps its position in
// the conversation while its state can be synchronised from an authoritative,
// append-only source instead of being inferred from the message document
// alone.
//
// It is NOT a deletion ledger and must never be used as one: the deletion
// ledger in internal/lifecycle removes a message from a view, while a
// revocation keeps the message in place and replaces it with a revocation
// notice. ADR 0021 section 14.1 forbids writing a FOR_EVERYONE deletion
// tombstone for a revocation, so this package has no scope, no VisibleTo and
// no hide method at all: a revocation applies to the whole conversation.
//
// A record never carries the original message body, an attachment secret or
// key material. It is append-only: a record is never rewritten and a
// revocation is never undone.
//
// Scope of this slice (T5.14 slice 8): the rules, the authoritative model and
// a tested in-memory reference implementation. The production store is NOT
// implemented, nothing in the server writes or reads this package today, and
// the protocol carries neither a revocation state record nor a pull method,
// so no caller may treat this package as an active revocation ledger.
package revokestate

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrOperationConflict into a duplicate would let a request with
// different parameters be applied twice under one operation identifier, and
// collapsing ErrAlreadyRevoked into success would let a second actor replace
// the authoritative record of a message.
var (
	// ErrInvalidArgument means a required field is missing or malformed.
	ErrInvalidArgument = errors.New("revokestate: invalid argument")
	// ErrOperationConflict means the operation identifier was already used with
	// different parameters. The request must be refused rather than applied.
	ErrOperationConflict = errors.New("revokestate: operation identifier reused with different parameters")
	// ErrAlreadyRevoked means the message already has a revocation record. The
	// first record stays authoritative and nothing may be written.
	ErrAlreadyRevoked = errors.New("revokestate: message already has a revocation record")
	// ErrUnreadableRecord means a stored record cannot be interpreted, or a
	// message is known to be revoked while its record is no longer retained.
	// The caller must refuse instead of treating the message as not revoked.
	ErrUnreadableRecord = errors.New("revokestate: stored record cannot be interpreted")
)

// MaxPageLimit bounds one revocation page.
const MaxPageLimit = 500

// ActorKind tells a client who revoked a message, so that it can distinguish
// a self revocation, a group management revocation and a system
// management revocation (maintainer decision DEC-16). The numeric values
// must not be renumbered once the protocol carries them.
type ActorKind int32

const (
	ActorUnspecified ActorKind = 0
	// ActorSender is the sender revoking their own message.
	ActorSender ActorKind = 1
	// ActorGroupAdmin is a group owner or group administrator.
	ActorGroupAdmin ActorKind = 2
	// ActorSystemAdmin is an account holding an explicitly granted
	// administrative revocation permission.
	ActorSystemAdmin ActorKind = 3
)

// knownActorKinds bounds the accepted actor kinds. An unknown value must be
// refused rather than stored, because a caller cannot interpret it.
var knownActorKinds = map[ActorKind]bool{
	ActorSender:      true,
	ActorGroupAdmin:  true,
	ActorSystemAdmin: true,
}

// Record is the minimal revocation record.
//
// It must never contain the original body, an attachment secret or key
// material. Adding a field that carries content is a security regression;
// record_fields_test.go guards the field names.
type Record struct {
	ConversationID string
	Seq            int64
	// OperationID is the idempotency key of the operation that produced this
	// record.
	OperationID string
	ActorID     string
	ActorKind   ActorKind
	// Permission is the permission the actor relied on. It is required for an
	// administrative revocation and may be empty for a self revocation.
	Permission string
	// Reason is the operational reason an administrator supplied. It is never
	// message content.
	Reason string
	// Version is monotonic and never reused.
	Version int64
	// RevokedAt is server time in unix milliseconds.
	RevokedAt int64
}

// Valid reports whether this record can be interpreted at all. An
// implementation must refuse to answer instead of guessing when it cannot,
// because guessing "not revoked" would serve the original content again.
func (r Record) Valid() bool {
	return r.ConversationID != "" &&
		r.Seq > 0 &&
		r.OperationID != "" &&
		r.ActorID != "" &&
		knownActorKinds[r.ActorKind] &&
		r.RevokedAt > 0
}

// Operation is one authorized revocation request.
//
// The caller is responsible for authorization; this package only refuses
// malformed requests and records what it is told. OperationID is the
// idempotency key and must come from server authoritative fields.
type Operation struct {
	OperationID    string
	ConversationID string
	// Seq is the single revoked sequence. A revocation targets exactly one
	// message; a batch is not modelled, because the current entry point
	// revokes one message and a batch would need its own authorization rule.
	Seq       int64
	ActorID   string
	ActorKind ActorKind
	// Permission is the permission the actor relied on. An administrative
	// revocation must carry it.
	Permission string
	Reason     string
	// NowMs is server time in unix milliseconds.
	NowMs int64
}

// fingerprint is the canonical form used to detect an operation identifier
// that is reused with different parameters.
func (op Operation) fingerprint() string {
	return strings.Join([]string{
		op.OperationID,
		op.ConversationID,
		strconv.FormatInt(op.Seq, 10),
		op.ActorID,
		strconv.Itoa(int(op.ActorKind)),
		op.Permission,
		op.Reason,
	}, "|")
}

// Validate refuses a malformed operation. It is called by every
// implementation before anything is written.
func (op Operation) Validate() error {
	if op.OperationID == "" || op.ConversationID == "" || op.ActorID == "" {
		return ErrInvalidArgument
	}
	if op.Seq <= 0 {
		return ErrInvalidArgument
	}
	if op.NowMs <= 0 {
		return ErrInvalidArgument
	}
	if !knownActorKinds[op.ActorKind] {
		return ErrInvalidArgument
	}
	// An administrative revocation without the permission it relied on cannot
	// be audited, so it is refused instead of stored.
	if (op.ActorKind == ActorGroupAdmin || op.ActorKind == ActorSystemAdmin) && op.Permission == "" {
		return ErrInvalidArgument
	}
	return nil
}

// recordFor builds the record of one operation.
func (op Operation) recordFor(version int64) Record {
	return Record{
		ConversationID: op.ConversationID,
		Seq:            op.Seq,
		OperationID:    op.OperationID,
		ActorID:        op.ActorID,
		ActorKind:      op.ActorKind,
		Permission:     op.Permission,
		Reason:         op.Reason,
		Version:        version,
		RevokedAt:      op.NowMs,
	}
}

// Result is what one operation produced.
type Result struct {
	// Version is the version assigned to this operation.
	Version int64
	Record  Record
	// Duplicate is true when the operation identifier was replayed with
	// identical parameters. Nothing new was written.
	Duplicate bool
}

// Page is one page of the revocation stream.
type Page struct {
	Records []Record
	// Version is the newest version in this page, or the requested cursor when
	// the page is empty.
	Version int64
	HasMore bool
	// NextSince is the cursor a caller passes to continue.
	NextSince int64
	// NeedsFullSnapshot is true when the cursor fell behind the retention
	// window. The caller must then take a full trusted snapshot and re-check
	// permissions instead of replaying an old cursor.
	NeedsFullSnapshot bool
}

// Store is the authoritative revocation state of the server.
//
// It holds no message body, no attachment secret and no key material. It is
// append-only: an implementation must never rewrite or remove a record
// except through Compact, which only removes records that are already older
// than the retention window and only moves the window forward. An
// implementation must never drop an operation record or a target marker,
// because dropping one would let a replayed operation write a second
// revocation for the same message.
type Store interface {
	// Append records one authorized revocation and returns the version it was
	// assigned.
	//
	// Rules:
	//   - a malformed operation is refused and nothing is written;
	//   - an operation identifier replayed with identical parameters returns
	//     the original result and writes nothing;
	//   - an operation identifier replayed with different parameters is
	//     refused with ErrOperationConflict;
	//   - a message that already has a revocation record is refused with
	//     ErrAlreadyRevoked, and the first record stays authoritative;
	//   - a version is never reused and never decreases.
	Append(ctx context.Context, op Operation) (Result, error)

	// Revoked reports which of the given sequences carry a revocation record.
	//
	// Rules:
	//   - conversationID must be non-empty and every sequence must be
	//     positive; a malformed argument returns ErrInvalidArgument;
	//   - an empty sequence list returns an empty map;
	//   - a stored record that cannot be interpreted, and a message that is
	//     known to be revoked while its record is no longer retained, both
	//     return ErrUnreadableRecord; on any error the caller must not treat
	//     the message as not revoked;
	//   - a record never hides a message: the caller must keep the message in
	//     place and render a revocation notice.
	Revoked(ctx context.Context, conversationID string, seqs []int64) (map[int64]Record, error)

	// List returns the revocation records of one conversation that the caller
	// has not applied yet, oldest first.
	//
	// Rules:
	//   - only the records of the given conversation are returned;
	//   - NeedsFullSnapshot is set when the cursor fell behind the retention
	//     window;
	//   - a stored record of the conversation that cannot be interpreted
	//     returns ErrUnreadableRecord.
	List(ctx context.Context, conversationID string, sinceVersion int64, limit int) (Page, error)

	// CurrentVersion returns the newest allocated version, or zero when nothing
	// was ever recorded.
	CurrentVersion(ctx context.Context) (int64, error)

	// Compact removes records older than keepFromVersion and moves the
	// retention window forward. It never moves the window backwards, never
	// reuses a version, and never drops an operation record or a target
	// marker.
	Compact(ctx context.Context, keepFromVersion int64) (int, error)
}
