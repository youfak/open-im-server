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

// Package lifecycle holds the server side of message deletion evidence
// (AGENTS.md sections 18 to 21 and 39, task T5.4).
//
// A tombstone exists so that a deleted message cannot be resurrected from an
// old snapshot, an old push, an old cache or a restored backup. The rules the
// implementations must enforce are stated on the interface methods below; they
// are not advisory. Both implementations in this package (Mongo and in-memory)
// must behave identically, because the tests assert the rules against the
// in-memory one and deployments run the other.
//
// A tombstone never carries the original body or an attachment secret. It is
// append-only: a tombstone is never rewritten and never un-deleted.
//
// Scope of this slice (T5.4 slice A): the rules, the authoritative model and a
// tested in-memory reference implementation. The production store is NOT
// implemented yet, and nothing in the server records a tombstone today: the
// existing deletion paths are unchanged. Wiring also needs an operation
// identifier and an authorization check that the current request does not
// carry, so no caller may treat this package as an active deletion ledger.
package lifecycle

import (
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Errors returned by every implementation. Callers must distinguish them:
// collapsing ErrOperationConflict into a duplicate would let a request with
// different parameters be applied twice under one operation identifier.
var (
	// ErrInvalidArgument means a required field is missing or malformed.
	ErrInvalidArgument = errors.New("lifecycle: invalid argument")
	// ErrBatchTooLarge means the request carries more targets than one
	// operation may carry.
	ErrBatchTooLarge = errors.New("lifecycle: batch too large")
	// ErrScopeNotAllowed means the deletion scope is unspecified or unknown.
	ErrScopeNotAllowed = errors.New("lifecycle: scope not allowed")
	// ErrOperationConflict means the operation identifier was already used with
	// different parameters. The request must be refused rather than applied.
	ErrOperationConflict = errors.New("lifecycle: operation identifier reused with different parameters")
	// ErrUnreadableRecord means a stored record cannot be interpreted. The
	// caller must refuse instead of treating the message as visible.
	ErrUnreadableRecord = errors.New("lifecycle: stored record cannot be interpreted")
)

// MaxSeqsPerOperation bounds one deletion operation. The protocol does not
// carry the bound; the server enforces it and reports BATCH_TOO_LARGE.
const MaxSeqsPerOperation = 1000

// MaxPageLimit bounds one tombstone page.
const MaxPageLimit = 500

// Scope mirrors openim.lifecycle.DeleteScope. The numeric values are the
// protocol enum values and must not be renumbered.
type Scope int32

const (
	ScopeUnspecified Scope = 0
	// ScopeForMe must be isolated to one account and must never remove the
	// other party's visibility.
	ScopeForMe Scope = 1
	// ScopeForEveryone applies to the whole target conversation, and only when
	// the request is authorized.
	ScopeForEveryone Scope = 2
)

// Reason mirrors openim.lifecycle.DeleteReason. The numeric values are the
// protocol enum values and must not be renumbered.
type Reason int32

const (
	ReasonUnspecified    Reason = 0
	ReasonUserDeleted    Reason = 1
	ReasonExpired        Reason = 2
	ReasonRevoked        Reason = 3
	ReasonCleared        Reason = 4
	ReasonAccountDeleted Reason = 5
	ReasonMigration      Reason = 6
)

// knownReasons bounds the accepted reasons. An unknown value must be refused
// rather than stored, because a caller cannot interpret it.
var knownReasons = map[Reason]bool{
	ReasonUserDeleted:    true,
	ReasonExpired:        true,
	ReasonRevoked:        true,
	ReasonCleared:        true,
	ReasonAccountDeleted: true,
	ReasonMigration:      true,
}

// Tombstone is the minimal deletion record.
//
// It must never contain the original body or an attachment secret. Adding a
// field that carries content is a security regression; tombstone_test.go
// guards the field names.
type Tombstone struct {
	ConversationID string
	Seq            int64
	ServerMsgID    string
	Scope          Scope
	// VisibleTo is empty only for ScopeForEveryone. For ScopeForMe it holds
	// exactly the account the deletion is isolated to.
	VisibleTo []string
	Reason    Reason
	// DeleteVersion is monotonic and never reused.
	DeleteVersion int64
	// DeletedAt is server time in unix milliseconds.
	DeletedAt int64
}

// Hides reports whether this tombstone removes the message from userID's view.
//
// An unknown scope hides for everyone: a record that cannot be interpreted
// must never be read as "still visible".
func (t Tombstone) Hides(userID string) bool {
	switch t.Scope {
	case ScopeForEveryone:
		return true
	case ScopeForMe:
		for _, v := range t.VisibleTo {
			if v == userID {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// HidesEveryone reports whether this record removes the message from every
// account's view. A private deletion never does; an unknown scope does,
// because a record that cannot be interpreted must never be read as
// "still visible".
func (t Tombstone) HidesEveryone() bool {
	return t.Scope != ScopeForMe
}

// SeqRange is one inclusive sequence range. It exists because clearing a
// history must not create one tombstone per message: a conversation with a
// million messages would otherwise write a million records for one
// authorized operation (maintainer decision 2026-12-31, ADR 0021).
type SeqRange struct {
	// From is the first hidden sequence and is inclusive. It must be positive.
	From int64
	// Through is the last hidden sequence and is inclusive. It must never be
	// smaller than From. It is resolved by the server from its own sequence
	// counter and is never taken from a client.
	Through int64
}

// RangeTombstone hides a whole sequence range.
//
// It carries no message body and no attachment secret, exactly like
// Tombstone; the field names of both are guarded by tombstone_test.go.
type RangeTombstone struct {
	ConversationID string
	From           int64
	Through        int64
	Scope          Scope
	// VisibleTo is empty only for ScopeForEveryone. For ScopeForMe it holds
	// exactly the account the deletion is isolated to.
	VisibleTo []string
	Reason    Reason
	// DeleteVersion is monotonic and never reused.
	DeleteVersion int64
	// DeletedAt is server time in unix milliseconds.
	DeletedAt int64
}

// Hides reports whether this range removes seq from userID's view.
//
// A sequence outside the range is never hidden by this record. Inside the
// range an unknown scope hides for everyone: a record that cannot be
// interpreted must never be read as "still visible".
func (r RangeTombstone) Hides(seq int64, userID string) bool {
	if seq < r.From || seq > r.Through {
		return false
	}
	return r.HidesUser(userID)
}

// HidesUser reports whether this record removes anything from userID's
// view, whatever the sequence. An unknown scope hides for everyone.
func (r RangeTombstone) HidesUser(userID string) bool {
	switch r.Scope {
	case ScopeForEveryone:
		return true
	case ScopeForMe:
		for _, v := range r.VisibleTo {
			if v == userID {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// HidesEveryone reports whether this record removes its range from every
// account's view. A private clear never does; an unknown scope does.
func (r RangeTombstone) HidesEveryone() bool {
	return r.Scope != ScopeForMe
}

// Valid reports whether this record can be interpreted at all. An
// implementation must refuse to answer instead of guessing when it cannot,
// because guessing "visible" would resurrect a deleted message.
func (r RangeTombstone) Valid() bool {
	return r.ConversationID != "" && r.From > 0 && r.Through >= r.From
}

// Operation is one authorized deletion request.
//
// The caller is responsible for authorization; this package only refuses
// malformed requests and records what it is told. OperationID is the
// idempotency key and must come from server authoritative fields.
type Operation struct {
	OperationID    string
	ConversationID string
	ActorUserID    string
	// Seqs enumerates the deleted sequences. Exactly one of Seqs and Range
	// must be set.
	Seqs []int64
	// Range hides a whole sequence range instead of enumerated sequences. It
	// is how a history clear is recorded.
	Range  *SeqRange
	Scope  Scope
	Reason Reason
	// NowMs is server time in unix milliseconds.
	NowMs int64
}

// fingerprint is the canonical form used to detect an operation identifier
// that is reused with different parameters. The sequence order must not
// change the fingerprint, so the sequences are sorted.
func (op Operation) fingerprint() string {
	seqs := make([]int64, len(op.Seqs))
	copy(seqs, op.Seqs)
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	parts := make([]string, 0, len(seqs))
	for _, s := range seqs {
		parts = append(parts, strconv.FormatInt(s, 10))
	}
	targets := "seqs:" + strings.Join(parts, ",")
	if op.Range != nil {
		targets = "range:" + strconv.FormatInt(op.Range.From, 10) + "-" + strconv.FormatInt(op.Range.Through, 10)
	}
	return strings.Join([]string{
		op.OperationID,
		op.ConversationID,
		op.ActorUserID,
		strconv.Itoa(int(op.Scope)),
		strconv.Itoa(int(op.Reason)),
		targets,
	}, "|")
}

// Validate refuses a malformed operation. It is called by every
// implementation before anything is written.
func (op Operation) Validate() error {
	if op.OperationID == "" || op.ConversationID == "" || op.ActorUserID == "" {
		return ErrInvalidArgument
	}
	if op.NowMs <= 0 {
		return ErrInvalidArgument
	}
	if op.Range != nil {
		// A range and an enumerated list are two different requests; carrying
		// both would leave it unclear which one the operation record describes.
		if len(op.Seqs) > 0 {
			return ErrInvalidArgument
		}
		if op.Range.From <= 0 || op.Range.Through < op.Range.From {
			return ErrInvalidArgument
		}
	} else {
		if len(op.Seqs) == 0 {
			return ErrInvalidArgument
		}
		if len(op.Seqs) > MaxSeqsPerOperation {
			return ErrBatchTooLarge
		}
		seen := make(map[int64]struct{}, len(op.Seqs))
		for _, seq := range op.Seqs {
			if seq <= 0 {
				return ErrInvalidArgument
			}
			if _, dup := seen[seq]; dup {
				return ErrInvalidArgument
			}
			seen[seq] = struct{}{}
		}
	}
	if op.Scope != ScopeForMe && op.Scope != ScopeForEveryone {
		return ErrScopeNotAllowed
	}
	if !knownReasons[op.Reason] {
		return ErrInvalidArgument
	}
	return nil
}

// tombstonesFor builds the records of one operation. ScopeForMe is isolated to
// the actor and never carries an empty VisibleTo, because an empty VisibleTo
// means "the whole conversation".
func (op Operation) tombstonesFor(version int64) []Tombstone {
	out := make([]Tombstone, 0, len(op.Seqs))
	for _, seq := range op.Seqs {
		t := Tombstone{
			ConversationID: op.ConversationID,
			Seq:            seq,
			Scope:          op.Scope,
			Reason:         op.Reason,
			DeleteVersion:  version,
			DeletedAt:      op.NowMs,
		}
		if op.Scope == ScopeForMe {
			t.VisibleTo = []string{op.ActorUserID}
		}
		out = append(out, t)
	}
	return out
}

// rangesFor builds the range record of one operation, or nothing when the
// operation enumerates sequences. ScopeForMe is isolated to the actor and
// never carries an empty VisibleTo, because an empty VisibleTo means "the
// whole conversation".
func (op Operation) rangesFor(version int64) []RangeTombstone {
	if op.Range == nil {
		return nil
	}
	r := RangeTombstone{
		ConversationID: op.ConversationID,
		From:           op.Range.From,
		Through:        op.Range.Through,
		Scope:          op.Scope,
		Reason:         op.Reason,
		DeleteVersion:  version,
		DeletedAt:      op.NowMs,
	}
	if op.Scope == ScopeForMe {
		r.VisibleTo = []string{op.ActorUserID}
	}
	return []RangeTombstone{r}
}

// Result is what one operation produced.
type Result struct {
	// DeleteVersion is the version assigned to this operation. Every tombstone
	// of the operation shares it, so a device applies a version atomically.
	DeleteVersion int64
	Tombstones    []Tombstone
	// Ranges holds the range records of the same operation. A caller must
	// apply them together with the tombstones of that version.
	Ranges []RangeTombstone
	// Duplicate is true when the operation identifier was replayed with
	// identical parameters. Nothing new was written.
	Duplicate bool
}

// Page is one page of the tombstone stream.
type Page struct {
	Tombstones []Tombstone
	// Ranges holds the range records of the same versions. A caller must apply
	// them together with the tombstones of their version.
	Ranges []RangeTombstone
	// DeleteVersion is the newest version in this page, or the requested
	// cursor when the page is empty.
	DeleteVersion int64
	HasMore       bool
	// NextSince is the cursor a caller passes to continue. A page never splits
	// one version, so continuing never replays a partially applied version.
	NextSince int64
	// NeedsFullSnapshot is true when the cursor fell behind the retention
	// window. The caller must then take a full trusted snapshot and re-check
	// permissions instead of replaying an old cursor.
	NeedsFullSnapshot bool
}
