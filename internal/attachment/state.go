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

// Package attachment holds the server-side attachment lifecycle rules that sit
// above the persistence layer: the twelve-state machine (T10.3), and later the
// lifecycle manager (T10.5) and the garbage collector (T10.6).
//
// The persistence layer (internal/e2eestore) deliberately does not judge
// whether a transition is legal. This package does, and it is the only place
// that decides it.
package attachment

import (
	"errors"
	"fmt"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// Errors of the state machine. A caller must be able to tell "this transition
// is not allowed" from "the object does not exist" and from "somebody else won
// the race".
var (
	// ErrIllegalTransition means the requested state is not reachable from the
	// current one. It never means "retry with another state".
	ErrIllegalTransition = errors.New("attachment: illegal state transition")
	// ErrUnknownState means the stored state is not one of the twelve reviewed
	// states. An object whose state is unknown must never be transitioned,
	// referenced or reclaimed blindly.
	ErrUnknownState = errors.New("attachment: unknown attachment state")
	// ErrOriginRequired means a deletion was reported as blocked without saying
	// which deletion was blocked. The client projection depends on it.
	ErrOriginRequired = errors.New("attachment: a blocked deletion needs its origin")
	// ErrStorageLifetimeNotEnded means the server storage lifetime of the object
	// has not ended, so it must not be marked EXPIRED yet.
	ErrStorageLifetimeNotEnded = errors.New("attachment: the server storage lifetime has not ended")
	// ErrExhausted means the optimistic write kept losing to a concurrent writer.
	ErrExhausted = errors.New("attachment: the state transition kept losing the version race")
)

// legalTransitions is the complete transition table of the twelve-state
// machine (ADR 0009 section 2.16, docs/protocol/attachment-lifecycle.md
// section 5).
//
// Three entries complete the list of ADR 0009 section 2.16, and each of them is
// strictly more restrictive than the state it leaves:
//
//   - BOUND -> EXPIRED: an object can be bound to a message and still reach the
//     end of its server storage lifetime before it ever became ACTIVE;
//   - PENDING_UPLOAD / UPLOADING / UPLOADED -> DELETE_PENDING: a destruction
//     request that races an upload must revoke access and abort the multipart
//     upload instead of waiting for the upload to finish;
//   - ORPHANED -> BOUND: a forward may legitimately reference an object the
//     orphan scan has not reclaimed yet, and the authoritative reference check
//     before a physical deletion is what decides the race.
//
// There is no transition out of DELETED, and no transition from any state that
// has revoked access back to a state that grants a download.
var legalTransitions = map[e2eestore.AttachmentState][]e2eestore.AttachmentState{
	e2eestore.AttachmentStatePendingUpload: {
		e2eestore.AttachmentStateUploading,
		e2eestore.AttachmentStateOrphaned,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateUploading: {
		e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateOrphaned,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateUploaded: {
		e2eestore.AttachmentStateBound,
		e2eestore.AttachmentStateOrphaned,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateBound: {
		e2eestore.AttachmentStateActive,
		e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateActive: {
		e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateExpired: {
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateOrphaned: {
		e2eestore.AttachmentStateBound,
		e2eestore.AttachmentStateDeletePending,
	},
	e2eestore.AttachmentStateDeletePending: {
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateRetentionBlocked,
	},
	e2eestore.AttachmentStateDeleting: {
		e2eestore.AttachmentStateDeleted,
		e2eestore.AttachmentStateDeleteFailed,
		e2eestore.AttachmentStateRetentionBlocked,
	},
	e2eestore.AttachmentStateDeleteFailed: {
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateRetentionBlocked,
	},
	e2eestore.AttachmentStateRetentionBlocked: {
		e2eestore.AttachmentStateDeleting,
	},
	e2eestore.AttachmentStateDeleted: nil,
}

// allStates is the reviewed state set, in declaration order.
var allStates = []e2eestore.AttachmentState{
	e2eestore.AttachmentStatePendingUpload,
	e2eestore.AttachmentStateUploading,
	e2eestore.AttachmentStateUploaded,
	e2eestore.AttachmentStateBound,
	e2eestore.AttachmentStateActive,
	e2eestore.AttachmentStateExpired,
	e2eestore.AttachmentStateDeletePending,
	e2eestore.AttachmentStateDeleting,
	e2eestore.AttachmentStateDeleted,
	e2eestore.AttachmentStateDeleteFailed,
	e2eestore.AttachmentStateOrphaned,
	e2eestore.AttachmentStateRetentionBlocked,
}

// AllStates returns a copy of the twelve reviewed states.
func AllStates() []e2eestore.AttachmentState {
	out := make([]e2eestore.AttachmentState, len(allStates))
	copy(out, allStates)
	return out
}

// IsKnownState reports whether s is one of the twelve reviewed states. The
// unspecified state is deliberately not one of them.
func IsKnownState(s e2eestore.AttachmentState) bool {
	_, ok := legalTransitions[s]
	return ok
}

// IsTerminal reports whether the state can never be left. DELETED is the only
// terminal state: a physical deletion that was verified must not be undone,
// not even by a restored backup.
func IsTerminal(s e2eestore.AttachmentState) bool {
	return s == e2eestore.AttachmentStateDeleted
}

// CanTransition reports whether from -> to is in the transition table. A
// transition to the state the object already is not a transition; the machine
// treats it as an idempotent no-op instead.
func CanTransition(from, to e2eestore.AttachmentState) bool {
	for _, next := range legalTransitions[from] {
		if next == to {
			return true
		}
	}
	return false
}

// StateGrantsDownload reports whether an object in this state may still be
// downloaded. Only BOUND and ACTIVE do. Every other state, including the
// operational ones, must refuse a new download.
func StateGrantsDownload(s e2eestore.AttachmentState) bool {
	return s == e2eestore.AttachmentStateBound || s == e2eestore.AttachmentStateActive
}

// AccessRevoked reports whether access to the object has already been revoked.
// It is true from EXPIRED and from DELETE_PENDING onwards, and it stays true
// when a physical deletion fails: a failed deletion must never restore a
// download permission (AGENTS.md section 16.7).
func AccessRevoked(s e2eestore.AttachmentState) bool {
	switch s {
	case e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateDeleted,
		e2eestore.AttachmentStateDeleteFailed,
		e2eestore.AttachmentStateRetentionBlocked:
		return true
	default:
		return false
	}
}

// StateName returns a stable name for logs and errors. It is never sent to a
// client: the client only ever sees the four-value projection.
func StateName(s e2eestore.AttachmentState) string {
	switch s {
	case e2eestore.AttachmentStatePendingUpload:
		return "PENDING_UPLOAD"
	case e2eestore.AttachmentStateUploading:
		return "UPLOADING"
	case e2eestore.AttachmentStateUploaded:
		return "UPLOADED"
	case e2eestore.AttachmentStateBound:
		return "BOUND"
	case e2eestore.AttachmentStateActive:
		return "ACTIVE"
	case e2eestore.AttachmentStateExpired:
		return "EXPIRED"
	case e2eestore.AttachmentStateDeletePending:
		return "DELETE_PENDING"
	case e2eestore.AttachmentStateDeleting:
		return "DELETING"
	case e2eestore.AttachmentStateDeleted:
		return "DELETED"
	case e2eestore.AttachmentStateDeleteFailed:
		return "DELETE_FAILED"
	case e2eestore.AttachmentStateOrphaned:
		return "ORPHANED"
	case e2eestore.AttachmentStateRetentionBlocked:
		return "RETENTION_BLOCKED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int32(s))
	}
}

// transitionError describes a refused transition without leaking anything
// about the attachment itself.
func transitionError(from, to e2eestore.AttachmentState) error {
	return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, StateName(from), StateName(to))
}
