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
	"strconv"
	"strings"
)

// ErrRecordConflict means an expiry record identifier was reused with
// different fields. The message service must refuse instead of overwriting:
// the stored deadline is the authority for when a message stops being
// visible, so silently replacing it would move that authority.
var ErrRecordConflict = errors.New("retention: expiry record reused with different fields")

// RecordStore is the authoritative message expiry record store of the
// message service. One record exists per message that carries a deadline; a
// message without a record keeps its original semantics.
//
// Rules:
//   - Put is idempotent: a record whose identifier already exists with
//     identical fields is a no-op, and one with different fields is refused
//     with ErrRecordConflict; a refused batch writes nothing that a caller
//     could mistake for an accepted deadline;
//   - Put refuses a record that cannot be interpreted, and a batch that
//     carries the same identifier twice with different fields;
//   - GetBySeqs returns only the records that exist; an empty sequence list
//     returns an empty result, and a stored record that cannot be interpreted
//     returns ErrUnreadableRecord instead of being skipped;
//   - ScanExpiries pages the authoritative records for a rebuild and never
//     invents one.
//
// A record carries no message body, no attachment secret and no key
// material.
type RecordStore interface {
	Put(ctx context.Context, records []Expiry) error
	GetBySeqs(ctx context.Context, conversationID string, seqs []int64) ([]Expiry, error)
	ExpirySource
}

// policyIDFor derives the opaque identifier of one policy record. It is the
// single definition of that identifier: Policy.PolicyID and the stored
// record decoder must agree, and a test asserts that they do.
func policyIDFor(conversationID string, policyVersion int64) string {
	return conversationID + "@" + strconv.FormatInt(policyVersion, 10)
}

// storedExpiry rebuilds an expiry record from its stored fields.
//
// It is unexported on purpose: no caller outside this package can build an
// Expiry, so a client request can never carry a deadline of its own. It
// refuses every record that cannot be interpreted, including a reserved
// mode, which must never be read back as if it were an enabled one.
func storedExpiry(conversationID string, seq int64, expiresAtMs int64, policyID string, policyVersion int64, mode Mode) (Expiry, error) {
	e := Expiry{
		conversationID: conversationID,
		seq:            seq,
		expiresAtMs:    expiresAtMs,
		policyID:       policyID,
		policyVersion:  policyVersion,
		mode:           mode,
	}
	if !e.Valid() {
		return Expiry{}, ErrUnreadableRecord
	}
	if !e.mode.Enabled() {
		return Expiry{}, ErrUnreadableRecord
	}
	if !e.consistent() {
		// The identifier does not belong to this record, so the record cannot
		// be traced back to the policy version that produced it.
		return Expiry{}, ErrUnreadableRecord
	}
	return e, nil
}

// consistent reports whether the identifier of the record matches the
// conversation and the policy version that produced it. A record whose
// identifier does not match cannot be traced back to its policy version, so
// it must be refused when it is written as well as when it is read: a record
// that is stored but can never be read back would make a rebuild abort
// forever.
func (e Expiry) consistent() bool {
	return e.policyID == policyIDFor(e.conversationID, e.policyVersion)
}

// readable refuses a stored policy that cannot be interpreted or that
// belongs to another conversation. The Reader contract forbids returning
// such a record, so every implementation applies this before answering.
func readable(conversationID string, p Policy) (Policy, error) {
	if p.ConversationID != conversationID {
		return Policy{}, ErrUnreadableRecord
	}
	if err := p.Validate(); err != nil {
		return Policy{}, ErrUnreadableRecord
	}
	return p, nil
}

// formatCursor encodes the position of one record in a scan.
func formatCursor(conversationID string, seq int64) string {
	return conversationID + ":" + strconv.FormatInt(seq, 10)
}

// parseCursor decodes a scan position. The sequence is the last field and is
// a decimal number without a colon, so a conversation identifier that itself
// contains a colon still decodes unambiguously.
func parseCursor(cursor string) (string, int64, error) {
	idx := strings.LastIndexByte(cursor, ':')
	if idx <= 0 || idx == len(cursor)-1 {
		return "", 0, ErrInvalidArgument
	}
	seq, err := strconv.ParseInt(cursor[idx+1:], 10, 64)
	if err != nil || seq <= 0 {
		return "", 0, ErrInvalidArgument
	}
	return cursor[:idx], seq, nil
}

// rebuildFrom drives one rebuild over an authoritative expiry source: it
// pages the source, derives one task per record and hands each page to add,
// which reports how many tasks it actually added.
//
// It is shared by every index implementation so the rebuild rules cannot
// drift between them: an uninterpretable record aborts the rebuild instead
// of indexing a guess, and a source that does not advance aborts it instead
// of looping forever.
func rebuildFrom(ctx context.Context, src ExpirySource, add func(context.Context, []Task) (int, error)) (int, error) {
	if src == nil {
		return 0, ErrInvalidArgument
	}
	added := 0
	cursor := ""
	for {
		records, next, err := src.ScanExpiries(ctx, cursor, rebuildPageLimit)
		if err != nil {
			return 0, err
		}
		tasks := make([]Task, 0, len(records))
		for _, e := range records {
			t, err := NewTask(e)
			if err != nil {
				// An uninterpretable record aborts the rebuild: indexing a guess
				// would create a deletion task nobody authorized.
				return 0, ErrUnreadableRecord
			}
			tasks = append(tasks, t)
		}
		if len(tasks) > 0 {
			n, err := add(ctx, tasks)
			if err != nil {
				return 0, err
			}
			added += n
		}
		if next == "" {
			return added, nil
		}
		if next == cursor {
			// A source that does not advance would loop forever.
			return 0, ErrUnreadableRecord
		}
		cursor = next
	}
}
