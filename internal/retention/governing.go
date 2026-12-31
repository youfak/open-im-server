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

import "context"

// GoverningReader is the restricted read-only policy view that can also
// resolve which stored version governs one sequence.
//
// The message service needs this on the persistence path: a message is
// accepted first and persisted later, so the version that was current when
// the message was accepted may already have been replaced by the time the
// persistence run reads the policy. Which version governs a sequence is
// decided by the effective boundary, never by the wall clock of the run.
//
// Rules:
//   - Governing returns the stored version with the highest policy version
//     whose effective boundary is at or below seq;
//   - it returns ErrNotFound when no stored version governs that sequence:
//     either the conversation has no policy at all or seq is below every
//     effective boundary. Under DEC-23 that is UNKNOWN, not DISABLED and not
//     "the message keeps its original semantics": no deadline may be recorded
//     and the caller must not guess that automatic deletion is off;
//   - it returns ErrInvalidArgument for an empty conversation identifier or
//     a non-positive sequence;
//   - a store that could not be queried returns ErrStoreFailure, which is also
//     UNKNOWN;
//   - a stored record that cannot be interpreted, or that belongs to another
//     conversation, returns ErrUnreadableRecord; it is never skipped in
//     favour of an older version, because applying an older version would
//     compute a deadline nobody authorized for that sequence;
//   - it never writes.
type GoverningReader interface {
	Reader
	Governing(ctx context.Context, conversationID string, seq int64) (Policy, error)
}

// governingVersion returns the stored version that governs seq: the highest
// policy version whose effective boundary is at or below seq.
func governingVersion(versions []Policy, seq int64) (Policy, bool) {
	var best Policy
	found := false
	for _, p := range versions {
		if !p.AppliesTo(seq) {
			continue
		}
		if !found || p.PolicyVersion > best.PolicyVersion {
			best = p
			found = true
		}
	}
	return best, found
}

// resolveGoverning applies the fail closed rules to the selected version.
func resolveGoverning(conversationID string, seq int64, p Policy, found bool) (Policy, error) {
	if conversationID == "" || seq <= 0 {
		return Policy{}, ErrInvalidArgument
	}
	if !found {
		return Policy{}, ErrNotFound
	}
	if p.ConversationID != conversationID {
		return Policy{}, ErrUnreadableRecord
	}
	if err := p.Validate(); err != nil {
		// A stored version that cannot be interpreted must never be replaced by
		// an older one: the older version would compute a deadline that nobody
		// authorized for this sequence.
		return Policy{}, ErrUnreadableRecord
	}
	return p, nil
}
