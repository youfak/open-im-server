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

package lifecycle

import "context"

// Store is the authoritative deletion evidence of the server.
//
// It holds no message body, no attachment secret and no key material. It is
// append-only: an implementation must never rewrite or remove a tombstone
// except through Compact, which only removes records that are already older
// than the retention window and only moves the window forward.
type Store interface {
	// Append records one operation and returns the version it was assigned.
	//
	// Rules:
	//   - a malformed operation is refused and nothing is written;
	//   - an operation identifier replayed with identical parameters returns
	//     the original result and writes nothing;
	//   - an operation identifier replayed with different parameters is
	//     refused with ErrOperationConflict;
	//   - a delete version is never reused and never decreases;
	//   - ScopeForMe is isolated to the actor and never carries an empty
	//     VisibleTo.
	//   - exactly one of Operation.Seqs and Operation.Range is set; a range
	//     records a whole cleared history as one record instead of one
	//     record per message.
	Append(ctx context.Context, op Operation) (Result, error)

	// Hidden reports which of the given sequences are removed from userID's
	// view. An unknown scope hides for everyone. An empty sequence list returns
	// an empty map. Range records are evaluated together with the enumerated
	// ones. A stored record that cannot be interpreted returns
	// ErrUnreadableRecord. On any error the caller must not treat the message
	// as visible.
	Hidden(ctx context.Context, conversationID string, userID string, seqs []int64) (map[int64]bool, error)

	// HiddenCount returns how many sequences in the closed interval
	// [from, through] are removed from userID's view.
	//
	// Rules:
	//   - conversationID and userID must be non-empty and from must be
	//     positive; a malformed argument returns ErrInvalidArgument;
	//   - an empty interval (from > through) returns zero, not an error;
	//   - single-sequence tombstones and range tombstones are both counted,
	//     and a sequence covered by both is counted exactly once;
	//   - ScopeForMe is isolated to userID, ScopeForEveryone applies to every
	//     account, and an unknown scope hides from everyone;
	//   - a stored record that cannot be interpreted returns
	//     ErrUnreadableRecord;
	//   - the call is read-only: it never writes, removes or compacts a
	//     record, and it is bounded by the conversation's ledger records
	//     rather than by the width of the interval.
	HiddenCount(ctx context.Context, conversationID string, userID string, from, through int64) (int64, error)

	// HiddenForEveryone reports which of the given sequences are removed from
	// every account's view.
	//
	// A caller that has no user view of its own, such as an administrative
	// search, must use this instead of Hidden: it must not receive a message
	// that was deleted for everybody, and it must not decide another
	// account's private deletion. An unknown scope hides for everyone. An
	// empty sequence list returns an empty map. On any error the caller must
	// not treat the message as visible.
	HiddenForEveryone(ctx context.Context, conversationID string, seqs []int64) (map[int64]bool, error)

	// List returns the tombstones userID has not applied yet, oldest first.
	//
	// Rules:
	//   - only ScopeForEveryone tombstones and ScopeForMe tombstones isolated
	//     to userID are returned; another account's private deletion is never
	//     disclosed;
	//   - a page never splits one version, so a caller never applies half of a
	//     version; a version larger than the limit is still returned whole;
	//   - Page.Ranges carries the range records of the same versions and must
	//     be applied together with Page.Tombstones;
	//   - NeedsFullSnapshot is set when the cursor fell behind the retention
	//     window, and the caller must then take a full trusted snapshot.
	List(ctx context.Context, conversationID string, userID string, sinceDeleteVersion int64, limit int) (Page, error)

	// CurrentVersion returns the newest allocated delete version, or zero when
	// nothing was ever recorded.
	CurrentVersion(ctx context.Context) (int64, error)

	// Compact removes tombstones older than keepFromVersion and moves the
	// retention window forward. It never moves the window backwards, never
	// reuses a version and never drops an operation record, because dropping one
	// would let a replayed operation write a second tombstone for the same
	// deletion.
	Compact(ctx context.Context, keepFromVersion int64) (int, error)
}
