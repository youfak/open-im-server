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

import "context"

// Reader is the restricted read-only policy view. It is the only policy
// surface the message service may hold: it has no write method at all, so a
// message service cannot modify a conversation policy even by mistake. The
// method set is guarded by guard_test.go.
//
// Rules:
//   - Get returns the authoritative current policy, or ErrNotFound when the
//     conversation has none; a malformed argument returns ErrInvalidArgument;
//   - Version returns the authoritative current version, or ErrNotFound when
//     the conversation has no policy; zero is not a stored version and must
//     not be returned as a successful answer;
//   - neither method ever writes, and neither may return a record that
//     cannot be interpreted: an implementation must return ErrUnreadableRecord
//     instead; a store that could not be queried returns ErrStoreFailure;
//   - under DEC-23 every error of Get or Version is UNKNOWN, never DISABLED: a
//     missing policy (ErrNotFound), a database failure (ErrStoreFailure) and
//     data corruption (ErrUnreadableRecord) stay distinguishable through the
//     sentinel errors but none of them confirms a policy.
type Reader interface {
	Get(ctx context.Context, conversationID string) (Policy, error)
	Version(ctx context.Context, conversationID string) (int64, error)
}

// Store is the authoritative policy store of the conversation domain.
//
// Rules:
//   - Apply creates or replaces the policy of one conversation and returns the
//     stored record;
//   - the version is assigned by the store: it is the current version plus one,
//     monotonic and never reused;
//   - ExpectedVersion must equal the current version, or zero when no policy
//     exists; any other value is refused with ErrVersionConflict and nothing
//     is written;
//   - the effective boundary is AuthoritativeMaxSeq + 1 and must never move
//     backwards; a change that would move it backwards is refused;
//   - the content of an already stored version never changes, because every
//     change creates a new version;
//   - a change that would produce an uninterpretable policy is refused and
//     nothing is written.
type Store interface {
	Reader
	Apply(ctx context.Context, c Change) (Policy, error)
}
