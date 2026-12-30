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

import (
	"context"
	"sync"
)

// MemoryStore is the in-memory implementation. It exists so the rules can be
// asserted without a database; it is not a production store, because it loses
// every tombstone when the process exits.
type MemoryStore struct {
	mu             sync.Mutex
	version        int64
	oldestRetained int64
	tombstones     []Tombstone
	operations     map[string]recordedOperation
}

type recordedOperation struct {
	fingerprint string
	result      Result
}

// NewMemoryStore returns an empty store. The retention window starts at one,
// so no cursor is behind it.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		oldestRetained: 1,
		operations:     make(map[string]recordedOperation),
	}
}

// Append implements Store.
func (s *MemoryStore) Append(_ context.Context, op Operation) (Result, error) {
	if err := op.Validate(); err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	fingerprint := op.fingerprint()
	if recorded, ok := s.operations[op.OperationID]; ok {
		if recorded.fingerprint != fingerprint {
			return Result{}, ErrOperationConflict
		}
		replayed := recorded.result
		replayed.Duplicate = true
		replayed.Tombstones = copyTombstones(recorded.result.Tombstones)
		return replayed, nil
	}

	s.version++
	version := s.version
	tombstones := op.tombstonesFor(version)
	s.tombstones = append(s.tombstones, tombstones...)
	result := Result{DeleteVersion: version, Tombstones: copyTombstones(tombstones)}
	s.operations[op.OperationID] = recordedOperation{fingerprint: fingerprint, result: result}
	return result, nil
}

// Hidden implements Store.
func (s *MemoryStore) Hidden(_ context.Context, conversationID string, userID string, seqs []int64) (map[int64]bool, error) {
	if conversationID == "" || userID == "" {
		return nil, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return nil, ErrInvalidArgument
		}
	}
	hidden := make(map[int64]bool, len(seqs))
	if len(seqs) == 0 {
		return hidden, nil
	}
	wanted := make(map[int64]struct{}, len(seqs))
	for _, seq := range seqs {
		wanted[seq] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tombstones {
		if t.ConversationID != conversationID {
			continue
		}
		if _, ok := wanted[t.Seq]; !ok {
			continue
		}
		if t.Hides(userID) {
			hidden[t.Seq] = true
		}
	}
	return hidden, nil
}

// List implements Store.
func (s *MemoryStore) List(_ context.Context, conversationID string, userID string, sinceDeleteVersion int64, limit int) (Page, error) {
	if conversationID == "" || userID == "" {
		return Page{}, ErrInvalidArgument
	}
	if sinceDeleteVersion < 0 {
		return Page{}, ErrInvalidArgument
	}
	if limit <= 0 || limit > MaxPageLimit {
		return Page{}, ErrInvalidArgument
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	page := Page{
		DeleteVersion:     sinceDeleteVersion,
		NextSince:         sinceDeleteVersion,
		NeedsFullSnapshot: sinceDeleteVersion+1 < s.oldestRetained,
	}

	// The stream is grouped by version so a page never splits one version.
	var versions []int64
	grouped := make(map[int64][]Tombstone)
	for _, t := range s.tombstones {
		if t.ConversationID != conversationID || t.DeleteVersion <= sinceDeleteVersion {
			continue
		}
		if !t.Hides(userID) {
			continue
		}
		if _, seen := grouped[t.DeleteVersion]; !seen {
			versions = append(versions, t.DeleteVersion)
		}
		grouped[t.DeleteVersion] = append(grouped[t.DeleteVersion], t)
	}

	for i, version := range versions {
		group := grouped[version]
		// A version larger than the limit is still returned whole: splitting it
		// would let a caller apply half of one deletion operation.
		if len(page.Tombstones) > 0 && len(page.Tombstones)+len(group) > limit {
			page.HasMore = true
			break
		}
		page.Tombstones = append(page.Tombstones, group...)
		page.DeleteVersion = version
		page.NextSince = version
		if i == len(versions)-1 {
			page.HasMore = false
		}
	}
	return page, nil
}

// CurrentVersion implements Store.
func (s *MemoryStore) CurrentVersion(_ context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version, nil
}

// Compact implements Store.
func (s *MemoryStore) Compact(_ context.Context, keepFromVersion int64) (int, error) {
	if keepFromVersion < 0 {
		return 0, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if keepFromVersion > s.version+1 {
		return 0, ErrInvalidArgument
	}
	if keepFromVersion <= s.oldestRetained {
		return 0, nil
	}
	kept := s.tombstones[:0]
	removed := 0
	for _, t := range s.tombstones {
		if t.DeleteVersion < keepFromVersion {
			removed++
			continue
		}
		kept = append(kept, t)
	}
	s.tombstones = kept
	s.oldestRetained = keepFromVersion
	return removed, nil
}

func copyTombstones(in []Tombstone) []Tombstone {
	if in == nil {
		return nil
	}
	out := make([]Tombstone, len(in))
	copy(out, in)
	return out
}
