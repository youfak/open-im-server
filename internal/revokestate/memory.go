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

package revokestate

import (
	"context"
	"sort"
	"sync"
)

// MemoryStore is the in-memory implementation. It exists so the rules can be
// asserted without a database; it is not a production store, because it
// loses every record when the process exits.
type MemoryStore struct {
	mu             sync.Mutex
	version        int64
	oldestRetained int64
	records        []Record
	// targets and operations are never compacted: dropping one would let a
	// replayed or a second operation write a second revocation for a message
	// that is already revoked.
	targets    map[targetKey]struct{}
	operations map[string]recordedOperation
}

type targetKey struct {
	conversationID string
	seq            int64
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
		targets:        make(map[targetKey]struct{}),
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
		return replayed, nil
	}

	key := targetKey{conversationID: op.ConversationID, seq: op.Seq}
	if _, ok := s.targets[key]; ok {
		// The first record of a message stays authoritative: a second
		// revocation of the same message must never be recorded, whoever
		// repeats it.
		return Result{}, ErrAlreadyRevoked
	}

	s.version++
	version := s.version
	record := op.recordFor(version)
	s.records = append(s.records, record)
	s.targets[key] = struct{}{}
	result := Result{Version: version, Record: record}
	s.operations[op.OperationID] = recordedOperation{fingerprint: fingerprint, result: result}
	return result, nil
}

// Revoked implements Store.
func (s *MemoryStore) Revoked(_ context.Context, conversationID string, seqs []int64) (map[int64]Record, error) {
	if conversationID == "" {
		return nil, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return nil, ErrInvalidArgument
		}
	}
	found := make(map[int64]Record, len(seqs))
	if len(seqs) == 0 {
		return found, nil
	}
	wanted := make(map[int64]struct{}, len(seqs))
	for _, seq := range seqs {
		wanted[seq] = struct{}{}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Every record of the conversation is checked before an answer is built: a
	// record that cannot be interpreted must never be read as "not revoked".
	for _, r := range s.records {
		if r.ConversationID != conversationID {
			continue
		}
		if !r.Valid() {
			return nil, ErrUnreadableRecord
		}
	}
	for _, seq := range seqs {
		if _, ok := s.targets[targetKey{conversationID: conversationID, seq: seq}]; !ok {
			continue
		}
		record, ok := s.retained(conversationID, seq)
		if !ok {
			// The message is known to be revoked, but its record is no longer
			// retained, so the server cannot say who revoked it or when.
			return nil, ErrUnreadableRecord
		}
		found[seq] = record
	}
	return found, nil
}

// retained returns the retained record of one target. The caller holds the
// lock.
func (s *MemoryStore) retained(conversationID string, seq int64) (Record, bool) {
	for _, r := range s.records {
		if r.ConversationID == conversationID && r.Seq == seq {
			return r, true
		}
	}
	return Record{}, false
}

// List implements Store.
func (s *MemoryStore) List(_ context.Context, conversationID string, sinceVersion int64, limit int) (Page, error) {
	if conversationID == "" {
		return Page{}, ErrInvalidArgument
	}
	if sinceVersion < 0 {
		return Page{}, ErrInvalidArgument
	}
	if limit <= 0 || limit > MaxPageLimit {
		return Page{}, ErrInvalidArgument
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	page := Page{
		Version:           sinceVersion,
		NextSince:         sinceVersion,
		NeedsFullSnapshot: sinceVersion+1 < s.oldestRetained,
	}

	pending := make([]Record, 0, len(s.records))
	for _, r := range s.records {
		if r.ConversationID != conversationID {
			continue
		}
		// Every record of the conversation is checked before the cursor is
		// applied: a record the caller already passed cannot be trusted to
		// have been applied correctly either.
		if !r.Valid() {
			return Page{}, ErrUnreadableRecord
		}
		if r.Version <= sinceVersion {
			continue
		}
		pending = append(pending, r)
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].Version < pending[j].Version })

	for _, r := range pending {
		if len(page.Records) >= limit {
			page.HasMore = true
			break
		}
		page.Records = append(page.Records, r)
		page.Version = r.Version
		page.NextSince = r.Version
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
	kept := s.records[:0]
	removed := 0
	for _, r := range s.records {
		if r.Version < keepFromVersion {
			removed++
			continue
		}
		kept = append(kept, r)
	}
	s.records = kept
	s.oldestRetained = keepFromVersion
	return removed, nil
}
