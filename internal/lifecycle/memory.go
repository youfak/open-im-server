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
	"sort"
	"sync"
)

// MemoryStore is the in-memory implementation. It exists so the rules can be
// asserted without a database; it is not a production store, because it loses
// every tombstone when the process exits.
type MemoryStore struct {
	mu             sync.Mutex
	version        int64
	committed      int64
	oldestRetained int64
	voided         map[int64]bool
	tombstones     []Tombstone
	ranges         []RangeTombstone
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
		voided:         make(map[int64]bool),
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
	return s.appendLocked(op)
}

// appendLocked is Append with the lock already held.
//
// A version is allocated only when no earlier version is undecided, so the
// allocated version is always exactly the one above the committed watermark.
// The records are written first and the version is committed afterwards; an
// operation that cannot be committed stays recorded as a pending intent and
// is never reported as a completed deletion.
func (s *MemoryStore) appendLocked(op Operation) (Result, error) {
	fingerprint := op.fingerprint()
	if recorded, ok := s.operations[op.OperationID]; ok {
		return s.replayLocked(op, recorded, fingerprint)
	}
	if s.version != s.committed {
		// An allocated version was never committed. Nothing may be added above
		// it until it is authoritatively voided.
		return Result{}, ErrVersionUndecided
	}

	s.version++
	version := s.version
	result := s.writeRecordsLocked(op, version)
	if err := s.commitLocked(version); err != nil {
		return Result{}, err
	}
	return result, nil
}

// replayLocked answers a repeated operation identifier.
//
// The operation record alone is not evidence that the deletion happened: the
// version must be committed, and a version that is not committed yet may only
// be completed when every record of it is stored.
func (s *MemoryStore) replayLocked(op Operation, recorded recordedOperation, fingerprint string) (Result, error) {
	if recorded.fingerprint != fingerprint {
		return Result{}, ErrOperationConflict
	}
	version := recorded.result.DeleteVersion
	if s.voided[version] {
		// The version was authoritatively abandoned: its deletion never
		// happened and must never be reported as done.
		return Result{}, ErrOperationPending
	}
	if version > s.committed {
		if !s.recordsWholeLocked(op, version) {
			return Result{}, ErrOperationPending
		}
		if err := s.commitLocked(version); err != nil {
			return Result{}, err
		}
	}
	replayed := recorded.result
	replayed.Duplicate = true
	replayed.Tombstones = copyTombstones(recorded.result.Tombstones)
	replayed.Ranges = copyRanges(recorded.result.Ranges)
	return replayed, nil
}

// commitLocked advances the committed watermark to version. It is the only
// place that moves the watermark forward over a written version.
func (s *MemoryStore) commitLocked(version int64) error {
	if s.version != version || s.committed != version-1 {
		return ErrOperationPending
	}
	if s.oldestRetained > version {
		// The retention window already passed this version, so a late write
		// must never become effective.
		return ErrOperationPending
	}
	if s.voided[version] {
		return ErrOperationPending
	}
	s.committed = version
	return nil
}

// recordsWholeLocked reports whether every record the operation must have
// written for version is stored, and nothing else is stored for it.
func (s *MemoryStore) recordsWholeLocked(op Operation, version int64) bool {
	wantTombstones := op.tombstonesFor(version)
	wantRanges := op.rangesFor(version)
	storedTombstones := 0
	for _, t := range s.tombstones {
		if t.DeleteVersion == version {
			storedTombstones++
		}
	}
	storedRanges := 0
	for _, r := range s.ranges {
		if r.DeleteVersion == version {
			storedRanges++
		}
	}
	if storedTombstones != len(wantTombstones) || storedRanges != len(wantRanges) {
		return false
	}
	for _, want := range wantTombstones {
		if !containsTombstone(s.tombstones, want) {
			return false
		}
	}
	for _, want := range wantRanges {
		if !containsRange(s.ranges, want) {
			return false
		}
	}
	return true
}

// writeRecordsLocked stores the records and the operation record of one
// version. It does not commit the version.
func (s *MemoryStore) writeRecordsLocked(op Operation, version int64) Result {
	tombstones := op.tombstonesFor(version)
	ranges := op.rangesFor(version)
	s.tombstones = append(s.tombstones, tombstones...)
	s.ranges = append(s.ranges, ranges...)
	result := Result{DeleteVersion: version, Tombstones: copyTombstones(tombstones), Ranges: copyRanges(ranges)}
	s.operations[op.OperationID] = recordedOperation{fingerprint: op.fingerprint(), result: result}
	return result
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
	for _, r := range s.ranges {
		if r.ConversationID != conversationID {
			continue
		}
		if !r.Valid() {
			// A stored record that cannot be interpreted must never be read
			// as "nothing is hidden".
			return nil, ErrUnreadableRecord
		}
		for seq := range wanted {
			if r.Hides(seq, userID) {
				hidden[seq] = true
			}
		}
	}
	return hidden, nil
}

// HiddenForEveryone implements Store.
func (s *MemoryStore) HiddenForEveryone(_ context.Context, conversationID string, seqs []int64) (map[int64]bool, error) {
	if conversationID == "" {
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
		if t.HidesEveryone() {
			hidden[t.Seq] = true
		}
	}
	for _, r := range s.ranges {
		if r.ConversationID != conversationID {
			continue
		}
		if !r.Valid() {
			return nil, ErrUnreadableRecord
		}
		if !r.HidesEveryone() {
			continue
		}
		for seq := range wanted {
			if seq >= r.From && seq <= r.Through {
				hidden[seq] = true
			}
		}
	}
	return hidden, nil
}

// HiddenCount implements Store. It counts the distinct sequences of the
// closed interval [from, through] hidden from userID, bounded by the
// conversation records rather than by the interval width, and it never
// modifies the ledger.
func (s *MemoryStore) HiddenCount(_ context.Context, conversationID string, userID string, from, through int64) (int64, error) {
	if conversationID == "" || userID == "" || from <= 0 {
		return 0, ErrInvalidArgument
	}
	if from > through {
		return 0, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	intervals := make([]seqInterval, 0)
	for _, r := range s.ranges {
		if r.ConversationID != conversationID {
			continue
		}
		if !r.Valid() {
			// A stored record that cannot be interpreted must never be
			// counted as "nothing is hidden".
			return 0, ErrUnreadableRecord
		}
		if !r.HidesUser(userID) {
			continue
		}
		lo := r.From
		if lo < from {
			lo = from
		}
		hi := r.Through
		if hi > through {
			hi = through
		}
		if lo <= hi {
			intervals = append(intervals, seqInterval{from: lo, through: hi})
		}
	}
	singles := make([]int64, 0)
	for _, t := range s.tombstones {
		if t.ConversationID != conversationID {
			continue
		}
		if t.Seq < from || t.Seq > through {
			continue
		}
		if t.Hides(userID) {
			singles = append(singles, t.Seq)
		}
	}
	return countHiddenUnion(intervals, singles), nil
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
	// Only versions at or below the committed watermark are listed: a version
	// whose records were written but not committed yet is skipped, so the
	// caller can never advance its cursor past it and lose its records.
	var versions []int64
	grouped := make(map[int64][]Tombstone)
	groupedRanges := make(map[int64][]RangeTombstone)
	seenVersion := make(map[int64]bool)
	addVersion := func(version int64) {
		if !seenVersion[version] {
			seenVersion[version] = true
			versions = append(versions, version)
		}
	}
	for _, t := range s.tombstones {
		if t.ConversationID != conversationID || t.DeleteVersion <= sinceDeleteVersion {
			continue
		}
		if t.DeleteVersion > s.committed {
			continue
		}
		if !t.Hides(userID) {
			continue
		}
		addVersion(t.DeleteVersion)
		grouped[t.DeleteVersion] = append(grouped[t.DeleteVersion], t)
	}
	for _, r := range s.ranges {
		if r.ConversationID != conversationID {
			continue
		}
		// Every record of the conversation is checked before the cursor is
		// applied: a record the caller already passed cannot be trusted to
		// have been applied correctly either.
		if !r.Valid() {
			return Page{}, ErrUnreadableRecord
		}
		if r.DeleteVersion > s.committed {
			continue
		}
		if r.DeleteVersion <= sinceDeleteVersion {
			continue
		}
		if !r.HidesUser(userID) {
			continue
		}
		addVersion(r.DeleteVersion)
		groupedRanges[r.DeleteVersion] = append(groupedRanges[r.DeleteVersion], r)
	}
	// The two record kinds are stored separately, so the versions are
	// sorted instead of trusting the order they were appended in.
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })

	for i, version := range versions {
		group := grouped[version]
		groupRanges := groupedRanges[version]
		size := len(page.Tombstones) + len(page.Ranges)
		// A version larger than the limit is still returned whole: splitting it
		// would let a caller apply half of one deletion operation.
		if size > 0 && size+len(group)+len(groupRanges) > limit {
			page.HasMore = true
			break
		}
		page.Tombstones = append(page.Tombstones, group...)
		page.Ranges = append(page.Ranges, groupRanges...)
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
	// The window may never move past the committed watermark plus one:
	// deleting the records of a version that is not committed yet would
	// destroy evidence whose outcome is still unknown.
	if keepFromVersion > s.committed+1 {
		return 0, ErrInvalidArgument
	}
	if keepFromVersion <= s.oldestRetained {
		return 0, nil
	}
	// The window moves before the records are reclaimed, and List holds the
	// same lock, so a reader is never told that a version is still readable
	// after its records are gone.
	s.oldestRetained = keepFromVersion
	kept := s.tombstones[:0]
	keptRanges := s.ranges[:0]
	removed := 0
	for _, t := range s.tombstones {
		if t.DeleteVersion < keepFromVersion {
			removed++
			continue
		}
		kept = append(kept, t)
	}
	for _, r := range s.ranges {
		if r.DeleteVersion < keepFromVersion {
			removed++
			continue
		}
		keptRanges = append(keptRanges, r)
	}
	s.tombstones = kept
	s.ranges = keptRanges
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

func copyRanges(in []RangeTombstone) []RangeTombstone {
	if in == nil {
		return nil
	}
	out := make([]RangeTombstone, len(in))
	copy(out, in)
	return out
}
