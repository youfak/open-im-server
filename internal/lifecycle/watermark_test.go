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
	"errors"
	"testing"
)

// The committed watermark rules (ADR 0133 sections 4.1 to 4.5, approved by
// DEC-90 section 2). They are asserted against MemoryStore, and MongoStore
// must behave identically.
//
// The helpers below simulate a process that allocated a version and stopped
// before the authoritative commit, which is the only way an allocated
// version can exist without being committed.

// leakAllocation simulates a process that allocated a version and wrote
// nothing at all.
func leakAllocation(t *testing.T, s *MemoryStore) int64 {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version++
	return s.version
}

// crashAfterWrite simulates a process that allocated a version and wrote the
// records and the operation record, but died before the commit.
func crashAfterWrite(t *testing.T, s *MemoryStore, op Operation) int64 {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version++
	version := s.version
	s.writeRecordsLocked(op, version)
	return version
}

// dropRecordsOfVersion removes every tombstone and range of one version.
func dropRecordsOfVersion(t *testing.T, s *MemoryStore, version int64) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.tombstones[:0]
	for _, tb := range s.tombstones {
		if tb.DeleteVersion == version {
			continue
		}
		kept = append(kept, tb)
	}
	s.tombstones = kept
	keptRanges := s.ranges[:0]
	for _, r := range s.ranges {
		if r.DeleteVersion == version {
			continue
		}
		keptRanges = append(keptRanges, r)
	}
	s.ranges = keptRanges
}

func TestAppendCommitsTheVersionItAllocates(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	res, err := s.Append(ctx, forEveryone("op1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != res.DeleteVersion {
		t.Fatalf("committed version = %d, want %d", committed, res.DeleteVersion)
	}
}

func TestCommittedVersionIsNeverTheAllocatedVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leaked := leakAllocation(t, s)

	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	allocated, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if allocated != leaked {
		t.Fatalf("allocated version = %d, want %d", allocated, leaked)
	}
	if committed != leaked-1 {
		t.Fatalf("an allocated but undecided version must not advance the watermark: committed = %d, allocated = %d", committed, allocated)
	}
}

func TestAppendRefusesWhileAnEarlierVersionIsUndecided(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leaked := leakAllocation(t, s)

	if _, err := s.Append(ctx, forEveryone("op2", 2)); !errors.Is(err, ErrVersionUndecided) {
		t.Fatalf("an undecided version must freeze new appends, got %v", err)
	}
	allocated, _ := s.CurrentVersion(ctx)
	if allocated != leaked {
		t.Fatalf("a refused append must not allocate a version: %d vs %d", allocated, leaked)
	}
	hidden, err := s.Hidden(ctx, "c1", "u1", []int64{2})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if hidden[2] {
		t.Fatalf("a refused append must write nothing")
	}
}

func TestCompactCannotCrossAnUndecidedVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leakAllocation(t, s)

	// The window may never move past the committed watermark plus one.
	if _, err := s.Compact(ctx, 3); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("compacting past the committed watermark must be refused, got %v", err)
	}
	if _, err := s.Compact(ctx, 2); err != nil {
		t.Fatalf("compacting to the committed watermark plus one must be allowed: %v", err)
	}
}

func TestReplayCompletesAnUndecidedOperationWhoseRecordsAreWhole(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2)
	version := crashAfterWrite(t, s, op)

	before, _ := s.CommittedVersion(ctx)
	if before != 1 {
		t.Fatalf("a crash before the commit must leave the watermark at 1, got %d", before)
	}

	res, err := s.Append(ctx, op)
	if err != nil {
		t.Fatalf("a retry whose records are whole must complete the commit: %v", err)
	}
	if !res.Duplicate {
		t.Fatalf("a retry must be reported as a duplicate")
	}
	if res.DeleteVersion != version {
		t.Fatalf("a retry must return the original version: %d vs %d", res.DeleteVersion, version)
	}
	after, _ := s.CommittedVersion(ctx)
	if after != version {
		t.Fatalf("the completed retry must advance the watermark to %d, got %d", version, after)
	}
}

func TestReplayWithIncompleteRecordsIsPendingAndWritesNothing(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2, 3)
	version := crashAfterWrite(t, s, op)
	// One record of the version never reached the storage.
	s.mu.Lock()
	kept := s.tombstones[:0]
	dropped := false
	for _, tb := range s.tombstones {
		if !dropped && tb.DeleteVersion == version {
			dropped = true
			continue
		}
		kept = append(kept, tb)
	}
	s.tombstones = kept
	s.mu.Unlock()

	if _, err := s.Append(ctx, op); !errors.Is(err, ErrOperationPending) {
		t.Fatalf("an operation record without whole records must never report success, got %v", err)
	}
	committed, _ := s.CommittedVersion(ctx)
	if committed != 1 {
		t.Fatalf("a pending retry must not advance the watermark, got %d", committed)
	}
	allocated, _ := s.CurrentVersion(ctx)
	if allocated != version {
		t.Fatalf("a pending retry must not allocate a version: %d vs %d", allocated, version)
	}
}

func TestVoidUndecidedVersionRefusesWhileRecordsExist(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2)
	version := crashAfterWrite(t, s, op)

	if err := s.VoidUndecidedVersion(ctx, version); !errors.Is(err, ErrVoidRefused) {
		t.Fatalf("voiding a version whose records still exist must be refused, got %v", err)
	}
	committed, _ := s.CommittedVersion(ctx)
	if committed != 1 {
		t.Fatalf("a refused void must not advance the watermark, got %d", committed)
	}
}

func TestVoidUndecidedVersionAdvancesTheWatermarkWhenNothingWasWritten(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leaked := leakAllocation(t, s)

	if err := s.VoidUndecidedVersion(ctx, leaked); err != nil {
		t.Fatalf("void: %v", err)
	}
	committed, _ := s.CommittedVersion(ctx)
	if committed != leaked {
		t.Fatalf("a void must advance the watermark to %d, got %d", leaked, committed)
	}
	res, err := s.Append(ctx, forEveryone("op2", 2))
	if err != nil {
		t.Fatalf("append after a void: %v", err)
	}
	if res.DeleteVersion != leaked+1 {
		t.Fatalf("the next version must follow the voided one: %d vs %d", res.DeleteVersion, leaked+1)
	}
}

func TestVoidedVersionIsNeverReportedAsSuccess(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2)
	version := crashAfterWrite(t, s, op)
	dropRecordsOfVersion(t, s, version)

	if err := s.VoidUndecidedVersion(ctx, version); err != nil {
		t.Fatalf("void: %v", err)
	}
	if _, err := s.Append(ctx, op); !errors.Is(err, ErrOperationPending) {
		t.Fatalf("a voided version must never be reported as a completed operation, got %v", err)
	}
}

func TestCommitIsRefusedOnceTheWindowPassedTheVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2)
	version := crashAfterWrite(t, s, op)
	// The retention window moved past the undecided version.
	s.mu.Lock()
	s.oldestRetained = version + 1
	s.mu.Unlock()

	if _, err := s.Append(ctx, op); !errors.Is(err, ErrOperationPending) {
		t.Fatalf("a late write into a closed window must be refused, got %v", err)
	}
	if err := s.VoidUndecidedVersion(ctx, version); !errors.Is(err, ErrVoidRefused) {
		t.Fatalf("voiding a version below the retention window must be refused, got %v", err)
	}
	committed, _ := s.CommittedVersion(ctx)
	if committed != 1 {
		t.Fatalf("the watermark must not move over a version the window already passed, got %d", committed)
	}
}
