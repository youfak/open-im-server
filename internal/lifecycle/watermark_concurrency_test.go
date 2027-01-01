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
	"strconv"
	"sync"
	"testing"
)

// The committed watermark under concurrency (DEC-90 section 2). These tests
// run against MemoryStore, whose operations hold one lock, so they assert the
// invariants the ledger promises rather than a particular interleaving: a
// version is handed out exactly once, the watermark only moves forward over
// committed or voided versions, the retention window never passes the
// watermark, and nothing is reported as a completed deletion without the
// watermark proving it. They are also the paths go test -race exercises for
// the state machine the watermark introduced.

func TestConcurrentAppendsHandOutEveryVersionOnce(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	const n = 64

	results := make([]Result, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = s.Append(ctx, forEveryone("op"+strconv.Itoa(i), int64(i+1)))
		}(i)
	}
	wg.Wait()

	handed := make(map[int64]int, n)
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("append %d: %v", i, errs[i])
		}
		if results[i].Duplicate {
			t.Fatalf("append %d must not be a replay of another operation", i)
		}
		handed[results[i].DeleteVersion]++
	}
	for v := int64(1); v <= n; v++ {
		if handed[v] != 1 {
			t.Fatalf("version %d was handed out %d times, want exactly once", v, handed[v])
		}
	}

	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != n {
		t.Fatalf("committed version = %d, want %d", committed, n)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	stored := make(map[int64]int, n)
	for _, tb := range s.tombstones {
		stored[tb.DeleteVersion]++
	}
	for v := int64(1); v <= n; v++ {
		if stored[v] != 1 {
			t.Fatalf("committed version %d has %d tombstones, want 1", v, stored[v])
		}
	}
}

func TestConcurrentAppendsOfOneOperationCommitOnce(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	const n = 32
	op := forEveryone("op1", 1, 2)

	results := make([]Result, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = s.Append(ctx, op)
		}(i)
	}
	wg.Wait()

	fresh, replays := 0, 0
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("append %d: %v", i, errs[i])
		}
		if results[i].Duplicate {
			replays++
		} else {
			fresh++
		}
		if results[i].DeleteVersion != results[0].DeleteVersion {
			t.Fatalf("append %d returned version %d, want the version of the first append %d", i, results[i].DeleteVersion, results[0].DeleteVersion)
		}
	}
	if fresh != 1 || replays != n-1 {
		t.Fatalf("one operation identifier must commit once: fresh = %d, replays = %d", fresh, replays)
	}

	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != results[0].DeleteVersion {
		t.Fatalf("committed version = %d, want %d", committed, results[0].DeleteVersion)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tombstones) != 2 {
		t.Fatalf("a replayed operation must not write a second tombstone: %d tombstones", len(s.tombstones))
	}
}

func TestAnUndecidedVersionFreezesConcurrentAppendsUntilItIsVoided(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	leaked := leakAllocation(t, s)

	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = s.Append(ctx, forEveryone("op"+strconv.Itoa(i+2), int64(i+2)))
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if !errors.Is(err, ErrVersionUndecided) {
			t.Fatalf("append %d must freeze while a version is undecided, got %v", i, err)
		}
	}
	allocated, err := s.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version: %v", err)
	}
	if allocated != leaked {
		t.Fatalf("a refused append must not allocate a version: %d vs %d", allocated, leaked)
	}

	if err := s.VoidUndecidedVersion(ctx, leaked); err != nil {
		t.Fatalf("void: %v", err)
	}
	committed, err := s.CommittedVersion(ctx)
	if err != nil {
		t.Fatalf("committed version: %v", err)
	}
	if committed != leaked {
		t.Fatalf("a void must advance the watermark to %d, got %d", leaked, committed)
	}

	res, err := s.Append(ctx, forEveryone("op-after", 99))
	if err != nil {
		t.Fatalf("append after the void: %v", err)
	}
	if res.DeleteVersion != leaked+1 {
		t.Fatalf("the next version after a void = %d, want %d", res.DeleteVersion, leaked+1)
	}
}

func TestCompactNeverPassesTheWatermarkWhileAppendsRun(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	const n = 48

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := s.Append(ctx, forEveryone("op"+strconv.Itoa(i), int64(i+1))); err != nil {
				t.Errorf("append %d: %v", i, err)
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for v := int64(2); v <= n; v++ {
				if _, err := s.Compact(ctx, v); err != nil && !errors.Is(err, ErrInvalidArgument) {
					t.Errorf("compact %d: %v", v, err)
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 64; j++ {
				if _, err := s.List(ctx, "c1", "u1", 0, MaxPageLimit); err != nil {
					t.Errorf("list: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.committed != n {
		t.Fatalf("committed version = %d, want %d", s.committed, n)
	}
	if s.oldestRetained > s.committed+1 {
		t.Fatalf("the retention window passed the committed watermark: oldest = %d, committed = %d", s.oldestRetained, s.committed)
	}
	stored := make(map[int64]int, n)
	for _, tb := range s.tombstones {
		stored[tb.DeleteVersion]++
	}
	for v := s.oldestRetained; v <= s.committed; v++ {
		if stored[v] != 1 {
			t.Fatalf("version %d at or above the window has %d tombstones, want 1", v, stored[v])
		}
	}
}
