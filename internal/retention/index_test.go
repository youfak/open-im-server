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

import (
	"context"
	"errors"
	"testing"
)

// fakeSource serves prepared pages keyed by cursor.
type fakeSource struct {
	pages map[string][]Expiry
	next  map[string]string
	err   error
}

func (f *fakeSource) ScanExpiries(_ context.Context, cursor string, _ int) ([]Expiry, string, error) {
	if f.err != nil {
		return nil, "", f.err
	}
	return f.pages[cursor], f.next[cursor], nil
}

func mustExpiry(t *testing.T, conversationID string, version int64, seq int64, acceptedAtMs int64, ttlSeconds int64) Expiry {
	t.Helper()
	p := validPolicy()
	p.ConversationID = conversationID
	p.PolicyVersion = version
	p.EffectiveFromSeq = 1
	p.TTLSeconds = ttlSeconds
	e, outcome, err := RecordExpiry(PolicyStateEnabled, p, seq, acceptedAtMs)
	if err != nil || outcome != OutcomeRecorded {
		t.Fatalf("RecordExpiry(%q, %d, %d) = (%d, %v)", conversationID, version, seq, outcome, err)
	}
	return e
}

func mustTask(t *testing.T, e Expiry) Task {
	t.Helper()
	task, err := NewTask(e)
	if err != nil {
		t.Fatalf("NewTask: %v", err)
	}
	return task
}

func TestTaskIDIsDeterministic(t *testing.T) {
	first := TaskIDFor("c1", 7, 3)
	if first != TaskIDFor("c1", 7, 3) {
		t.Fatal("the same inputs must produce the same identifier")
	}
	if first == TaskIDFor("c1", 8, 3) {
		t.Fatal("a different sequence must produce a different identifier")
	}
	if first == TaskIDFor("c1", 7, 4) {
		t.Fatal("a different policy version must produce a different identifier")
	}
	if first == TaskIDFor("c2", 7, 3) {
		t.Fatal("a different conversation must produce a different identifier")
	}
}

func TestNewTaskDerivesFromTheAuthoritativeRecord(t *testing.T) {
	e := mustExpiry(t, "c1", 2, 5, 1000, 60)
	task := mustTask(t, e)
	if task.TaskID != TaskIDFor("c1", 5, 2) {
		t.Fatalf("TaskID = %q", task.TaskID)
	}
	if task.ConversationID != "c1" || task.Seq != 5 || task.PolicyVersion != 2 {
		t.Fatalf("task identity = %+v", task)
	}
	if task.DueAtMs != e.ExpiresAtMs() {
		t.Fatalf("DueAtMs = %d, want %d", task.DueAtMs, e.ExpiresAtMs())
	}

	var zero Expiry
	if _, err := NewTask(zero); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewTask(zero) = %v, want ErrInvalidArgument", err)
	}
}

func TestAddIsIdempotentAndRefusesConflicts(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	task := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))

	if err := index.Add(ctx, []Task{task}); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	if err := index.Add(ctx, []Task{task}); err != nil {
		t.Fatalf("replayed Add: %v", err)
	}
	if index.Len() != 1 {
		t.Fatalf("index holds %d tasks, want 1", index.Len())
	}

	conflicting := task
	conflicting.DueAtMs = task.DueAtMs + 1
	if err := index.Add(ctx, []Task{conflicting}); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("conflicting Add = %v, want ErrTaskConflict", err)
	}
	if index.Len() != 1 {
		t.Fatalf("a refused task must not be written, index holds %d", index.Len())
	}
}

func TestAddRefusesAMalformedBatchAndWritesNothing(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	good := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))

	broken := good
	broken.TaskID = "expire:c1:1:999"
	if err := index.Add(ctx, []Task{good, broken}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Add with a mismatched identifier = %v, want ErrInvalidArgument", err)
	}
	if index.Len() != 0 {
		t.Fatalf("a refused batch must write nothing, index holds %d", index.Len())
	}

	noSeq := good
	noSeq.Seq = 0
	noSeq.TaskID = TaskIDFor(noSeq.ConversationID, 0, noSeq.PolicyVersion)
	if err := index.Add(ctx, []Task{noSeq}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Add without a sequence = %v, want ErrInvalidArgument", err)
	}
}

func TestAddRefusesAConflictingBatchAndWritesNothing(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	first := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))
	if err := index.Add(ctx, []Task{first}); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	second := mustTask(t, mustExpiry(t, "c1", 1, 2, 1000, 60))
	conflicting := first
	conflicting.DueAtMs = first.DueAtMs + 1

	// The batch carries one new task and one task whose identifier already
	// exists with different fields. The whole batch must be refused and nothing
	// may be written, otherwise a retry of the same batch would leave a task
	// behind that the caller believes was never accepted.
	if err := index.Add(ctx, []Task{second, conflicting}); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("Add with a conflicting batch = %v, want ErrTaskConflict", err)
	}
	if index.Len() != 1 {
		t.Fatalf("a refused batch must write nothing, index holds %d tasks, want 1", index.Len())
	}

	// The same conflict inside one batch is refused as well.
	intra := mustTask(t, mustExpiry(t, "c2", 1, 1, 1000, 60))
	intraConflict := intra
	intraConflict.DueAtMs = intra.DueAtMs + 1
	if err := index.Add(ctx, []Task{intra, intraConflict}); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("Add with an intra batch conflict = %v, want ErrTaskConflict", err)
	}
	if index.Len() != 1 {
		t.Fatalf("a refused batch must write nothing, index holds %d tasks, want 1", index.Len())
	}
}
func TestDueReturnsOnlyPassedDeadlinesInAStableOrder(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	early := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))
	late := mustTask(t, mustExpiry(t, "c1", 1, 2, 1000, 600))
	if err := index.Add(ctx, []Task{late, early}); err != nil {
		t.Fatalf("Add: %v", err)
	}

	due, err := index.Due(ctx, early.DueAtMs, 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 1 || due[0].TaskID != early.TaskID {
		t.Fatalf("Due returned %+v, want only the early task", due)
	}

	due, err = index.Due(ctx, late.DueAtMs, 10)
	if err != nil {
		t.Fatalf("Due: %v", err)
	}
	if len(due) != 2 || due[0].TaskID != early.TaskID || due[1].TaskID != late.TaskID {
		t.Fatalf("Due must be ordered by deadline, got %+v", due)
	}

	limited, err := index.Due(ctx, late.DueAtMs, 1)
	if err != nil {
		t.Fatalf("Due with a limit: %v", err)
	}
	if len(limited) != 1 || limited[0].TaskID != early.TaskID {
		t.Fatalf("a limited page must keep the earliest task, got %+v", limited)
	}

	if _, err := index.Due(ctx, 0, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Due without a clock = %v, want ErrInvalidArgument", err)
	}
	if _, err := index.Due(ctx, late.DueAtMs, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Due without a limit = %v, want ErrInvalidArgument", err)
	}
}

func TestCompleteIsIdempotent(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	task := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))
	if err := index.Add(ctx, []Task{task}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := index.Complete(ctx, []string{task.TaskID}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if err := index.Complete(ctx, []string{task.TaskID}); err != nil {
		t.Fatalf("replayed Complete: %v", err)
	}
	if err := index.Complete(ctx, []string{"expire:unknown:1:1"}); err != nil {
		t.Fatalf("Complete of an unknown task: %v", err)
	}
	if index.Len() != 0 {
		t.Fatalf("index holds %d tasks, want 0", index.Len())
	}
	if err := index.Complete(ctx, []string{""}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Complete with an empty identifier = %v, want ErrInvalidArgument", err)
	}
}

func TestRebuildRestoresALostIndex(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	src := &fakeSource{
		pages: map[string][]Expiry{
			"":   {mustExpiry(t, "c1", 1, 1, 1000, 60), mustExpiry(t, "c1", 1, 2, 1000, 60)},
			"p2": {mustExpiry(t, "c2", 1, 1, 2000, 60)},
		},
		next: map[string]string{"": "p2", "p2": ""},
	}

	added, err := index.Rebuild(ctx, src)
	if err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	if added != 3 || index.Len() != 3 {
		t.Fatalf("Rebuild added %d tasks, index holds %d, want 3/3", added, index.Len())
	}

	// A second rebuild must be idempotent: it may not create a second task
	// for one message.
	added, err = index.Rebuild(ctx, src)
	if err != nil {
		t.Fatalf("second Rebuild: %v", err)
	}
	if added != 0 || index.Len() != 3 {
		t.Fatalf("second Rebuild added %d tasks, index holds %d, want 0/3", added, index.Len())
	}
}

func TestRebuildAbortsOnAnUnreadableRecord(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	src := &fakeSource{
		pages: map[string][]Expiry{"": {mustExpiry(t, "c1", 1, 1, 1000, 60), {}}},
		next:  map[string]string{"": ""},
	}
	if _, err := index.Rebuild(ctx, src); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Rebuild with an unreadable record = %v, want ErrUnreadableRecord", err)
	}
}

func TestRebuildAbortsOnANonAdvancingSource(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	src := &fakeSource{
		pages: map[string][]Expiry{"": {mustExpiry(t, "c1", 1, 1, 1000, 60)}, "p2": {}},
		next:  map[string]string{"": "p2", "p2": "p2"},
	}
	if _, err := index.Rebuild(ctx, src); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Rebuild with a non advancing source = %v, want ErrUnreadableRecord", err)
	}
}

func TestRebuildPropagatesASourceErrorAndRequiresASource(t *testing.T) {
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	sourceErr := errors.New("storage unavailable")
	if _, err := index.Rebuild(ctx, &fakeSource{err: sourceErr}); !errors.Is(err, sourceErr) {
		t.Fatalf("Rebuild = %v, want the source error", err)
	}
	if _, err := index.Rebuild(ctx, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Rebuild without a source = %v, want ErrInvalidArgument", err)
	}
}

func TestRebuildMayResurrectACompletedTask(t *testing.T) {
	// This is the documented consequence of rebuilding from the authoritative
	// message records: a task that was already completed comes back. It is safe
	// because the deletion path re-reads the authoritative message and refuses a
	// message that is no longer stored, so a resurrected task can only be
	// completed again.
	ctx := context.Background()
	index := NewMemoryTaskIndex()
	src := &fakeSource{
		pages: map[string][]Expiry{"": {mustExpiry(t, "c1", 1, 1, 1000, 60)}},
		next:  map[string]string{"": ""},
	}
	if _, err := index.Rebuild(ctx, src); err != nil {
		t.Fatalf("Rebuild: %v", err)
	}
	due, err := index.Due(ctx, 1_000_000, 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("Due = (%+v, %v), want one task", due, err)
	}
	if err := index.Complete(ctx, []string{due[0].TaskID}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if _, err := index.Rebuild(ctx, src); err != nil {
		t.Fatalf("second Rebuild: %v", err)
	}
	if index.Len() != 1 {
		t.Fatalf("index holds %d tasks, want the completed task to come back", index.Len())
	}
}
