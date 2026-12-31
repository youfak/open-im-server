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
	"sort"
	"strconv"
	"sync"
)

// rebuildPageLimit bounds one page of a rebuild scan.
const rebuildPageLimit = 500

// Task is one expiry task of the rebuildable index. It is derived from an
// authoritative message expiry record and carries no message body.
type Task struct {
	// TaskID is the idempotency key of the task. It is derived from the
	// conversation, the sequence and the policy version only, so a rebuild
	// produces the same identifier and never creates a second task for one
	// message.
	TaskID         string
	ConversationID string
	Seq            int64
	// DueAtMs is the authoritative deadline in unix milliseconds.
	DueAtMs int64
	// PolicyVersion is the policy version that produced the deadline.
	PolicyVersion int64
}

// TaskIDFor returns the deterministic identifier of one expiry task.
//
// The decomposition is unambiguous: the sequence and the policy version are
// decimal numbers without a colon, so the last two fields always identify
// them and everything before them is the conversation. Two different
// (conversation, sequence, version) triples can therefore never produce the
// same identifier, whatever characters a conversation identifier contains.
func TaskIDFor(conversationID string, seq int64, policyVersion int64) string {
	return "expire:" + conversationID + ":" + strconv.FormatInt(seq, 10) + ":" + strconv.FormatInt(policyVersion, 10)
}

// NewTask derives the index task of one authoritative expiry record. An
// uninterpretable record is refused instead of indexed.
func NewTask(e Expiry) (Task, error) {
	if !e.Valid() {
		return Task{}, ErrInvalidArgument
	}
	return Task{
		TaskID:         TaskIDFor(e.conversationID, e.seq, e.policyVersion),
		ConversationID: e.conversationID,
		Seq:            e.seq,
		DueAtMs:        e.expiresAtMs,
		PolicyVersion:  e.policyVersion,
	}, nil
}

// validate refuses a task that cannot be interpreted or whose identifier does
// not match its own fields.
func (t Task) validate() error {
	if t.ConversationID == "" || t.Seq <= 0 || t.DueAtMs <= 0 || t.PolicyVersion <= 0 {
		return ErrInvalidArgument
	}
	if t.TaskID != TaskIDFor(t.ConversationID, t.Seq, t.PolicyVersion) {
		return ErrInvalidArgument
	}
	return nil
}

// ExpirySource yields the authoritative message expiry records of the message
// service. It never invents a record: it only reports what the messages
// actually carry.
type ExpirySource interface {
	// ScanExpiries returns one page of records and the cursor of the next page.
	// An empty next cursor ends the scan.
	ScanExpiries(ctx context.Context, cursor string, limit int) (records []Expiry, nextCursor string, err error)
}

// TaskIndex is the expiry task index managed by the message service.
//
// Rules:
//   - Add is idempotent: a task whose identifier already exists with
//     identical fields is a no-op, and one with different fields is refused
//     with ErrTaskConflict; a refused batch writes nothing at all;
//   - Due returns only tasks whose authoritative deadline has passed, ordered
//     by deadline then identifier, so a run is reproducible;
//   - Complete removes finished tasks and is idempotent;
//   - Rebuild reconstructs the index from the authoritative message expiry
//     records, so a lost index is recoverable; a record that cannot be
//     interpreted aborts the rebuild instead of indexing a guess.
//
// Rebuild only adds: it is not a mirror trim and never removes a task that the
// authoritative records no longer contain. A rebuild may therefore re-add a
// task that was already completed. That is safe: the deletion path re-reads
// the authoritative message and refuses a message that is no longer stored, so
// a resurrected task can only ever be completed again, never turned into a
// deletion.
type TaskIndex interface {
	Add(ctx context.Context, tasks []Task) error
	Due(ctx context.Context, nowMs int64, limit int) ([]Task, error)
	Complete(ctx context.Context, taskIDs []string) error
	Rebuild(ctx context.Context, src ExpirySource) (int, error)
}

// MemoryTaskIndex is the in-memory implementation. It exists so the rules can
// be asserted without a database; it is not a production index.
type MemoryTaskIndex struct {
	mu    sync.Mutex
	tasks map[string]Task
}

// NewMemoryTaskIndex returns an empty index.
func NewMemoryTaskIndex() *MemoryTaskIndex {
	return &MemoryTaskIndex{tasks: make(map[string]Task)}
}

// Add implements TaskIndex. The batch is refused as a whole: every task is
// validated and every conflict is detected before anything is written, so a
// refused batch leaves the index exactly as it was. A caller that receives an
// error may therefore retry the same batch without leaving a task behind that
// it believes was never accepted.
func (i *MemoryTaskIndex) Add(_ context.Context, tasks []Task) error {
	for _, t := range tasks {
		if err := t.validate(); err != nil {
			return err
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	seen := make(map[string]Task, len(tasks))
	for _, t := range tasks {
		if existing, ok := i.tasks[t.TaskID]; ok && existing != t {
			return ErrTaskConflict
		}
		if prior, ok := seen[t.TaskID]; ok && prior != t {
			// The batch itself carries the same identifier twice with different
			// fields, which is the same conflict as a replay against the index.
			return ErrTaskConflict
		}
		seen[t.TaskID] = t
	}
	for _, t := range tasks {
		i.tasks[t.TaskID] = t
	}
	return nil
}

// Due implements TaskIndex.
func (i *MemoryTaskIndex) Due(_ context.Context, nowMs int64, limit int) ([]Task, error) {
	if nowMs <= 0 || limit <= 0 {
		return nil, ErrInvalidArgument
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]Task, 0, len(i.tasks))
	for _, t := range i.tasks {
		if t.DueAtMs <= nowMs {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].DueAtMs != out[b].DueAtMs {
			return out[a].DueAtMs < out[b].DueAtMs
		}
		return out[a].TaskID < out[b].TaskID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Complete implements TaskIndex. An unknown identifier is a no-op, so a
// retried completion never fails.
func (i *MemoryTaskIndex) Complete(_ context.Context, taskIDs []string) error {
	for _, id := range taskIDs {
		if id == "" {
			return ErrInvalidArgument
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, id := range taskIDs {
		delete(i.tasks, id)
	}
	return nil
}

// Rebuild implements TaskIndex.
func (i *MemoryTaskIndex) Rebuild(ctx context.Context, src ExpirySource) (int, error) {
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
			before := i.size()
			if err := i.Add(ctx, tasks); err != nil {
				return 0, err
			}
			added += i.size() - before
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

// size reports how many tasks the index holds.
func (i *MemoryTaskIndex) size() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.tasks)
}

// Len reports how many tasks the index holds.
func (i *MemoryTaskIndex) Len() int { return i.size() }
