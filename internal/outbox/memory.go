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

package outbox

import (
	"context"
	"sort"
	"sync"
)

// memoryKey is the comparable form of a business key.
type memoryKey struct {
	tenant       string
	send         string
	conversation string
	client       string
}

func memoryKeyOf(key Key) memoryKey {
	return memoryKey{
		tenant:       key.TenantID,
		send:         key.SendID,
		conversation: key.ConversationID,
		client:       key.ClientMsgID,
	}
}

// Memory is an in-memory implementation of Outbox.
//
// It exists so the rules of the interface can be exercised by tests without a
// database, and it must enforce exactly the same rules as the Mongo
// implementation. It is not a production outbox: nothing survives a restart,
// and a single process cannot be a deployment.
type Memory struct {
	mu    sync.Mutex
	tasks map[memoryKey]*Task
}

// NewMemory returns an empty in-memory outbox.
func NewMemory() (*Memory, error) {
	return &Memory{tasks: make(map[memoryKey]*Task)}, nil
}

func (m *Memory) Enqueue(ctx context.Context, req EnqueueRequest) (*EnqueueResult, error) {
	digest, err := normalizeEnqueue(req)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	key := memoryKeyOf(req.Key)
	if existing, ok := m.tasks[key]; ok {
		if existing.EnvelopeDigest != digest {
			return nil, ErrConflict
		}
		return &EnqueueResult{Task: cloneTask(existing), Created: false}, nil
	}
	task := &Task{
		Key:            req.Key,
		Envelope:       req.Envelope.Clone(),
		EnvelopeDigest: digest,
		State:          StatePending,
		NextAttemptAt:  req.NowMs,
		CreatedAt:      req.NowMs,
		UpdatedAt:      req.NowMs,
	}
	m.tasks[key] = task
	return &EnqueueResult{Task: cloneTask(task), Created: true}, nil
}

func (m *Memory) Get(ctx context.Context, key Key) (*Task, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneTask(task), nil
}

func (m *Memory) Acquire(ctx context.Context, key Key, owner string, nowMs, leaseMs int64) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}
	if leaseMs < 0 {
		return false, ErrInvalidRequest
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return false, ErrNotFound
	}
	if task.State != StatePending {
		return false, ErrNotPending
	}
	if !leaseFree(task, owner, nowMs) {
		return false, nil
	}
	task.LeaseOwner = owner
	task.LeaseUntil = nowMs + leaseMs
	return true, nil
}

func (m *Memory) MarkPublishStarted(ctx context.Context, key Key, owner string, nowMs int64) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateNow(nowMs); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return ErrNotFound
	}
	if task.State != StatePending {
		return ErrNotPending
	}
	if task.LeaseOwner != owner {
		return ErrLeaseLost
	}
	if task.PublishStartedAt != 0 {
		return nil
	}
	task.PublishStartedAt = nowMs
	return nil
}

func (m *Memory) ClaimDue(ctx context.Context, nowMs, leaseMs int64, owner string, limit int) ([]*Task, error) {
	if err := validateNow(nowMs); err != nil {
		return nil, err
	}
	if err := validateOwner(owner); err != nil {
		return nil, err
	}
	if leaseMs < 0 || limit <= 0 {
		return nil, ErrInvalidRequest
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	candidates := make([]*Task, 0, len(m.tasks))
	for _, task := range m.tasks {
		if task.State != StatePending || task.NextAttemptAt > nowMs {
			continue
		}
		if !leaseFree(task, owner, nowMs) {
			continue
		}
		candidates = append(candidates, task)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].CreatedAt != candidates[j].CreatedAt {
			return candidates[i].CreatedAt < candidates[j].CreatedAt
		}
		return candidates[i].EnvelopeDigest < candidates[j].EnvelopeDigest
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	claimed := make([]*Task, 0, len(candidates))
	for _, task := range candidates {
		task.LeaseOwner = owner
		task.LeaseUntil = nowMs + leaseMs
		claimed = append(claimed, cloneTask(task))
	}
	return claimed, nil
}

func (m *Memory) MarkPublished(ctx context.Context, key Key, owner string, nowMs int64) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return false, ErrNotFound
	}
	if task.State == StatePublished {
		return false, nil
	}
	if task.State != StatePending {
		return false, ErrNotPending
	}
	if task.LeaseOwner != owner {
		return false, ErrLeaseLost
	}
	task.State = StatePublished
	task.PublishedAt = nowMs
	task.UpdatedAt = nowMs
	finish(task)
	return true, nil
}

func (m *Memory) MarkCancelled(ctx context.Context, key Key, owner string, nowMs int64, reason string) (bool, error) {
	if err := validateKey(key); err != nil {
		return false, err
	}
	if err := validateOwner(owner); err != nil {
		return false, err
	}
	if err := validateNow(nowMs); err != nil {
		return false, err
	}
	if len(reason) > MaxCancelReasonBytes {
		return false, ErrInvalidRequest
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return false, ErrNotFound
	}
	if task.State == StateCancelled {
		return false, nil
	}
	if task.State != StatePending {
		return false, ErrNotPending
	}
	if task.LeaseOwner != owner {
		return false, ErrLeaseLost
	}
	task.State = StateCancelled
	task.CancelledAt = nowMs
	task.CancelReason = reason
	task.UpdatedAt = nowMs
	finish(task)
	return true, nil
}

func (m *Memory) RetryLater(ctx context.Context, key Key, owner string, nowMs, nextAttemptAt int64, lastError string) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if err := validateOwner(owner); err != nil {
		return err
	}
	if err := validateNow(nowMs); err != nil {
		return err
	}
	if nextAttemptAt < nowMs || len(lastError) > MaxLastErrorBytes {
		return ErrInvalidRequest
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	task, ok := m.tasks[memoryKeyOf(key)]
	if !ok {
		return ErrNotFound
	}
	if task.State != StatePending {
		return ErrNotPending
	}
	if task.LeaseOwner != owner {
		return ErrLeaseLost
	}
	task.Attempts++
	task.NextAttemptAt = nextAttemptAt
	task.LastError = lastError
	task.UpdatedAt = nowMs
	task.LeaseOwner = ""
	task.LeaseUntil = 0
	return nil
}

func (m *Memory) CountPending(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var pending int64
	for _, task := range m.tasks {
		if task.State == StatePending {
			pending++
		}
	}
	return pending, nil
}

func (m *Memory) Close(ctx context.Context) error { return nil }

// leaseFree reports whether owner may take the lease of a task at nowMs. A
// lease that already expired belongs to a worker that may be dead, so it can
// be taken over.
func leaseFree(task *Task, owner string, nowMs int64) bool {
	return task.LeaseOwner == "" || task.LeaseOwner == owner || task.LeaseUntil <= nowMs
}

// finish removes what a finished task must not keep: the ciphertext envelope
// and the lease.
func finish(task *Task) {
	task.Envelope = Envelope{}
	task.LeaseOwner = ""
	task.LeaseUntil = 0
}
