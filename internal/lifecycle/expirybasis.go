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

import "errors"

// ErrGCTaskNotAllowed means a GC task was requested from a decision that did
// not authorize a tombstone-backed physical deletion.
var ErrGCTaskNotAllowed = errors.New("lifecycle: GC task requires an allowed decision that mandates a tombstone")

// ErrTombstoneNotPersisted means a GC task was requested without the result of
// a persisted tombstone. A physical cleanup must never run before the tombstone
// is committed (ADR 0021 §4.4, §12.3).
var ErrTombstoneNotPersisted = errors.New("lifecycle: GC task requires a persisted tombstone result")

// ExpiryBasisParams carries the server-resolved policy evidence for
// ActionAutoExpire. Nothing in it may be copied from a client request or from a
// caller supplied timestamp: the policy version, retention window, conversation
// identity, authoritative deadline, server clock and task identifier all come
// from server state (ADR 0021 §11.3, §12.4).
type ExpiryBasisParams struct {
	PolicyVersion           int64
	RetentionMs             int64
	ConversationID          string
	ConversationKind        ConversationKind
	AuthoritativeDeadlineMs int64
	NowMs                   int64
	Scope                   Scope
	TaskID                  string
}

// ExpiryBasis is the immutable policy evidence of an expiry decision. Its
// fields are unexported so a request payload cannot populate them directly; the
// server builds it with NewExpiryBasis.
type ExpiryBasis struct {
	policyVersion           int64
	retentionMs             int64
	conversationID          string
	conversationKind        ConversationKind
	authoritativeDeadlineMs int64
	nowMs                   int64
	scope                   Scope
	taskID                  string
}

// NewExpiryBasis builds the server-resolved expiry basis. It performs no
// validation: the policy still verifies every item and refuses what is missing,
// so an incomplete basis fails closed instead of being repaired here.
func NewExpiryBasis(p ExpiryBasisParams) ExpiryBasis {
	return ExpiryBasis{
		policyVersion:           p.PolicyVersion,
		retentionMs:             p.RetentionMs,
		conversationID:          p.ConversationID,
		conversationKind:        p.ConversationKind,
		authoritativeDeadlineMs: p.AuthoritativeDeadlineMs,
		nowMs:                   p.NowMs,
		scope:                   p.Scope,
		taskID:                  p.TaskID,
	}
}

// gcTaskProof is the unforgeable marker on a GCTask.
type gcTaskProof struct{}

var issuedGCTaskProof = &gcTaskProof{}

// GCTask is an already generated deletion task that the restricted GC executor
// may apply. Its fields are unexported and it can only be produced by
// IssueGCTask, so a GC executor cannot invent a deletion range or scope.
type GCTask struct {
	operationID    string
	conversationID string
	scope          Scope
	seqs           []int64
	deleteVersion  int64
	proof          *gcTaskProof
}

// Valid reports whether the task was issued by IssueGCTask with a usable scope
// and a non-empty target set.
func (t GCTask) Valid() bool {
	return t.proof == issuedGCTaskProof &&
		t.operationID != "" &&
		t.conversationID != "" &&
		t.scope == ScopeForEveryone &&
		t.deleteVersion > 0 &&
		len(t.seqs) > 0
}

// DeleteVersion reports the tombstone version this task was generated from. It
// is the evidence that the tombstone was persisted before the task existed.
func (t GCTask) DeleteVersion() int64 { return t.deleteVersion }

// OperationID reports the idempotency key of the generated task.
func (t GCTask) OperationID() string { return t.operationID }

// ConversationID reports the conversation the task was generated for.
func (t GCTask) ConversationID() string { return t.conversationID }

// Scope reports the deletion scope of the generated task.
func (t GCTask) Scope() Scope { return t.scope }

// Seqs returns a copy of the sequences of the task. The copy keeps a caller
// from mutating the task through the returned slice.
func (t GCTask) Seqs() []int64 {
	out := make([]int64, len(t.seqs))
	copy(out, t.seqs)
	return out
}

// IssueGCTask turns an allowed, tombstone-mandating decision into an
// executable GC task. A refused decision or one that does not mandate a
// tombstone cannot produce a task, and neither can a decision without the
// result of a persisted tombstone: physical cleanup must never run without a
// committed tombstone (ADR 0021 §4.4, §12.3). The caller must pass the Result
// returned by Store.Append, and only after that append succeeded.
func IssueGCTask(decision AuthzDecision, persisted Result, operationID, conversationID string, scope Scope, seqs []int64) (GCTask, error) {
	if !decision.Allowed || !decision.RequiresTombstone {
		return GCTask{}, ErrGCTaskNotAllowed
	}
	if persisted.DeleteVersion <= 0 {
		return GCTask{}, ErrTombstoneNotPersisted
	}
	if operationID == "" || conversationID == "" || scope != ScopeForEveryone || len(seqs) == 0 {
		return GCTask{}, ErrInvalidArgument
	}
	for _, seq := range seqs {
		if seq <= 0 {
			return GCTask{}, ErrInvalidArgument
		}
	}
	copied := make([]int64, len(seqs))
	copy(copied, seqs)
	return GCTask{
		operationID:    operationID,
		conversationID: conversationID,
		scope:          scope,
		seqs:           copied,
		deleteVersion:  persisted.DeleteVersion,
		proof:          issuedGCTaskProof,
	}, nil
}
