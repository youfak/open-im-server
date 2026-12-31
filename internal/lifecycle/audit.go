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

// AuditRecord is the audit entry of one deletion authorization decision.
//
// It records the action, the deletion reason, the deletion scope, the operation
// identifier, the actor identity and the result (allowed or refused, with the
// reason and the first denied sequence).
//
// This slice defines the record and the function that fills it only. There is
// NO persistence here: storing, shipping or querying audit records belongs to
// a later wiring slice (T5.10 slice B). A record built here is not evidence of
// anything until that persistence exists.
type AuditRecord struct {
	Action       Action
	DeleteReason Reason
	Scope        Scope
	OperationID  string
	// Actor is the actor class. ActorUserID is the account for a user or IM
	// administrator actor and empty for a system or GC executor actor.
	Actor             ActorType
	ActorUserID       string
	Allowed           bool
	AuthzReason       AuthzReason
	DeniedSeq         int64
	RequiresTombstone bool
	// ConversationID and TargetSeqs identify what the operation targeted.
	ConversationID string
	TargetSeqs     []int64
	// AdminGrant is the explicit permission evidence of an administrative
	// operation and is the zero value for every other action.
	AdminGrant Grant
	// RevokeKind distinguishes a self revocation, a group manager revocation
	// and a system administrator revocation.
	RevokeKind RevokeKind
	// AuditTraceID correlates the record with logs and storage writes. An
	// administrative revocation must carry one.
	AuditTraceID string
	// AtMs is the server time of the decision in unix milliseconds.
	AtMs int64
}

// NewAuditRecord fills an audit record from the request and its decision. It
// performs no persistence and no I/O, and leaves the server time and the
// audit trace identifier unset.
func NewAuditRecord(req Request, decision AuthzDecision) AuditRecord {
	return NewAuditRecordAt(req, decision, 0, "")
}

// NewAuditRecordAt fills an audit record together with the server time and
// the audit trace identifier. It performs no persistence and no I/O.
func NewAuditRecordAt(req Request, decision AuthzDecision, atMs int64, auditTraceID string) AuditRecord {
	seqs := make([]int64, 0, len(req.Targets))
	for _, t := range req.Targets {
		seqs = append(seqs, t.Seq)
	}
	return AuditRecord{
		Action:            req.Action,
		DeleteReason:      req.Reason,
		Scope:             req.Scope,
		OperationID:       req.OperationID,
		Actor:             req.Actor.Kind(),
		ActorUserID:       req.Actor.UserID(),
		Allowed:           decision.Allowed,
		AuthzReason:       decision.Reason,
		DeniedSeq:         decision.DeniedSeq,
		RequiresTombstone: decision.RequiresTombstone,
		ConversationID:    req.ConversationID,
		TargetSeqs:        seqs,
		AdminGrant:        req.AdminGrant,
		RevokeKind:        decision.RevokeKind,
		AuditTraceID:      auditTraceID,
		AtMs:              atMs,
	}
}
