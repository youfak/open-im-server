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

// This file implements the domain separated recovery states approved by the
// maintainer decision of 2027-01-01 (DEC-81 B5).
//
// The four approved internal states are BLOCKED_AUDIT_UNAVAILABLE,
// PAUSED_AUDIT_FAILURE, DELETION_AUDIT_UNKNOWN_OUTCOME and RECONCILING. They
// are internal only: no public error code is added, and the client keeps
// following DEC-47 (DEC-81 B4 and B5).
//
// Four properties are deliberate.
//
//   - The business execution result and the audit result are recorded
//     separately. An audit record that says an operation was authorized and a
//     storage call that removed nothing are two different facts and are never
//     merged into one "success".
//   - The server verifies the execution result itself. Nothing a client
//     reports is ever a source of a business outcome.
//   - No permanent denial lock exists. A state is derived from the check that
//     just ran and is never stored, so a deployment that recovers is
//     evaluated again from scratch and every execution condition is verified
//     again.
//   - Nothing here is persisted. The complete evidence model has to be
//     decided before persistence is wired (DEC-81 B7), so a record built here
//     is a redacted diagnostic value and not evidence.

// ExecutionState is the internal domain state of one irreversible deletion.
type ExecutionState int

const (
	// ExecutionStateNone means no approved recovery state applies. It is not
	// one of the four approved states and must never be reported as one.
	ExecutionStateNone ExecutionState = iota
	// ExecutionStateBlockedAuditUnavailable is BLOCKED_AUDIT_UNAVAILABLE.
	ExecutionStateBlockedAuditUnavailable
	// ExecutionStatePausedAuditFailure is PAUSED_AUDIT_FAILURE.
	ExecutionStatePausedAuditFailure
	// ExecutionStateDeletionAuditUnknownOutcome is
	// DELETION_AUDIT_UNKNOWN_OUTCOME.
	ExecutionStateDeletionAuditUnknownOutcome
	// ExecutionStateReconciling is RECONCILING.
	ExecutionStateReconciling
)

// String returns the internal name of a state. The four approved states
// return their approved name verbatim.
func (s ExecutionState) String() string {
	switch s {
	case ExecutionStateBlockedAuditUnavailable:
		return "BLOCKED_AUDIT_UNAVAILABLE"
	case ExecutionStatePausedAuditFailure:
		return "PAUSED_AUDIT_FAILURE"
	case ExecutionStateDeletionAuditUnknownOutcome:
		return "DELETION_AUDIT_UNKNOWN_OUTCOME"
	case ExecutionStateReconciling:
		return "RECONCILING"
	default:
		return "none"
	}
}

// AuditOutcome is what the audit side of one operation concluded. It is
// recorded separately from the business execution result.
type AuditOutcome int

const (
	// AuditOutcomeNotAttempted means no audit write was attempted, because
	// the request was refused before the audit stage.
	AuditOutcomeNotAttempted AuditOutcome = iota
	// AuditOutcomePersisted means a new record was confirmed at the approved
	// durability level.
	AuditOutcomePersisted
	// AuditOutcomePersistFailed means the write definitely did not happen.
	AuditOutcomePersistFailed
	// AuditOutcomeNotDurable means the record was written without the
	// approved durability confirmation.
	AuditOutcomeNotDurable
	// AuditOutcomeUnknown means the outcome could not be determined.
	AuditOutcomeUnknown
	// AuditOutcomeConflict means the audit identity was reused with different
	// parameters.
	AuditOutcomeConflict
	// AuditOutcomeDuplicate means the audit identity already existed with an
	// identical request fingerprint.
	AuditOutcomeDuplicate
)

// String returns the internal name of an audit outcome.
func (o AuditOutcome) String() string {
	switch o {
	case AuditOutcomePersisted:
		return "persisted"
	case AuditOutcomePersistFailed:
		return "persist_failed"
	case AuditOutcomeNotDurable:
		return "not_durable"
	case AuditOutcomeUnknown:
		return "unknown"
	case AuditOutcomeConflict:
		return "conflict"
	case AuditOutcomeDuplicate:
		return "duplicate"
	default:
		return "not_attempted"
	}
}

// BusinessExecutionOutcome is what the server itself verified about the
// irreversible storage operation.
//
// There is deliberately no "definitely failed" value: no storage layer today
// proves that a call which returned an error removed nothing, so recording
// one would be an unverified claim.
type BusinessExecutionOutcome int

const (
	// BusinessNotExecuted means the gate refused before any irreversible
	// storage call, or the server proved that no irreversible call was made.
	BusinessNotExecuted BusinessExecutionOutcome = iota
	// BusinessExecuted means the storage call returned without an error.
	BusinessExecuted
	// BusinessExecutionUnknown means the effect of the storage call cannot be
	// proven.
	BusinessExecutionUnknown
	// BusinessExecutionPartial means a multi step operation removed part of
	// its targets and then stopped.
	BusinessExecutionPartial
)

// String returns the internal name of a business execution outcome.
func (b BusinessExecutionOutcome) String() string {
	switch b {
	case BusinessExecuted:
		return "executed"
	case BusinessExecutionUnknown:
		return "unknown"
	case BusinessExecutionPartial:
		return "partial"
	default:
		return "not_executed"
	}
}

// BusinessOutcomeFromError classifies one irreversible storage call.
//
// A call that returned without an error is recorded as executed. A call that
// returned an error is recorded as unknown and never as a definite failure:
// the server cannot prove that a failed call removed nothing, and an
// unverified "nothing happened" would let a later reconciliation trust a false
// record.
func BusinessOutcomeFromError(err error) BusinessExecutionOutcome {
	if err == nil {
		return BusinessExecuted
	}
	return BusinessExecutionUnknown
}

// statePrecedence is the fixed precedence of the approved states. A decision
// that failed several conditions reports the state that blocks the most.
var statePrecedence = []struct {
	reason ExecutionRefusalReason
	state  ExecutionState
}{
	{ExecutionAuditSinkUnavailable, ExecutionStateBlockedAuditUnavailable},
	{ExecutionAuditOutcomeUnknown, ExecutionStateDeletionAuditUnknownOutcome},
	{ExecutionAuditPersistFailed, ExecutionStatePausedAuditFailure},
	{ExecutionAuditNotDurable, ExecutionStatePausedAuditFailure},
	{ExecutionPriorStateUnknown, ExecutionStateReconciling},
	{ExecutionTombstoneDuplicate, ExecutionStateReconciling},
	{ExecutionAuditConflict, ExecutionStateReconciling},
}

// ExecutionStateOfDecision derives the approved state of a refused decision.
//
// Only the conditions the maintainer named map onto the four approved states.
// A refusal of identity, permission, reason, target or tombstone evidence is
// a request scoped refusal and reports no recovery state: it is not a
// deployment state and must not be presented as one.
func ExecutionStateOfDecision(d ExecutionDecision) ExecutionState {
	if d.Allowed {
		return ExecutionStateNone
	}
	for _, p := range statePrecedence {
		for _, r := range d.Reasons {
			if r == p.reason {
				return p.state
			}
		}
	}
	return ExecutionStateNone
}

// ExecutionOutcomeRecord holds the business execution result and the audit
// result of one irreversible operation separately.
type ExecutionOutcomeRecord struct {
	State          ExecutionState
	Business       BusinessExecutionOutcome
	Audit          AuditOutcome
	Allowed        bool
	Action         Action
	Scope          Scope
	Reason         Reason
	ActorUserID    string
	ConversationID string
	OperationID    string
	AuditTraceID   string
	TargetCount    int
}

// NewExecutionOutcomeRecord builds the record of one operation.
//
// The business outcome must be what the server itself observed from its own
// storage call. A client reported outcome must never be passed here. The
// constructor never rewrites what the caller reported: a record whose two
// results diverge keeps both facts and is marked for reconciliation.
func NewExecutionOutcomeRecord(req ExecutionRequest, d ExecutionDecision, business BusinessExecutionOutcome) ExecutionOutcomeRecord {
	rec := ExecutionOutcomeRecord{
		Business:       business,
		Audit:          d.Audit,
		Allowed:        d.Allowed,
		Action:         req.Action,
		Scope:          req.Scope,
		Reason:         req.Reason,
		ActorUserID:    req.Actor.UserID(),
		ConversationID: req.ConversationID,
		OperationID:    req.OperationID,
		AuditTraceID:   req.AuditTraceID,
		TargetCount:    len(req.Targets),
	}
	switch {
	case !d.Allowed && business == BusinessNotExecuted:
		rec.State = ExecutionStateOfDecision(d)
	case !d.Allowed:
		// A refused decision with a reported execution is a divergence between
		// the two recorded results and must be reconciled.
		rec.State = ExecutionStateReconciling
	case business == BusinessExecuted:
		rec.State = ExecutionStateNone
	default:
		// An allowed operation whose effect is unknown, partial or never
		// executed cannot be reported as a verified success.
		rec.State = ExecutionStateReconciling
	}
	return rec
}

// Divergent reports that the two recorded results do not describe one
// verified success.
func (r ExecutionOutcomeRecord) Divergent() bool {
	if r.Allowed {
		return r.Business != BusinessExecuted
	}
	return r.Business != BusinessNotExecuted
}

// ExecutionOutcomeLogFields returns the redacted diagnostic fields of one
// outcome record. It carries identifiers and classifications only: no message
// body, no ciphertext, no token, no private key and no attachment secret
// (DEC-81 B4).
func ExecutionOutcomeLogFields(rec ExecutionOutcomeRecord) []any {
	return []any{
		"action", int(rec.Action),
		"scope", int(rec.Scope),
		"reason", int(rec.Reason),
		"actorUserID", rec.ActorUserID,
		"conversationID", rec.ConversationID,
		"operationID", rec.OperationID,
		"auditTraceID", rec.AuditTraceID,
		"targetCount", rec.TargetCount,
		"allowed", rec.Allowed,
		"state", rec.State.String(),
		"businessOutcome", rec.Business.String(),
		"auditOutcome", rec.Audit.String(),
		"divergent", rec.Divergent(),
	}
}
