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
)

// This file is the second stage of the two stage deletion gate (maintainer
// decision 2027-01-01, DEC-81 B1).
//
// Stage one is the authorization decision of Authorize: identity, permission,
// deletion reason, operation identifier and the audit conditions. Stage two is
// this gate, which may still refuse an authorized request immediately before
// an irreversible storage operation. A refusal of either stage stops the
// operation; the gate never widens what stage one allowed.
//
// The gate is fail closed by construction: every condition it cannot verify is
// a refusal. It reports EVERY failed condition instead of only the first one,
// so a diagnostic cannot hide a second blocker behind the first.
//
// Nothing in this file performs an irreversible operation, and nothing in this
// file claims that a security problem is solved. A deployment that has no
// durable audit sink refuses every irreversible deletion; that is a temporary
// blocking state the maintainer authorized (DEC-81 B1, supplement 5), not a
// fix, and the legitimate deletion path must keep being implemented.

// ExecutionRefusalReason is the precise internal classification of a stage two
// refusal. It is internal only: no public error code is invented for it
// (maintainer decision 2027-01-01, DEC-81 B4).
type ExecutionRefusalReason int

const (
	// ExecutionAllowed is the zero value of an allowed decision.
	ExecutionAllowed ExecutionRefusalReason = iota
	// ExecutionGateNotConfigured means no gate was installed at all.
	ExecutionGateNotConfigured
	// ExecutionAuthorizationNotAllowed means the stage one decision did not
	// allow the operation, so stage two must not proceed.
	ExecutionAuthorizationNotAllowed
	// ExecutionActorNotVerified means the actor is not a server built
	// identity of this package.
	ExecutionActorNotVerified
	// ExecutionPermissionNotRegistered means the action requires a
	// fine-grained administrative permission that is not registered, so no
	// grant can exist for it.
	ExecutionPermissionNotRegistered
	// ExecutionPermissionNotGranted means the account does not hold the
	// permission the action requires.
	ExecutionPermissionNotGranted
	// ExecutionIdempotencyKeyMissing means the operation carries no
	// idempotency key.
	ExecutionIdempotencyKeyMissing
	// ExecutionReasonUnknown means the deletion reason is not a known value,
	// so the evidence could not describe why the message was removed.
	ExecutionReasonUnknown
	// ExecutionTargetsMissing means the operation names no target.
	ExecutionTargetsMissing
	// ExecutionTargetNotFound means at least one target could not be read, so
	// what would be removed cannot be verified.
	ExecutionTargetNotFound
	// ExecutionAuditTraceIDMissing means an administrative operation carries
	// no audit trace identifier.
	ExecutionAuditTraceIDMissing
	// ExecutionTombstoneNotAppended means the deletion evidence was not
	// recorded before the irreversible operation.
	ExecutionTombstoneNotAppended
	// ExecutionTombstoneNotDurable means the ledger append was not confirmed
	// at the approved durability level. An append that returned without error
	// is not a durability confirmation.
	ExecutionTombstoneNotDurable
	// ExecutionTombstoneDuplicate means the ledger already held this
	// operation identifier. The ledger does not record whether the physical
	// deletion already ran, so repeating it cannot be proven safe.
	ExecutionTombstoneDuplicate
	// ExecutionAuditSinkUnavailable means the deployment has no durable audit
	// sink at all.
	ExecutionAuditSinkUnavailable
	// ExecutionAuditPersistFailed means the audit write failed definitely.
	ExecutionAuditPersistFailed
	// ExecutionAuditNotDurable means the audit record was written without the
	// approved durability confirmation.
	ExecutionAuditNotDurable
	// ExecutionAuditOutcomeUnknown means the audit write outcome is unknown
	// (timeout, lost response, unconfirmed commit). An unknown outcome is
	// never treated as a success and never as a failure.
	ExecutionAuditOutcomeUnknown
	// ExecutionAuditConflict means the audit identity was already used with
	// different parameters.
	ExecutionAuditConflict
	// ExecutionPriorStateUnknown means an idempotent hit was reported without
	// a verifiable prior execution state.
	ExecutionPriorStateUnknown
	// ExecutionAlreadyExecuted means the operation already executed, so it
	// must not be executed again.
	ExecutionAlreadyExecuted
)

// String returns the stable internal name of a refusal reason. It is used in
// diagnostics only and never in a public error code.
func (r ExecutionRefusalReason) String() string {
	switch r {
	case ExecutionAllowed:
		return "allowed"
	case ExecutionGateNotConfigured:
		return "gate_not_configured"
	case ExecutionAuthorizationNotAllowed:
		return "authorization_not_allowed"
	case ExecutionActorNotVerified:
		return "actor_not_verified"
	case ExecutionPermissionNotRegistered:
		return "permission_not_registered"
	case ExecutionPermissionNotGranted:
		return "permission_not_granted"
	case ExecutionIdempotencyKeyMissing:
		return "idempotency_key_missing"
	case ExecutionReasonUnknown:
		return "reason_unknown"
	case ExecutionTargetsMissing:
		return "targets_missing"
	case ExecutionTargetNotFound:
		return "target_not_found"
	case ExecutionAuditTraceIDMissing:
		return "audit_trace_id_missing"
	case ExecutionTombstoneNotAppended:
		return "tombstone_not_appended"
	case ExecutionTombstoneNotDurable:
		return "tombstone_not_durable"
	case ExecutionTombstoneDuplicate:
		return "tombstone_duplicate"
	case ExecutionAuditSinkUnavailable:
		return "audit_sink_unavailable"
	case ExecutionAuditPersistFailed:
		return "audit_persist_failed"
	case ExecutionAuditNotDurable:
		return "audit_not_durable"
	case ExecutionAuditOutcomeUnknown:
		return "audit_outcome_unknown"
	case ExecutionAuditConflict:
		return "audit_conflict"
	case ExecutionPriorStateUnknown:
		return "prior_state_unknown"
	case ExecutionAlreadyExecuted:
		return "already_executed"
	default:
		return "unknown"
	}
}

// AuditPersistOutcome is what one durable audit write concluded.
type AuditPersistOutcome int

const (
	// AuditPersistConfirmed means a new record was written.
	AuditPersistConfirmed AuditPersistOutcome = iota
	// AuditPersistDuplicate means the audit identity already existed with an
	// identical request fingerprint. It is never a success on its own: the
	// prior execution state must be verified as well.
	AuditPersistDuplicate
	// AuditPersistConflict means the audit identity already existed with
	// different parameters. The existing record must never be overwritten.
	AuditPersistConflict
	// AuditPersistUnknown means the outcome could not be determined.
	AuditPersistUnknown
	// AuditPersistFailed means the write definitely did not happen.
	AuditPersistFailed
)

// AuditPriorState is the execution state of an already recorded audit identity.
type AuditPriorState int

const (
	// AuditPriorUnknown means the prior state could not be verified.
	AuditPriorUnknown AuditPriorState = iota
	// AuditPriorNotStarted means the recorded operation has not executed yet.
	AuditPriorNotStarted
	// AuditPriorCompleted means the recorded operation already executed.
	AuditPriorCompleted
)

// AuditPersistResult is the result of one durable audit write.
type AuditPersistResult struct {
	Outcome AuditPersistOutcome
	// Durable is true only when the write was confirmed at the approved
	// durability level. A plain read back, a health probe or an ordinary log
	// line is not a durability confirmation.
	Durable bool
	// Prior is the execution state of an already recorded identity. It is
	// meaningful only for AuditPersistDuplicate.
	Prior AuditPriorState
}

// Errors a durable audit sink may return so the gate can classify them.
var (
	// ErrAuditOutcomeUnknown means the write outcome is unknown.
	ErrAuditOutcomeUnknown = errors.New("lifecycle: audit persistence outcome is unknown")
	// ErrAuditNotDurable means the record did not meet the approved durability
	// confirmation.
	ErrAuditNotDurable = errors.New("lifecycle: audit record is not confirmed durable")
	// ErrAuditConflict means the audit identity was reused with different
	// parameters.
	ErrAuditConflict = errors.New("lifecycle: audit identity reused with different parameters")
)

// DurableAuditSink persists one audit record before an irreversible operation
// and reports only what it can prove.
//
// The requirements are stated by the maintainer decision of 2027-01-01
// (DEC-81 B3): the record must be confirmed at the approved durability level;
// a connection failure, an unavailable required replica set capability, a
// write timeout and an unknown commit outcome must never be reported as a
// success; a duplicate key may be reused only after the original record, the
// request fingerprint and the persistence state were verified to match; a
// silent downgrade, an ordinary log line or a health probe must never stand in
// for a durable write.
//
// No implementation exists yet. The evidence model has to be decided before
// persistence is wired (DEC-81 B7), so this interface is the contract the gate
// requires, not a claim that the capability exists.
type DurableAuditSink interface {
	Persist(ctx context.Context, rec AuditRecord) (AuditPersistResult, error)
}

// ExecutionRequest is the input of the stage two gate.
type ExecutionRequest struct {
	Action           Action
	Actor            Actor
	Scope            Scope
	Reason           Reason
	ConversationID   string
	ConversationKind ConversationKind
	Targets          []Target
	// OperationID is the idempotency key of the operation.
	OperationID string
	// AuditTraceID correlates the operation with its audit record.
	AuditTraceID string
	// Authorization is the stage one decision. The gate never re-decides it
	// and never widens it.
	Authorization AuthzDecision
	// TombstoneAppended reports that the deletion evidence append returned
	// without an error.
	TombstoneAppended bool
	// TombstoneDurable reports that the append was confirmed at the approved
	// durability level. No ledger reports this today, so a caller must pass
	// false instead of assuming it.
	TombstoneDurable bool
	// TombstoneDuplicate reports that the ledger already held this operation
	// identifier with identical parameters.
	TombstoneDuplicate bool
	// AuditRecord is the record the sink must persist before execution.
	AuditRecord AuditRecord
}

// ExecutionDecision is the result of the stage two gate.
type ExecutionDecision struct {
	Allowed bool
	// Reason is the first failed condition. Reasons holds every failed
	// condition, so no blocker is hidden behind another one.
	Reason  ExecutionRefusalReason
	Reasons []ExecutionRefusalReason
	// AuditPersisted reports that a durable audit record was confirmed.
	AuditPersisted bool
	// State is the internal domain state of this check (DEC-81 B5). It is
	// derived from the check that just ran and is never stored, so it can
	// never become a permanent denial lock.
	State ExecutionState
	// Audit is what the audit write concluded. It is recorded separately
	// from the business execution result (DEC-81 B5).
	Audit AuditOutcome
}

// ExecutionGate is the stage two gate of an irreversible deletion.
type ExecutionGate interface {
	Check(ctx context.Context, req ExecutionRequest) ExecutionDecision
}

type executionGate struct {
	sink   DurableAuditSink
	grants GrantVerifier
}

// NewExecutionGate returns a gate over a durable audit sink and a grant
// verifier. A nil sink or a nil verifier is accepted and refuses every
// request: an unconfigured deployment must not perform an irreversible
// deletion.
func NewExecutionGate(sink DurableAuditSink, grants GrantVerifier) ExecutionGate {
	return &executionGate{sink: sink, grants: grants}
}

// FailClosedExecutionGate returns the gate of a deployment that has no durable
// audit sink yet. It refuses every irreversible deletion and writes nothing.
func FailClosedExecutionGate() ExecutionGate {
	return NewExecutionGate(nil, nil)
}

// CheckExecution runs gate, or refuses when no gate is installed at all.
func CheckExecution(ctx context.Context, gate ExecutionGate, req ExecutionRequest) ExecutionDecision {
	if gate == nil {
		return finalizeDecision(ExecutionDecision{
			Reason:  ExecutionGateNotConfigured,
			Reasons: []ExecutionRefusalReason{ExecutionGateNotConfigured},
		})
	}
	return gate.Check(ctx, req)
}

// requiresFineGrainedPermission reports whether an action may only execute
// with an explicitly granted fine-grained administrative permission.
func requiresFineGrainedPermission(a Action) bool {
	switch a {
	case ActionAdminPhysicalDelete, ActionAdminRevoke:
		return true
	default:
		return false
	}
}

// requiredExecutionPermission resolves the permission an administrative action
// requires.
//
// ActionAdminPhysicalDelete has none: permissionRegistry holds only
// im.message.revoke. Registering a physical delete permission is a new
// authorization boundary that the maintainer has not decided yet, so the
// action reports "not registered" and is refused. The name of such a
// permission is deliberately not invented here.
func requiredExecutionPermission(a Action) (Permission, bool) {
	switch a {
	case ActionAdminRevoke:
		return PermissionMessageRevoke, true
	default:
		return "", false
	}
}

// requiresAuditTraceID reports whether an action must carry an audit trace
// identifier.
func requiresAuditTraceID(a Action) bool {
	switch a {
	case ActionAdminPhysicalDelete, ActionAdminRevoke:
		return true
	default:
		return false
	}
}

func (g *executionGate) verifyGrant(p Permission, actor Actor) (Grant, error) {
	if g == nil || g.grants == nil {
		return Grant{}, ErrPermissionNotGranted
	}
	return g.grants.Verify(p, actor.UserID())
}

// Check decides whether an authorized operation may execute its irreversible
// stage.
//
// The order of the checks is fixed and documented. Every failed condition is
// collected, and a request that failed any condition before the audit write
// persists nothing: the gate must not write an audit record for an operation
// it will not execute.
func (g *executionGate) Check(ctx context.Context, req ExecutionRequest) ExecutionDecision {
	var d ExecutionDecision
	if g == nil {
		d.Reasons = append(d.Reasons, ExecutionGateNotConfigured)
		d.Reason = ExecutionGateNotConfigured
		return finalizeDecision(d)
	}
	add := func(r ExecutionRefusalReason) { d.Reasons = append(d.Reasons, r) }

	// Stage one must still hold.
	if !req.Authorization.Allowed || req.Authorization.Reason != AuthzOK {
		add(ExecutionAuthorizationNotAllowed)
	}
	if req.Actor.Kind() == ActorUnknown || !actorVerified(req.Actor) {
		add(ExecutionActorNotVerified)
	}

	var grant Grant
	if requiresFineGrainedPermission(req.Action) {
		permission, ok := requiredExecutionPermission(req.Action)
		switch {
		case !ok:
			add(ExecutionPermissionNotRegistered)
		default:
			resolved, err := g.verifyGrant(permission, req.Actor)
			if err != nil || !resolved.Valid() ||
				resolved.Permission != permission ||
				resolved.GranteeUserID != req.Actor.UserID() {
				add(ExecutionPermissionNotGranted)
			} else {
				grant = resolved
			}
		}
	}

	if req.OperationID == "" {
		add(ExecutionIdempotencyKeyMissing)
	}
	if !knownReasons[req.Reason] {
		add(ExecutionReasonUnknown)
	}
	if len(req.Targets) == 0 {
		add(ExecutionTargetsMissing)
	} else {
		for _, t := range req.Targets {
			if !t.Found || t.SendID == "" || t.Seq <= 0 {
				add(ExecutionTargetNotFound)
				break
			}
		}
	}
	if requiresAuditTraceID(req.Action) && req.AuditTraceID == "" {
		add(ExecutionAuditTraceIDMissing)
	}

	// Stage two: the evidence must exist before anything irreversible.
	if req.Authorization.RequiresTombstone {
		if !req.TombstoneAppended {
			add(ExecutionTombstoneNotAppended)
		}
		if !req.TombstoneDurable {
			add(ExecutionTombstoneNotDurable)
		}
		if req.TombstoneDuplicate {
			add(ExecutionTombstoneDuplicate)
		}
	}

	if len(d.Reasons) > 0 {
		d.Reason = d.Reasons[0]
		return finalizeDecision(d)
	}

	if g.sink == nil {
		add(ExecutionAuditSinkUnavailable)
		d.Reason = d.Reasons[0]
		return finalizeDecision(d)
	}

	rec := req.AuditRecord
	if requiresFineGrainedPermission(req.Action) {
		rec.AdminGrant = grant
	}
	res, err := g.sink.Persist(ctx, rec)
	d.Audit = auditOutcomeOf(res, err)
	switch {
	case err != nil:
		if errors.Is(err, ErrAuditOutcomeUnknown) {
			add(ExecutionAuditOutcomeUnknown)
		} else {
			add(ExecutionAuditPersistFailed)
		}
	case res.Outcome == AuditPersistConflict:
		add(ExecutionAuditConflict)
	case res.Outcome == AuditPersistUnknown:
		add(ExecutionAuditOutcomeUnknown)
	case res.Outcome == AuditPersistFailed:
		add(ExecutionAuditPersistFailed)
	case !res.Durable:
		add(ExecutionAuditNotDurable)
	case res.Outcome == AuditPersistDuplicate:
		switch res.Prior {
		case AuditPriorNotStarted:
			// An idempotent hit whose original record is durable and has not
			// been executed yet may proceed.
		case AuditPriorCompleted:
			add(ExecutionAlreadyExecuted)
		default:
			add(ExecutionPriorStateUnknown)
		}
	}
	if len(d.Reasons) > 0 {
		d.Reason = d.Reasons[0]
		return finalizeDecision(d)
	}
	d.Allowed = true
	d.Reason = ExecutionAllowed
	d.AuditPersisted = true
	return finalizeDecision(d)
}

// finalizeDecision derives the internal domain state of one check.
//
// A state is derived from the decision that was just taken and is never
// stored, so it can never become a permanent denial lock: a deployment that
// recovers is evaluated again from scratch and every execution condition is
// verified again (DEC-81 B5).
func finalizeDecision(d ExecutionDecision) ExecutionDecision {
	if !d.Allowed {
		d.State = ExecutionStateOfDecision(d)
	}
	return d
}

// auditOutcomeOf classifies one durable audit write. It mirrors the refusal
// classification of Check exactly and records the audit result separately
// from the business execution result (DEC-81 B5).
func auditOutcomeOf(res AuditPersistResult, err error) AuditOutcome {
	if err != nil {
		if errors.Is(err, ErrAuditOutcomeUnknown) {
			return AuditOutcomeUnknown
		}
		return AuditOutcomePersistFailed
	}
	switch {
	case res.Outcome == AuditPersistConflict:
		return AuditOutcomeConflict
	case res.Outcome == AuditPersistUnknown:
		return AuditOutcomeUnknown
	case res.Outcome == AuditPersistFailed:
		return AuditOutcomePersistFailed
	case !res.Durable:
		return AuditOutcomeNotDurable
	case res.Outcome == AuditPersistDuplicate:
		return AuditOutcomeDuplicate
	default:
		return AuditOutcomePersisted
	}
}

// ExecutionLogFields returns the redacted diagnostic fields of one execution
// check.
//
// It deliberately carries no message body, no ciphertext, no token, no private
// key and no attachment secret (maintainer decision 2027-01-01, DEC-81 B4). It
// carries identifiers and classifications only.
func ExecutionLogFields(req ExecutionRequest, d ExecutionDecision) []any {
	names := make([]string, 0, len(d.Reasons))
	for _, r := range d.Reasons {
		names = append(names, r.String())
	}
	return []any{
		"action", int(req.Action),
		"actor", int(req.Actor.Kind()),
		"actorUserID", req.Actor.UserID(),
		"scope", int(req.Scope),
		"reason", int(req.Reason),
		"conversationID", req.ConversationID,
		"operationID", req.OperationID,
		"auditTraceID", req.AuditTraceID,
		"targetCount", len(req.Targets),
		"allowed", d.Allowed,
		"state", d.State.String(),
		"auditOutcome", d.Audit.String(),
		"refusal", d.Reason.String(),
		"refusals", names,
	}
}
