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

// switchableSink is a durable audit sink whose behaviour can change between
// two checks, so a recovering deployment can be observed.
type switchableSink struct {
	res AuditPersistResult
	err error
}

func (s *switchableSink) Persist(_ context.Context, _ AuditRecord) (AuditPersistResult, error) {
	return s.res, s.err
}

func TestExecutionStateNamesAreTheApprovedOnes(t *testing.T) {
	cases := []struct {
		state ExecutionState
		want  string
	}{
		{ExecutionStateBlockedAuditUnavailable, "BLOCKED_AUDIT_UNAVAILABLE"},
		{ExecutionStatePausedAuditFailure, "PAUSED_AUDIT_FAILURE"},
		{ExecutionStateDeletionAuditUnknownOutcome, "DELETION_AUDIT_UNKNOWN_OUTCOME"},
		{ExecutionStateReconciling, "RECONCILING"},
		{ExecutionStateNone, "none"},
	}
	for _, c := range cases {
		if got := c.state.String(); got != c.want {
			t.Fatalf("want %q, got %q", c.want, got)
		}
	}
}

func TestExecutionStateOfDecisionMapsOnlyTheApprovedConditions(t *testing.T) {
	cases := []struct {
		name    string
		reasons []ExecutionRefusalReason
		want    ExecutionState
	}{
		{"no audit sink", []ExecutionRefusalReason{ExecutionAuditSinkUnavailable}, ExecutionStateBlockedAuditUnavailable},
		{"audit write failed", []ExecutionRefusalReason{ExecutionAuditPersistFailed}, ExecutionStatePausedAuditFailure},
		{"audit not durable", []ExecutionRefusalReason{ExecutionAuditNotDurable}, ExecutionStatePausedAuditFailure},
		{"audit outcome unknown", []ExecutionRefusalReason{ExecutionAuditOutcomeUnknown}, ExecutionStateDeletionAuditUnknownOutcome},
		{"prior state unknown", []ExecutionRefusalReason{ExecutionPriorStateUnknown}, ExecutionStateReconciling},
		{"tombstone duplicate", []ExecutionRefusalReason{ExecutionTombstoneDuplicate}, ExecutionStateReconciling},
		{"audit conflict", []ExecutionRefusalReason{ExecutionAuditConflict}, ExecutionStateReconciling},
		{"already executed", []ExecutionRefusalReason{ExecutionAlreadyExecuted}, ExecutionStateNone},
		{"gate not configured", []ExecutionRefusalReason{ExecutionGateNotConfigured}, ExecutionStateNone},
		{"permission", []ExecutionRefusalReason{ExecutionPermissionNotGranted}, ExecutionStateNone},
		{"malformed request", []ExecutionRefusalReason{ExecutionIdempotencyKeyMissing}, ExecutionStateNone},
		{"tombstone evidence", []ExecutionRefusalReason{ExecutionTombstoneNotDurable}, ExecutionStateNone},
		{"no reason", nil, ExecutionStateNone},
	}
	for _, c := range cases {
		d := ExecutionDecision{Reason: firstReason(c.reasons), Reasons: c.reasons}
		if got := ExecutionStateOfDecision(d); got != c.want {
			t.Fatalf("%s: want %s, got %s", c.name, c.want, got)
		}
	}
	if got := ExecutionStateOfDecision(ExecutionDecision{Allowed: true}); got != ExecutionStateNone {
		t.Fatalf("an allowed decision has no recovery state, got %s", got)
	}
}

func firstReason(reasons []ExecutionRefusalReason) ExecutionRefusalReason {
	if len(reasons) == 0 {
		return ExecutionAllowed
	}
	return reasons[0]
}

func TestExecutionStatePrecedenceIsFixed(t *testing.T) {
	all := []ExecutionRefusalReason{
		ExecutionAuditConflict,
		ExecutionTombstoneDuplicate,
		ExecutionAuditPersistFailed,
		ExecutionAuditOutcomeUnknown,
		ExecutionAuditSinkUnavailable,
	}
	d := ExecutionDecision{Reason: all[0], Reasons: all}
	if got := ExecutionStateOfDecision(d); got != ExecutionStateBlockedAuditUnavailable {
		t.Fatalf("want the state that blocks the most, got %s", got)
	}
	withoutSink := []ExecutionRefusalReason{
		ExecutionAuditConflict,
		ExecutionAuditPersistFailed,
		ExecutionAuditOutcomeUnknown,
	}
	d2 := ExecutionDecision{Reason: withoutSink[0], Reasons: withoutSink}
	if got := ExecutionStateOfDecision(d2); got != ExecutionStateDeletionAuditUnknownOutcome {
		t.Fatalf("want DELETION_AUDIT_UNKNOWN_OUTCOME, got %s", got)
	}
}

func TestAuditOutcomeMirrorsTheRefusalClassification(t *testing.T) {
	cases := []struct {
		name    string
		res     AuditPersistResult
		err     error
		want    AuditOutcome
		allowed bool
	}{
		{"confirmed and durable", AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}, nil, AuditOutcomePersisted, true},
		{"confirmed but not durable", AuditPersistResult{Outcome: AuditPersistConfirmed}, nil, AuditOutcomeNotDurable, false},
		{"unknown outcome", AuditPersistResult{Outcome: AuditPersistUnknown}, nil, AuditOutcomeUnknown, false},
		{"definite failure", AuditPersistResult{Outcome: AuditPersistFailed}, nil, AuditOutcomePersistFailed, false},
		{"conflict", AuditPersistResult{Outcome: AuditPersistConflict}, nil, AuditOutcomeConflict, false},
		{"unknown outcome error", AuditPersistResult{}, ErrAuditOutcomeUnknown, AuditOutcomeUnknown, false},
		{"other error", AuditPersistResult{}, errors.New("boom"), AuditOutcomePersistFailed, false},
		{"duplicate not started", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: true, Prior: AuditPriorNotStarted}, nil, AuditOutcomeDuplicate, true},
		{"duplicate already executed", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: true, Prior: AuditPriorCompleted}, nil, AuditOutcomeDuplicate, false},
		{"duplicate not durable", AuditPersistResult{Outcome: AuditPersistDuplicate, Prior: AuditPriorNotStarted}, nil, AuditOutcomeNotDurable, false},
	}
	for _, c := range cases {
		gate := NewExecutionGate(&fakeAuditSink{res: c.res, err: c.err}, DenyAllGrants())
		d := gate.Check(context.Background(), validUserExecution())
		if d.Audit != c.want {
			t.Fatalf("%s: want audit outcome %s, got %s", c.name, c.want, d.Audit)
		}
		if d.Allowed != c.allowed {
			t.Fatalf("%s: want allowed=%v, got %v (%v)", c.name, c.allowed, d.Allowed, d.Reasons)
		}
	}
}

func TestAuditIsNotAttemptedForARefusedRequest(t *testing.T) {
	req := validUserExecution()
	req.TombstoneAppended = false
	d := NewExecutionGate(&fakeAuditSink{res: AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}}, DenyAllGrants()).
		Check(context.Background(), req)
	if d.Audit != AuditOutcomeNotAttempted {
		t.Fatalf("a request refused before the audit stage must not claim an audit outcome, got %s", d.Audit)
	}
	if d.State != ExecutionStateNone {
		t.Fatalf("a request scoped refusal is not a recovery state, got %s", d.State)
	}

	failClosed := FailClosedExecutionGate().Check(context.Background(), validUserExecution())
	if failClosed.State != ExecutionStateBlockedAuditUnavailable {
		t.Fatalf("want BLOCKED_AUDIT_UNAVAILABLE, got %s", failClosed.State)
	}
	if failClosed.Audit != AuditOutcomeNotAttempted {
		t.Fatalf("no audit write was attempted, got %s", failClosed.Audit)
	}

	noGate := CheckExecution(context.Background(), nil, validUserExecution())
	if noGate.State != ExecutionStateNone {
		t.Fatalf("a missing gate is not one of the four approved states, got %s", noGate.State)
	}
}

func TestExecutionOutcomeRecordSeparatesBusinessAndAudit(t *testing.T) {
	req := validUserExecution()
	allowed := ExecutionDecision{
		Allowed:        true,
		Reason:         ExecutionAllowed,
		AuditPersisted: true,
		Audit:          AuditOutcomePersisted,
	}

	executed := NewExecutionOutcomeRecord(req, allowed, BusinessExecuted)
	if executed.State != ExecutionStateNone || executed.Divergent() {
		t.Fatalf("a verified success has no recovery state, got %s", executed.State)
	}
	if executed.Audit != AuditOutcomePersisted || executed.Business != BusinessExecuted {
		t.Fatalf("the two results must be recorded separately: %+v", executed)
	}

	for _, business := range []BusinessExecutionOutcome{BusinessExecutionUnknown, BusinessExecutionPartial, BusinessNotExecuted} {
		rec := NewExecutionOutcomeRecord(req, allowed, business)
		if rec.State != ExecutionStateReconciling {
			t.Fatalf("business outcome %s must be reconciled, got %s", business, rec.State)
		}
		if !rec.Divergent() {
			t.Fatalf("business outcome %s diverges from a persisted audit record", business)
		}
		if rec.Business != business {
			t.Fatalf("the reported business outcome must not be rewritten: %s", rec.Business)
		}
	}

	refused := ExecutionDecision{
		Reason:  ExecutionAuditSinkUnavailable,
		Reasons: []ExecutionRefusalReason{ExecutionAuditSinkUnavailable},
	}
	notExecuted := NewExecutionOutcomeRecord(req, refused, BusinessNotExecuted)
	if notExecuted.State != ExecutionStateBlockedAuditUnavailable || notExecuted.Divergent() {
		t.Fatalf("want BLOCKED_AUDIT_UNAVAILABLE without divergence, got %s", notExecuted.State)
	}

	// A refused decision with a reported execution keeps both facts and is
	// marked for reconciliation instead of being silently corrected.
	contradiction := NewExecutionOutcomeRecord(req, refused, BusinessExecuted)
	if contradiction.State != ExecutionStateReconciling || !contradiction.Divergent() {
		t.Fatalf("want RECONCILING for a contradiction, got %s", contradiction.State)
	}
	if contradiction.Business != BusinessExecuted || contradiction.Allowed {
		t.Fatalf("the constructor must not rewrite what the caller reported: %+v", contradiction)
	}
}

func TestBusinessOutcomeFromErrorNeverClaimsADefiniteFailure(t *testing.T) {
	if got := BusinessOutcomeFromError(nil); got != BusinessExecuted {
		t.Fatalf("a call without an error is executed, got %s", got)
	}
	for _, err := range []error{
		errors.New("boom"),
		context.DeadlineExceeded,
		context.Canceled,
		errors.New("duplicate key"),
	} {
		if got := BusinessOutcomeFromError(err); got != BusinessExecutionUnknown {
			t.Fatalf("an error must never be recorded as a definite failure, got %s", got)
		}
	}
}

func TestNoPermanentDenialLockAndEveryConditionIsVerifiedAgain(t *testing.T) {
	sink := &switchableSink{err: errors.New("boom")}
	gate := NewExecutionGate(sink, DenyAllGrants())

	first := gate.Check(context.Background(), validUserExecution())
	if first.Allowed || first.State != ExecutionStatePausedAuditFailure {
		t.Fatalf("want PAUSED_AUDIT_FAILURE while the audit write fails, got %s", first.State)
	}

	// The deployment recovers. Nothing is stored, so the very same gate is
	// evaluated again from scratch.
	sink.err = nil
	sink.res = AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}
	second := gate.Check(context.Background(), validUserExecution())
	if !second.Allowed || second.State != ExecutionStateNone {
		t.Fatalf("a recovered deployment must not stay locked, got %v %s", second.Reasons, second.State)
	}

	// Recovery does not waive any other condition: every one of them is
	// verified again on the next request.
	noOperationID := validUserExecution()
	noOperationID.OperationID = ""
	third := gate.Check(context.Background(), noOperationID)
	if third.Allowed || !hasReason(third, ExecutionIdempotencyKeyMissing) {
		t.Fatalf("the operation identifier must be verified again, got %v", third.Reasons)
	}

	notDurable := validUserExecution()
	notDurable.TombstoneDurable = false
	fourth := gate.Check(context.Background(), notDurable)
	if fourth.Allowed || !hasReason(fourth, ExecutionTombstoneNotDurable) {
		t.Fatalf("the tombstone durability must be verified again, got %v", fourth.Reasons)
	}

	unverified := validUserExecution()
	unverified.Actor = Actor{}
	fifth := gate.Check(context.Background(), unverified)
	if fifth.Allowed || !hasReason(fifth, ExecutionActorNotVerified) {
		t.Fatalf("the actor must be verified again, got %v", fifth.Reasons)
	}
}

func TestExecutionOutcomeLogFieldsCarryNoContent(t *testing.T) {
	req := validUserExecution()
	d := ExecutionDecision{
		Reason:  ExecutionAuditOutcomeUnknown,
		Reasons: []ExecutionRefusalReason{ExecutionAuditOutcomeUnknown},
		Audit:   AuditOutcomeUnknown,
	}
	fields := ExecutionOutcomeLogFields(NewExecutionOutcomeRecord(req, d, BusinessNotExecuted))
	if len(fields)%2 != 0 {
		t.Fatalf("the fields must be key value pairs, got %d entries", len(fields))
	}
	keys := make(map[string]bool, len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		key, ok := fields[i].(string)
		if !ok {
			t.Fatalf("field %d is not a string key: %T", i, fields[i])
		}
		keys[key] = true
	}
	want := []string{
		"action", "scope", "reason", "actorUserID", "conversationID",
		"operationID", "auditTraceID", "targetCount", "allowed",
		"state", "businessOutcome", "auditOutcome", "divergent",
	}
	if len(keys) != len(want) {
		t.Fatalf("want exactly %d diagnostic keys, got %d: %v", len(want), len(keys), keys)
	}
	for _, k := range want {
		if !keys[k] {
			t.Fatalf("diagnostic key %q is missing", k)
		}
	}
	for _, forbidden := range []string{"content", "body", "ciphertext", "token", "privateKey", "attachment"} {
		if keys[forbidden] {
			t.Fatalf("diagnostic key %q must never be logged", forbidden)
		}
	}
}
