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

type fakeAuditSink struct {
	res   AuditPersistResult
	err   error
	calls int
	last  AuditRecord
}

func (f *fakeAuditSink) Persist(_ context.Context, rec AuditRecord) (AuditPersistResult, error) {
	f.calls++
	f.last = rec
	return f.res, f.err
}

func validUserRequest() Request {
	return Request{
		Action:              ActionDeleteForEveryone,
		Actor:               UserActor("alice"),
		Scope:               ScopeForEveryone,
		ConversationID:      "c1",
		ConversationKind:    ConversationSingle,
		Targets:             []Target{{Seq: 7, SendID: "bob", Found: true}},
		ParticipantVerified: true,
		OperationID:         "op-1",
		Reason:              ReasonUserDeleted,
	}
}

func validUserExecution() ExecutionRequest {
	req := validUserRequest()
	decision := Authorize(req)
	return ExecutionRequest{
		Action:            req.Action,
		Actor:             req.Actor,
		Scope:             req.Scope,
		Reason:            req.Reason,
		ConversationID:    req.ConversationID,
		ConversationKind:  req.ConversationKind,
		Targets:           req.Targets,
		OperationID:       req.OperationID,
		Authorization:     decision,
		TombstoneAppended: true,
		TombstoneDurable:  true,
		AuditRecord:       NewAuditRecord(req, decision),
	}
}

func hasReason(d ExecutionDecision, want ExecutionRefusalReason) bool {
	for _, r := range d.Reasons {
		if r == want {
			return true
		}
	}
	return false
}

func TestCheckExecutionRefusesWithoutAGate(t *testing.T) {
	d := CheckExecution(context.Background(), nil, validUserExecution())
	if d.Allowed {
		t.Fatal("a missing gate must refuse")
	}
	if d.Reason != ExecutionGateNotConfigured || len(d.Reasons) != 1 {
		t.Fatalf("want only gate_not_configured, got %v", d.Reasons)
	}
}

func TestExecutionGateFailsClosedWithoutADurableSink(t *testing.T) {
	gate := FailClosedExecutionGate()
	d := gate.Check(context.Background(), validUserExecution())
	if d.Allowed {
		t.Fatal("a deployment without a durable audit sink must refuse")
	}
	if d.Reason != ExecutionAuditSinkUnavailable {
		t.Fatalf("want audit_sink_unavailable, got %s", d.Reason)
	}
	if d.AuditPersisted {
		t.Fatal("nothing was persisted, so the decision must not claim it was")
	}
}

func TestExecutionGateRefusesARefusedAuthorization(t *testing.T) {
	req := validUserRequest()
	req.ParticipantVerified = false
	decision := Authorize(req)
	if decision.Allowed {
		t.Fatal("the fixture must produce a refused decision")
	}
	sink := &fakeAuditSink{res: AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}}
	gate := NewExecutionGate(sink, DenyAllGrants())
	d := gate.Check(context.Background(), ExecutionRequest{
		Action:            req.Action,
		Actor:             req.Actor,
		Scope:             req.Scope,
		Reason:            req.Reason,
		ConversationID:    req.ConversationID,
		ConversationKind:  req.ConversationKind,
		Targets:           req.Targets,
		OperationID:       req.OperationID,
		Authorization:     decision,
		TombstoneAppended: true,
		TombstoneDurable:  true,
	})
	if d.Allowed || d.Reason != ExecutionAuthorizationNotAllowed {
		t.Fatalf("want authorization_not_allowed, got %s", d.Reason)
	}
	if sink.calls != 0 {
		t.Fatal("a refused request must not write an audit record")
	}
}

func TestExecutionGateReportsEveryBlockerOfAnAdminPhysicalDelete(t *testing.T) {
	// The public request of an administrator physical delete carries neither a
	// deletion reason nor an operation identifier, and no fine-grained
	// permission is registered for the action.
	req := Request{
		Action:           ActionAdminPhysicalDelete,
		Actor:            IMAdminActor("imAdmin"),
		Scope:            ScopeForEveryone,
		ConversationID:   "c1",
		ConversationKind: ConversationUnknown,
		Targets:          []Target{{Seq: 7}},
	}
	decision := Authorize(req)
	gate := NewExecutionGate(&fakeAuditSink{}, DenyAllGrants())
	d := gate.Check(context.Background(), ExecutionRequest{
		Action:         req.Action,
		Actor:          req.Actor,
		Scope:          req.Scope,
		Reason:         req.Reason,
		ConversationID: req.ConversationID,
		Targets:        req.Targets,
		Authorization:  decision,
		AuditRecord:    NewAuditRecord(req, decision),
	})
	if d.Allowed {
		t.Fatal("an administrator physical delete without the required evidence must be refused")
	}
	for _, want := range []ExecutionRefusalReason{
		ExecutionAuthorizationNotAllowed,
		ExecutionPermissionNotRegistered,
		ExecutionIdempotencyKeyMissing,
		ExecutionReasonUnknown,
		ExecutionTargetNotFound,
		ExecutionAuditTraceIDMissing,
	} {
		if !hasReason(d, want) {
			t.Fatalf("blocker %s is missing from %v", want, d.Reasons)
		}
	}
}

func TestExecutionGateAllowsOnlyADurableConfirmedAudit(t *testing.T) {
	cases := []struct {
		name string
		res  AuditPersistResult
		err  error
		want ExecutionRefusalReason
	}{
		{"confirmed and durable", AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}, nil, ExecutionAllowed},
		{"confirmed but not durable", AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: false}, nil, ExecutionAuditNotDurable},
		{"unknown outcome", AuditPersistResult{Outcome: AuditPersistUnknown}, nil, ExecutionAuditOutcomeUnknown},
		{"definite failure", AuditPersistResult{Outcome: AuditPersistFailed}, nil, ExecutionAuditPersistFailed},
		{"conflict", AuditPersistResult{Outcome: AuditPersistConflict}, nil, ExecutionAuditConflict},
		{"unknown outcome error", AuditPersistResult{}, ErrAuditOutcomeUnknown, ExecutionAuditOutcomeUnknown},
		{"other error", AuditPersistResult{}, errors.New("boom"), ExecutionAuditPersistFailed},
		{"duplicate without prior state", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: true}, nil, ExecutionPriorStateUnknown},
		{"duplicate already executed", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: true, Prior: AuditPriorCompleted}, nil, ExecutionAlreadyExecuted},
		{"duplicate not started", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: true, Prior: AuditPriorNotStarted}, nil, ExecutionAllowed},
		{"duplicate not durable", AuditPersistResult{Outcome: AuditPersistDuplicate, Durable: false, Prior: AuditPriorNotStarted}, nil, ExecutionAuditNotDurable},
	}
	for _, c := range cases {
		sink := &fakeAuditSink{res: c.res, err: c.err}
		gate := NewExecutionGate(sink, DenyAllGrants())
		d := gate.Check(context.Background(), validUserExecution())
		if c.want == ExecutionAllowed {
			if !d.Allowed || !d.AuditPersisted || sink.calls != 1 {
				t.Fatalf("%s: want allowed with one persisted audit record, got %s", c.name, d.Reason)
			}
			continue
		}
		if d.Allowed {
			t.Fatalf("%s: must be refused", c.name)
		}
		if !hasReason(d, c.want) {
			t.Fatalf("%s: want %s, got %v", c.name, c.want, d.Reasons)
		}
		if d.AuditPersisted {
			t.Fatalf("%s: a refused decision must not claim a persisted audit record", c.name)
		}
	}
}

func TestExecutionGateRefusesTombstoneEvidenceGaps(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ExecutionRequest)
		want   ExecutionRefusalReason
	}{
		{"not appended", func(r *ExecutionRequest) { r.TombstoneAppended = false }, ExecutionTombstoneNotAppended},
		{"not durable", func(r *ExecutionRequest) { r.TombstoneDurable = false }, ExecutionTombstoneNotDurable},
		{"duplicate", func(r *ExecutionRequest) { r.TombstoneDuplicate = true }, ExecutionTombstoneDuplicate},
	}
	for _, c := range cases {
		req := validUserExecution()
		c.mutate(&req)
		sink := &fakeAuditSink{res: AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}}
		gate := NewExecutionGate(sink, DenyAllGrants())
		d := gate.Check(context.Background(), req)
		if d.Allowed || !hasReason(d, c.want) {
			t.Fatalf("%s: want %s, got %v", c.name, c.want, d.Reasons)
		}
		if sink.calls != 0 {
			t.Fatalf("%s: a refused request must not write an audit record", c.name)
		}
	}
}

func TestExecutionGateRefusesAnUnverifiedActor(t *testing.T) {
	req := validUserExecution()
	req.Actor = Actor{}
	sink := &fakeAuditSink{res: AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}}
	gate := NewExecutionGate(sink, DenyAllGrants())
	d := gate.Check(context.Background(), req)
	if d.Allowed || !hasReason(d, ExecutionActorNotVerified) {
		t.Fatalf("want actor_not_verified, got %v", d.Reasons)
	}
}

func TestExecutionGateResolvesTheAdminRevokeGrant(t *testing.T) {
	grant := Grant{
		Permission:    PermissionMessageRevoke,
		GranteeUserID: "imAdmin",
		GrantedBy:     "deploy-config",
		Basis:         "ticket-1",
		GrantedAtMs:   1700000000000,
		Source:        "config",
	}
	grants, err := NewStaticGrants(grant)
	if err != nil {
		t.Fatalf("the fixture grant must build: %v", err)
	}
	req := Request{
		Action:           ActionAdminRevoke,
		Actor:            IMAdminActor("imAdmin"),
		ConversationID:   "c1",
		ConversationKind: ConversationSingle,
		Targets:          []Target{{Seq: 7, SendID: "bob", Found: true}},
		OperationID:      "op-1",
		AuditTraceID:     "trace-1",
		Reason:           ReasonRevoked,
		AdminGrant:       grant,
	}
	decision := Authorize(req)
	if !decision.Allowed {
		t.Fatalf("the fixture must be authorized: %v", decision.Reason)
	}
	exec := ExecutionRequest{
		Action:           req.Action,
		Actor:            req.Actor,
		Reason:           req.Reason,
		ConversationID:   req.ConversationID,
		ConversationKind: req.ConversationKind,
		Targets:          req.Targets,
		OperationID:      req.OperationID,
		AuditTraceID:     req.AuditTraceID,
		Authorization:    decision,
		AuditRecord:      NewAuditRecord(req, decision),
	}
	sink := &fakeAuditSink{res: AuditPersistResult{Outcome: AuditPersistConfirmed, Durable: true}}
	d := NewExecutionGate(sink, grants).Check(context.Background(), exec)
	if !d.Allowed {
		t.Fatalf("want allowed, got %v", d.Reasons)
	}
	if sink.last.AdminGrant.Permission != PermissionMessageRevoke || sink.last.AdminGrant.Basis != "ticket-1" {
		t.Fatalf("the persisted record must carry the resolved permission basis: %+v", sink.last.AdminGrant)
	}

	// The same request without the grant is refused.
	denied := NewExecutionGate(sink, DenyAllGrants()).Check(context.Background(), exec)
	if denied.Allowed || !hasReason(denied, ExecutionPermissionNotGranted) {
		t.Fatalf("want permission_not_granted, got %v", denied.Reasons)
	}
}

func TestExecutionLogFieldsCarryNoContent(t *testing.T) {
	fields := ExecutionLogFields(validUserExecution(), ExecutionDecision{Reason: ExecutionAuditSinkUnavailable})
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
		"action", "actor", "actorUserID", "scope", "reason", "conversationID",
		"operationID", "auditTraceID", "targetCount", "allowed", "state",
		"auditOutcome", "refusal", "refusals",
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
