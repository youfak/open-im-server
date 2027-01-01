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

package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/tools/mcontext"
)

type allowingGate struct {
	calls int
	last  lifecycle.ExecutionRequest
}

func (g *allowingGate) Check(_ context.Context, req lifecycle.ExecutionRequest) lifecycle.ExecutionDecision {
	g.calls++
	g.last = req
	return lifecycle.ExecutionDecision{
		Allowed:        true,
		Reason:         lifecycle.ExecutionAllowed,
		AuditPersisted: true,
	}
}

func adminContext() context.Context {
	ctx := mcontext.WithOpUserIDContext(context.Background(), "imAdmin")
	return authverify.WithIMAdminUserIDs(ctx, []string{"imAdmin"})
}

// The three administrator entries must refuse before their first storage
// operation. The server under test has no message database at all, so a
// storage call would panic: reaching the assertion proves the gate ran first.
func TestAdministratorPhysicalDeleteEntriesRefuseBeforeAnyStorageCall(t *testing.T) {
	m := &msgServer{executionGate: lifecycle.FailClosedExecutionGate()}
	ctx := adminContext()

	if _, err := m.DeleteMsgPhysicalBySeq(ctx, &msg.DeleteMsgPhysicalBySeqReq{
		ConversationID: "c1",
		Seqs:           []int64{1, 2},
	}); err == nil {
		t.Fatal("DeleteMsgPhysicalBySeq must be refused")
	} else if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("want an existing no-permission code, got %v", err)
	}

	if _, err := m.DestructMsgs(ctx, &msg.DestructMsgsReq{Timestamp: 1, Limit: 10}); err == nil {
		t.Fatal("DestructMsgs must be refused")
	} else if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("want an existing no-permission code, got %v", err)
	}

	if _, err := m.DeleteMsgPhysical(ctx, &msg.DeleteMsgPhysicalReq{Timestamp: 1}); err == nil {
		t.Fatal("DeleteMsgPhysical must be refused")
	} else if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("want an existing no-permission code, got %v", err)
	}
}

// A non administrator is refused by the existing authentication before the
// gate is reached.
func TestAdministratorEntryKeepsTheExistingAuthentication(t *testing.T) {
	m := &msgServer{executionGate: lifecycle.FailClosedExecutionGate()}
	ctx := mcontext.WithOpUserIDContext(context.Background(), "alice")
	if _, err := m.DeleteMsgPhysicalBySeq(ctx, &msg.DeleteMsgPhysicalBySeqReq{
		ConversationID: "c1",
		Seqs:           []int64{1},
	}); err == nil {
		t.Fatal("a non administrator must be refused")
	} else if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("want an existing no-permission code, got %v", err)
	}
}

// The administrator entry must not invent the evidence fields the public
// request does not carry.
func TestAdminPhysicalDeleteExecutionInventsNoEvidence(t *testing.T) {
	m := &msgServer{executionGate: lifecycle.FailClosedExecutionGate()}
	req := m.adminPhysicalDeleteExecution(adminContext(), "c1", []int64{1, 2})
	if req.Reason != lifecycle.ReasonUnspecified {
		t.Fatalf("the deletion reason must not be invented: %v", req.Reason)
	}
	if req.OperationID != "" || req.AuditTraceID != "" {
		t.Fatal("the operation identifier and the audit trace identifier must not be invented")
	}
	if req.ConversationKind != lifecycle.ConversationUnknown {
		t.Fatal("the conversation kind must not be guessed")
	}
	if len(req.Targets) != 2 {
		t.Fatalf("want two unresolved targets, got %d", len(req.Targets))
	}
	for _, target := range req.Targets {
		if target.Found || target.SendID != "" {
			t.Fatal("an unread target must stay unresolved instead of being assumed")
		}
	}
	if req.TombstoneAppended || req.TombstoneDurable {
		t.Fatal("the administrator entry writes no tombstone, so it must not claim one")
	}
}

// The irreversible stage of a both-sides deletion must never claim a durable
// tombstone: no ledger reports a durability confirmation today.
func TestUserPhysicalDeleteExecutionNeverClaimsADurableTombstone(t *testing.T) {
	authzReq := lifecycle.Request{
		Action:              lifecycle.ActionDeleteForEveryone,
		Actor:               lifecycle.UserActor("alice"),
		Scope:               lifecycle.ScopeForEveryone,
		ConversationID:      "c1",
		ConversationKind:    lifecycle.ConversationSingle,
		Targets:             []lifecycle.Target{{Seq: 7, SendID: "bob", Found: true}},
		ParticipantVerified: true,
		Reason:              lifecycle.ReasonUserDeleted,
	}
	decision := lifecycle.Authorize(authzReq)
	if !decision.Allowed {
		t.Fatalf("the fixture must be authorized: %v", decision.Reason)
	}
	exec := userPhysicalDeleteExecution(
		deleteAuthorization{Request: authzReq, Decision: decision},
		"op-1",
		lifecycle.Result{Duplicate: true},
	)
	if exec.TombstoneAppended != true {
		t.Fatal("the ledger append returned without an error, so the append is recorded")
	}
	if exec.TombstoneDurable {
		t.Fatal("no durability confirmation exists, so it must not be claimed")
	}
	if !exec.TombstoneDuplicate {
		t.Fatal("the duplicate flag of the ledger result must be carried")
	}
	if exec.OperationID != "op-1" || exec.AuditRecord.OperationID != "op-1" {
		t.Fatal("the execution stage and the audit record must carry the same operation identifier")
	}
}

func TestCheckIrreversibleExecutionUsesTheInstalledGate(t *testing.T) {
	gate := &allowingGate{}
	m := &msgServer{executionGate: gate}
	decision, err := m.checkIrreversibleExecution(adminContext(), lifecycle.ExecutionRequest{})
	if err != nil {
		t.Fatalf("an allowing gate must not refuse: %v", err)
	}
	if !decision.Allowed {
		t.Fatal("the decision of the gate must be returned to the caller")
	}
	if gate.calls != 1 {
		t.Fatalf("want exactly one gate call, got %d", gate.calls)
	}

	missing := &msgServer{}
	refused, err := missing.checkIrreversibleExecution(adminContext(), lifecycle.ExecutionRequest{})
	if err == nil {
		t.Fatal("a server without a gate must refuse")
	} else if !servererrs.ErrInternalServer.Is(err) {
		t.Fatalf("want an existing internal error code, got %v", err)
	}
	if refused.Allowed || refused.State != lifecycle.ExecutionStateNone {
		t.Fatalf("a missing gate is not one of the four approved states, got %s", refused.State)
	}
}

// A refused operation records that nothing was executed and that no audit
// write was attempted. The two results stay separate.
func TestRefusedExecutionRecordsNothingExecuted(t *testing.T) {
	m := &msgServer{executionGate: lifecycle.FailClosedExecutionGate()}
	execReq := m.adminPhysicalDeleteExecution(adminContext(), "c1", []int64{1})
	decision, err := m.checkIrreversibleExecution(adminContext(), execReq)
	if err == nil {
		t.Fatal("the fail closed gate must refuse")
	}
	rec := lifecycle.NewExecutionOutcomeRecord(execReq, decision, lifecycle.BusinessNotExecuted)
	if rec.Divergent() {
		t.Fatal("a refused request that executed nothing is not a divergence")
	}
	if rec.Audit != lifecycle.AuditOutcomeNotAttempted {
		t.Fatalf("no audit write was attempted, got %s", rec.Audit)
	}
	if rec.Business != lifecycle.BusinessNotExecuted {
		t.Fatalf("want not_executed, got %s", rec.Business)
	}
	// Recording must not panic and must not write anything.
	m.recordExecutionOutcome(adminContext(), execReq, decision, lifecycle.BusinessNotExecuted)
}

func TestDestructOutcomeClassifiesAStoppedSweep(t *testing.T) {
	if got := destructOutcome(0, errors.New("boom")); got != lifecycle.BusinessExecutionUnknown {
		t.Fatalf("a sweep that removed nothing before the error is unknown, got %s", got)
	}
	if got := destructOutcome(3, errors.New("boom")); got != lifecycle.BusinessExecutionPartial {
		t.Fatalf("a sweep that already removed documents is partial, got %s", got)
	}
}

// codeIs is the comparison surface of an existing server error code.
type codeIs interface{ Is(error) bool }

// The mapping reuses existing codes only. No public error code is added.
func TestExecutionRefusalErrorReusesExistingCodes(t *testing.T) {
	cases := []struct {
		reason lifecycle.ExecutionRefusalReason
		want   codeIs
	}{
		{lifecycle.ExecutionAuthorizationNotAllowed, servererrs.ErrNoPermission},
		{lifecycle.ExecutionActorNotVerified, servererrs.ErrNoPermission},
		{lifecycle.ExecutionPermissionNotRegistered, servererrs.ErrNoPermission},
		{lifecycle.ExecutionPermissionNotGranted, servererrs.ErrNoPermission},
		{lifecycle.ExecutionIdempotencyKeyMissing, servererrs.ErrArgs},
		{lifecycle.ExecutionReasonUnknown, servererrs.ErrArgs},
		{lifecycle.ExecutionTargetsMissing, servererrs.ErrArgs},
		{lifecycle.ExecutionTargetNotFound, servererrs.ErrArgs},
		{lifecycle.ExecutionAuditConflict, servererrs.ErrArgs},
		{lifecycle.ExecutionAuditPersistFailed, servererrs.ErrDatabase},
		{lifecycle.ExecutionAuditNotDurable, servererrs.ErrDatabase},
		{lifecycle.ExecutionAuditOutcomeUnknown, servererrs.ErrDatabase},
		{lifecycle.ExecutionGateNotConfigured, servererrs.ErrInternalServer},
		{lifecycle.ExecutionAuditSinkUnavailable, servererrs.ErrInternalServer},
		{lifecycle.ExecutionTombstoneNotAppended, servererrs.ErrInternalServer},
		{lifecycle.ExecutionTombstoneNotDurable, servererrs.ErrInternalServer},
		{lifecycle.ExecutionTombstoneDuplicate, servererrs.ErrInternalServer},
		{lifecycle.ExecutionAuditTraceIDMissing, servererrs.ErrInternalServer},
		{lifecycle.ExecutionPriorStateUnknown, servererrs.ErrInternalServer},
		{lifecycle.ExecutionAlreadyExecuted, servererrs.ErrInternalServer},
	}
	for _, c := range cases {
		err := executionRefusalError(c.reason)
		if err == nil {
			t.Fatalf("%s: want an error", c.reason)
		}
		if !c.want.Is(err) {
			t.Fatalf("%s: want the existing code, got %v", c.reason, err)
		}
	}
}

// The four approved states must never widen the public contract: every one of
// them is still mapped onto an existing server error code.
func TestApprovedStatesReuseExistingErrorCodes(t *testing.T) {
	cases := []struct {
		state lifecycle.ExecutionState
		want  codeIs
	}{
		{lifecycle.ExecutionStateBlockedAuditUnavailable, servererrs.ErrInternalServer},
		{lifecycle.ExecutionStatePausedAuditFailure, servererrs.ErrDatabase},
		{lifecycle.ExecutionStateDeletionAuditUnknownOutcome, servererrs.ErrDatabase},
		{lifecycle.ExecutionStateReconciling, servererrs.ErrInternalServer},
	}
	reasons := map[lifecycle.ExecutionState]lifecycle.ExecutionRefusalReason{
		lifecycle.ExecutionStateBlockedAuditUnavailable:     lifecycle.ExecutionAuditSinkUnavailable,
		lifecycle.ExecutionStatePausedAuditFailure:          lifecycle.ExecutionAuditPersistFailed,
		lifecycle.ExecutionStateDeletionAuditUnknownOutcome: lifecycle.ExecutionAuditOutcomeUnknown,
		lifecycle.ExecutionStateReconciling:                 lifecycle.ExecutionPriorStateUnknown,
	}
	for _, c := range cases {
		err := executionRefusalError(reasons[c.state])
		if err == nil || !c.want.Is(err) {
			t.Fatalf("%s: want the existing code, got %v", c.state, err)
		}
	}
}
