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

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// checkIrreversibleExecution runs the second stage of the two stage deletion
// gate immediately before an irreversible storage operation (maintainer
// decision 2027-01-01, DEC-81 B1 and B2).
//
// It never writes and never deletes. A refusal is returned as an existing
// server error code; the precise classification stays in the redacted
// diagnostic record. The decision is returned so the caller can record the
// audit result separately from the business execution result (DEC-81 B5).
func (m *msgServer) checkIrreversibleExecution(ctx context.Context, req lifecycle.ExecutionRequest) (lifecycle.ExecutionDecision, error) {
	decision := lifecycle.CheckExecution(ctx, m.executionGate, req)
	if decision.Allowed {
		return decision, nil
	}
	log.ZWarn(ctx, "irreversible deletion refused by the execution gate", nil,
		lifecycle.ExecutionLogFields(req, decision)...)
	return decision, executionRefusalError(decision.Reason)
}

// recordExecutionOutcome records the business execution result and the audit
// result of one irreversible operation separately (maintainer decision
// 2027-01-01, DEC-81 B5).
//
// The business outcome must come from the server own storage call: nothing a
// client reports may be passed here. The record is a redacted diagnostic
// value and is not persisted, because the complete evidence model has to be
// decided before persistence is wired (DEC-81 B7). No state is stored, so
// nothing here can become a permanent denial lock.
func (m *msgServer) recordExecutionOutcome(ctx context.Context, req lifecycle.ExecutionRequest, decision lifecycle.ExecutionDecision, business lifecycle.BusinessExecutionOutcome) {
	rec := lifecycle.NewExecutionOutcomeRecord(req, decision, business)
	fields := lifecycle.ExecutionOutcomeLogFields(rec)
	if rec.State == lifecycle.ExecutionStateNone && !rec.Divergent() {
		log.ZInfo(ctx, "irreversible deletion executed", fields...)
		return
	}
	log.ZWarn(ctx, "irreversible deletion outcome is not a verified success", nil, fields...)
}

// destructOutcome classifies a document sweep that stopped with an error.
//
// A sweep that already removed documents is partial: the server can prove
// that part of the targets are gone and cannot prove that the rest is intact.
// A sweep that removed nothing before the error is unknown, because no
// storage layer proves that a failed call removed nothing.
func destructOutcome(deletedDocs int, err error) lifecycle.BusinessExecutionOutcome {
	if deletedDocs > 0 {
		return lifecycle.BusinessExecutionPartial
	}
	return lifecycle.BusinessOutcomeFromError(err)
}

// executionRefusalError maps an internal refusal to an existing server error
// code.
//
// No public error code is added (DEC-81 B4). The stable code wiring of DEC-47
// is not implemented, so SECURITY_BLOCKED, CONFLICT and UNKNOWN_OUTCOME must
// not be claimed here: this mapping is the interim reuse of existing codes.
func executionRefusalError(reason lifecycle.ExecutionRefusalReason) error {
	switch reason {
	case lifecycle.ExecutionAuthorizationNotAllowed,
		lifecycle.ExecutionActorNotVerified,
		lifecycle.ExecutionPermissionNotRegistered,
		lifecycle.ExecutionPermissionNotGranted:
		return servererrs.ErrNoPermission.WrapMsg("the deletion is not allowed")
	case lifecycle.ExecutionIdempotencyKeyMissing,
		lifecycle.ExecutionReasonUnknown,
		lifecycle.ExecutionTargetsMissing,
		lifecycle.ExecutionTargetNotFound,
		lifecycle.ExecutionAuditConflict:
		return servererrs.ErrArgs.WrapMsg("the deletion request is malformed")
	case lifecycle.ExecutionAuditPersistFailed,
		lifecycle.ExecutionAuditNotDurable,
		lifecycle.ExecutionAuditOutcomeUnknown:
		return servererrs.ErrDatabase.WrapMsg("the deletion audit could not be confirmed")
	default:
		return servererrs.ErrInternalServer.WrapMsg("the deletion could not be verified")
	}
}

// deleteAuthorization is the resolved stage one input and decision of one user
// deletion, so the execution stage verifies the same decision instead of
// taking a second, possibly different one.
type deleteAuthorization struct {
	Request  lifecycle.Request
	Decision lifecycle.AuthzDecision
}

// unresolvedTargets builds targets the server has not read. It is used by an
// administrative entry that has no user view to read the messages through: the
// gate then refuses instead of assuming what would be removed.
func unresolvedTargets(seqs []int64) []lifecycle.Target {
	targets := make([]lifecycle.Target, 0, len(seqs))
	for _, seq := range seqs {
		targets = append(targets, lifecycle.Target{Seq: seq})
	}
	return targets
}

// adminPhysicalDeleteExecution builds the gate input of an administrator
// physical delete from server state only.
//
// The public requests (msg.DeleteMsgPhysicalBySeqReq, msg.DeleteMsgPhysicalReq
// and msg.DestructMsgsReq) carry neither a deletion reason nor an operation
// identifier, and no fine-grained permission is registered for the action.
// Neither is invented here: a server invented reason would misdescribe the
// evidence, and the authorization stage requires both. The gate therefore
// refuses, which is the explicit refusal DEC-81 B1 asks for while the
// capability is missing. It is not a fix and must not be reported as one.
func (m *msgServer) adminPhysicalDeleteExecution(ctx context.Context, conversationID string, seqs []int64) lifecycle.ExecutionRequest {
	authzReq := lifecycle.Request{
		Action:           lifecycle.ActionAdminPhysicalDelete,
		Actor:            lifecycle.IMAdminActor(mcontext.GetOpUserID(ctx)),
		Scope:            lifecycle.ScopeForEveryone,
		ConversationID:   conversationID,
		ConversationKind: lifecycle.ConversationUnknown,
		Targets:          unresolvedTargets(seqs),
	}
	decision := lifecycle.Authorize(authzReq)
	return lifecycle.ExecutionRequest{
		Action:           authzReq.Action,
		Actor:            authzReq.Actor,
		Scope:            authzReq.Scope,
		Reason:           authzReq.Reason,
		ConversationID:   authzReq.ConversationID,
		ConversationKind: authzReq.ConversationKind,
		Targets:          authzReq.Targets,
		OperationID:      authzReq.OperationID,
		AuditTraceID:     authzReq.AuditTraceID,
		Authorization:    decision,
		AuditRecord:      lifecycle.NewAuditRecord(authzReq, decision),
	}
}

// destructExecution builds the gate input of a document sweep. The sweep
// deletes whole message documents older than a timestamp, so no target set is
// enumerated before the gate: the gate refuses instead of deleting documents
// whose content was never verified.
func (m *msgServer) destructExecution(ctx context.Context) lifecycle.ExecutionRequest {
	return m.adminPhysicalDeleteExecution(ctx, "", nil)
}

// userPhysicalDeleteExecution builds the gate input of the irreversible stage
// of an authorized both-sides deletion.
//
// TombstoneDurable is false because no ledger reports a durability confirmation
// at the approved level (DEC-81 B3); passing true would be a false claim.
func userPhysicalDeleteExecution(authz deleteAuthorization, operationID string, tombstone lifecycle.Result) lifecycle.ExecutionRequest {
	req := authz.Request
	req.OperationID = operationID
	return lifecycle.ExecutionRequest{
		Action:             req.Action,
		Actor:              req.Actor,
		Scope:              req.Scope,
		Reason:             req.Reason,
		ConversationID:     req.ConversationID,
		ConversationKind:   req.ConversationKind,
		Targets:            req.Targets,
		OperationID:        operationID,
		Authorization:      authz.Decision,
		TombstoneAppended:  true,
		TombstoneDurable:   false,
		TombstoneDuplicate: tombstone.Duplicate,
		AuditRecord:        lifecycle.NewAuditRecord(req, authz.Decision),
	}
}
