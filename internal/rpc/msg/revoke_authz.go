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
	"crypto/rand"
	"encoding/hex"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/tools/log"
)

// revokeSubject is the authenticated subject of a revocation. Both fields
// come from the request context: a request payload can never name the
// subject, and an administrator is never disguised as a user (maintainer
// decision 2026-12-31).
type revokeSubject struct {
	UserID  string
	IsAdmin bool
}

// revokeTarget is what the server read about the message being revoked. The
// group roles are resolved from server state, never from the request.
type revokeTarget struct {
	ConversationID  string
	Seq             int64
	SendID          string
	SessionType     int32
	CallerGroupRole lifecycle.GroupRole
	SenderGroupRole lifecycle.GroupRole
}

// newGrantVerifier builds the permission verifier from configuration. An
// invalid grant is an error, so the service refuses to start instead of
// running with an unusable grant. An empty configuration denies every
// permission, which is the default of a new deployment.
func newGrantVerifier(cfg config.Permissions) (lifecycle.GrantVerifier, error) {
	grants := make([]lifecycle.Grant, 0, len(cfg.Grants))
	for _, g := range cfg.Grants {
		grants = append(grants, lifecycle.Grant{
			Permission:    lifecycle.Permission(g.Permission),
			GranteeUserID: g.GranteeUserID,
			GrantedBy:     g.GrantedBy,
			Basis:         g.Basis,
			GrantedAtMs:   g.GrantedAtMs,
			Source:        g.Source,
		})
	}
	s, err := lifecycle.NewStaticGrants(grants...)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// revokeConversationKind maps a stored session type to the policy's
// conversation kind. An unsupported session type is reported instead of
// guessed.
func revokeConversationKind(sessionType int32) (lifecycle.ConversationKind, bool) {
	switch sessionType {
	case constant.SingleChatType:
		return lifecycle.ConversationSingle, true
	case constant.ReadGroupChatType:
		return lifecycle.ConversationGroup, true
	default:
		return lifecycle.ConversationUnknown, false
	}
}

// revokeGroupRole maps a stored group role level. An unknown level stays
// GroupRoleUnknown, which every policy refuses; it is never treated as a
// manager.
func revokeGroupRole(level int32) lifecycle.GroupRole {
	switch level {
	case constant.GroupOwner:
		return lifecycle.GroupRoleOwner
	case constant.GroupAdmin:
		return lifecycle.GroupRoleAdmin
	case constant.GroupOrdinaryUsers:
		return lifecycle.GroupRoleMember
	default:
		return lifecycle.GroupRoleUnknown
	}
}

// revokeAction decides which policy decides a revocation.
//
// The actor class comes from the authenticated context only. An
// administrator revoking another account's message always goes through the
// administrative policy, which requires the explicit im.message.revoke
// grant; it is never routed through the user policy. An administrator
// revoking their own message is a self revocation: it grants nothing beyond
// what any sender already has, so the user policy decides it.
func revokeAction(subject revokeSubject, target revokeTarget) lifecycle.Action {
	if subject.IsAdmin && target.SendID != subject.UserID {
		return lifecycle.ActionAdminRevoke
	}
	return lifecycle.ActionRevoke
}

// buildRevokeRequest builds the authorization request of one revocation from
// server state only. A revocation replaces content instead of hiding a
// message, so the request never asks for a tombstone.
func buildRevokeRequest(action lifecycle.Action, subject revokeSubject, target revokeTarget,
	kind lifecycle.ConversationKind, operationID, auditTraceID string, grant lifecycle.Grant) lifecycle.Request {
	req := lifecycle.Request{
		Action:           action,
		ConversationID:   target.ConversationID,
		ConversationKind: kind,
		Targets: []lifecycle.Target{{
			Seq:        target.Seq,
			SendID:     target.SendID,
			Found:      true,
			SenderRole: target.SenderGroupRole,
		}},
		OperationID:  operationID,
		AuditTraceID: auditTraceID,
		Reason:       lifecycle.ReasonRevoked,
	}
	if action == lifecycle.ActionAdminRevoke {
		req.Actor = lifecycle.IMAdminActor(subject.UserID)
		req.AdminGrant = grant
		return req
	}
	req.Actor = lifecycle.UserActor(subject.UserID)
	req.GroupRole = target.CallerGroupRole
	return req
}

// newAuditTraceID returns a random identifier correlating an administrative
// revocation with its audit record. It reads the cryptographic random
// source and reports a failure instead of returning a predictable value.
func newAuditTraceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// revokeExecution describes what happened after the authorization decision.
type revokeExecution string

const (
	revokeExecutionNotAttempted revokeExecution = "not_attempted"
	revokeExecutionSucceeded    revokeExecution = "succeeded"
	revokeExecutionFailed       revokeExecution = "failed"
	// revokeExecutionIdempotent marks an authorized revocation of a message
	// that already carried a revocation record: nothing was written and no
	// notification was sent.
	revokeExecutionIdempotent revokeExecution = "idempotent_noop"
)

// logRevokeAudit writes the audit record of one revocation. It records the
// operation identifier, the actor identity, the permission basis, the
// reason, the conversation and message identifiers, the time, the result and
// the audit trace identifier. It never writes message content.
//
// The audit sink is the structured server log. There is no durable audit
// store yet, so this record is evidence only for as long as the log is
// retained.
func logRevokeAudit(ctx context.Context, rec lifecycle.AuditRecord, execution revokeExecution) {
	log.ZInfo(ctx, "revoke audit",
		"action", int(rec.Action),
		"operationID", rec.OperationID,
		"auditTraceID", rec.AuditTraceID,
		"actor", int(rec.Actor),
		"actorUserID", rec.ActorUserID,
		"permission", string(rec.AdminGrant.Permission),
		"permissionBasis", rec.AdminGrant.Basis,
		"grantedBy", rec.AdminGrant.GrantedBy,
		"reason", int(rec.DeleteReason),
		"conversationID", rec.ConversationID,
		"targetSeqs", rec.TargetSeqs,
		"atMs", rec.AtMs,
		"allowed", rec.Allowed,
		"authzReason", int(rec.AuthzReason),
		"deniedSeq", rec.DeniedSeq,
		"revokeKind", int(rec.RevokeKind),
		"requiresTombstone", rec.RequiresTombstone,
		"execution", string(execution),
	)
}
