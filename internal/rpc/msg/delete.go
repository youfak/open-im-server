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
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/conversation"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/utils/timeutil"
)

func (m *msgServer) getMinSeqs(maxSeqs map[string]int64) map[string]int64 {
	minSeqs := make(map[string]int64)
	for k, v := range maxSeqs {
		minSeqs[k] = v + 1
	}
	return minSeqs
}

func (m *msgServer) validateDeleteSyncOpt(opt *msg.DeleteSyncOpt) (isSyncSelf, isSyncOther bool) {
	if opt == nil {
		return
	}
	return opt.IsSyncSelf, opt.IsSyncOther
}

func (m *msgServer) ClearConversationsMsg(ctx context.Context, req *msg.ClearConversationsMsgReq) (*msg.ClearConversationsMsgResp, error) {
	if err := authverify.CheckAccess(ctx, req.UserID); err != nil {
		return nil, err
	}
	if err := m.clearConversation(ctx, req.ConversationIDs, req.UserID, req.DeleteSyncOpt); err != nil {
		return nil, err
	}
	return &msg.ClearConversationsMsgResp{}, nil
}

func (m *msgServer) UserClearAllMsg(ctx context.Context, req *msg.UserClearAllMsgReq) (*msg.UserClearAllMsgResp, error) {
	if err := authverify.CheckAccess(ctx, req.UserID); err != nil {
		return nil, err
	}
	// An account level clear may only remove the caller's own history in
	// their own conversations. Clearing for everybody from one account level
	// call would remove other users' history without any per conversation
	// authorization, so it is refused instead of silently downgraded
	// (maintainer decision 2026-12-31, ADR 0021).
	if req.DeleteSyncOpt != nil && req.DeleteSyncOpt.IsSyncOther {
		return nil, servererrs.ErrNoPermission.WrapMsg("an account level clear cannot delete for everyone")
	}
	conversationIDs, err := m.ConversationLocalCache.GetConversationIDs(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	if err := m.clearConversation(ctx, conversationIDs, req.UserID, req.DeleteSyncOpt); err != nil {
		return nil, err
	}
	return &msg.UserClearAllMsgResp{}, nil
}

// DeleteMsgs deletes the given seqs from a conversation owned by req.UserID.
func (m *msgServer) DeleteMsgs(ctx context.Context, req *msg.DeleteMsgsReq) (*msg.DeleteMsgsResp, error) {
	if err := authverify.CheckAccess(ctx, req.UserID); err != nil {
		return nil, err
	}
	conv, err := m.ownedConversation(ctx, req.ConversationID, req.UserID)
	if err != nil {
		return nil, err
	}
	isSyncSelf, isSyncOther := m.validateDeleteSyncOpt(req.DeleteSyncOpt)
	scope := lifecycle.ScopeForMe
	if isSyncOther {
		scope = lifecycle.ScopeForEveryone
	}
	// The server must decide the permission itself: hiding the control in a
	// client is not a permission check, and a conversation record alone says
	// nothing about who may remove the other party's messages.
	authz, err := m.authorizeDelete(ctx, conv, req.UserID, scope, req.Seqs)
	if err != nil {
		return nil, err
	}
	// The deletion evidence must exist before anything is removed: a message
	// without a tombstone can come back from an old snapshot, an old cache, an
	// old push or a restored backup. A refusal here writes nothing at all.
	operationID := req.OperationID
	if operationID == "" {
		// An old client has no stable identifier. The server allocates one so
		// the deletion state stays idempotent and the execution stage can
		// verify the very same identifier.
		operationID = newOperationID()
	}
	tombstone, err := m.recordDeletion(ctx, req.ConversationID, req.UserID, scope, lifecycle.ReasonUserDeleted, req.Seqs, operationID)
	if err != nil {
		return nil, err
	}
	if isSyncOther {
		// The irreversible stage of a both-sides deletion is gated (DEC-81
		// B2). The tombstone above is already persisted, so a refusal here
		// leaves the message hidden and removes nothing from storage.
		execReq := userPhysicalDeleteExecution(authz, operationID, tombstone)
		decision, err := m.checkIrreversibleExecution(ctx, execReq)
		if err != nil {
			m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessNotExecuted)
			return nil, err
		}
		if err := m.MsgDatabase.DeleteMsgsPhysicalBySeqs(ctx, req.ConversationID, req.Seqs); err != nil {
			// The server cannot prove that a failed call removed nothing, so
			// the business result stays unknown instead of being recorded as
			// a definite failure (DEC-81 B5).
			m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessOutcomeFromError(err))
			return nil, err
		}
		m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessExecuted)
		tips := &sdkws.DeleteMsgsTips{UserID: req.UserID, ConversationID: req.ConversationID, Seqs: req.Seqs}
		m.notificationSender.NotificationWithSessionType(ctx, req.UserID, m.conversationAndGetRecvID(conv, req.UserID),
			constant.DeleteMsgsNotification, conv.ConversationType, tips)
	} else {
		if err := m.MsgDatabase.DeleteUserMsgsBySeqs(ctx, req.UserID, req.ConversationID, req.Seqs); err != nil {
			return nil, err
		}
		if isSyncSelf {
			tips := &sdkws.DeleteMsgsTips{UserID: req.UserID, ConversationID: req.ConversationID, Seqs: req.Seqs}
			m.notificationSender.NotificationWithSessionType(ctx, req.UserID, req.UserID, constant.DeleteMsgsNotification, constant.SingleChatType, tips)
		}
	}
	return &msg.DeleteMsgsResp{}, nil
}

// authorizeDelete refuses a deletion the caller is not allowed to make and
// returns the resolved stage one decision of an allowed one.
//
// The decision is taken from the stored messages and the server resolved
// group role, never from anything the client supplied. Anything the policy
// cannot interpret is refused. The resolved request and decision are returned
// so the execution stage verifies the same decision instead of taking a
// second, possibly different one.
func (m *msgServer) authorizeDelete(ctx context.Context, conv *conversation.Conversation, userID string, scope lifecycle.Scope, seqs []int64) (deleteAuthorization, error) {
	targets, err := m.deleteTargets(ctx, conv.ConversationID, userID, seqs)
	if err != nil {
		return deleteAuthorization{}, err
	}
	kind := conversationKind(conv.ConversationType)
	role := lifecycle.GroupRoleUnknown
	if kind == lifecycle.ConversationGroup {
		role = m.groupRole(ctx, conv.GroupID, userID)
	}
	action := lifecycle.ActionDeleteForEveryone
	if scope == lifecycle.ScopeForMe {
		action = lifecycle.ActionDeleteForMe
	}
	// The request is the same one lifecycle.AuthorizeDelete builds for the
	// same inputs; it is built here so the audit record and the execution
	// stage can see the resolved targets and reason.
	authzReq := lifecycle.Request{
		Action:              action,
		Actor:               lifecycle.UserActor(userID),
		Scope:               scope,
		ConversationID:      conv.ConversationID,
		ConversationKind:    kind,
		GroupRole:           role,
		Targets:             targets,
		ParticipantVerified: true,
		Reason:              lifecycle.ReasonUserDeleted,
	}
	decision := lifecycle.Authorize(authzReq)
	if decision.Allowed {
		return deleteAuthorization{Request: authzReq, Decision: decision}, nil
	}
	log.ZDebug(ctx, "DeleteMsgs refused", "conversationID", conv.ConversationID, "scope", scope,
		"reason", decision.Reason, "seq", decision.DeniedSeq)
	return deleteAuthorization{}, servererrs.ErrNoPermission.WrapMsg("deletion is not allowed")
}

// authorizeClear refuses a history clear the caller is not allowed to make.
//
// The group role is resolved by the server. The independent
// canClearGroupHistory permission is not implemented yet (ADR 0021, T5.11),
// so it is passed as false, which refuses every group administrator.
func (m *msgServer) authorizeClear(ctx context.Context, conv *conversation.Conversation, userID string, scope lifecycle.Scope) error {
	kind := conversationKind(conv.ConversationType)
	role := lifecycle.GroupRoleUnknown
	if kind == lifecycle.ConversationGroup {
		role = m.groupRole(ctx, conv.GroupID, userID)
	}
	decision := lifecycle.AuthorizeClear(scope, userID, kind, role, false)
	if decision.Allowed {
		return nil
	}
	log.ZDebug(ctx, "ClearConversationsMsg refused", "conversationID", conv.ConversationID, "scope", scope,
		"reason", decision.Reason)
	return servererrs.ErrNoPermission.WrapMsg("clearing the conversation history is not allowed")
}

// deleteTargets resolves who sent each requested sequence. A sequence that
// cannot be read stays unresolved, and the policy refuses it instead of
// assuming anything about it.
func (m *msgServer) deleteTargets(ctx context.Context, conversationID string, userID string, seqs []int64) ([]lifecycle.Target, error) {
	if len(seqs) == 0 {
		return nil, nil
	}
	msgs, err := m.MsgDatabase.GetMessageBySeqsDB(ctx, conversationID, userID, seqs)
	if err != nil {
		return nil, err
	}
	bySeq := make(map[int64]*model.MsgInfoModel, len(msgs))
	for _, info := range msgs {
		if info == nil || info.Msg == nil {
			continue
		}
		bySeq[info.Msg.Seq] = info
	}
	targets := make([]lifecycle.Target, 0, len(seqs))
	for _, seq := range seqs {
		info, ok := bySeq[seq]
		if !ok || info.Msg == nil || info.Msg.SendID == "" {
			targets = append(targets, lifecycle.Target{Seq: seq})
			continue
		}
		targets = append(targets, lifecycle.Target{Seq: seq, SendID: info.Msg.SendID, Found: true})
	}
	return targets, nil
}

// conversationKind maps the protocol conversation type onto the policy kind.
// An unmapped type stays unknown and is therefore refused.
func conversationKind(conversationType int32) lifecycle.ConversationKind {
	switch conversationType {
	case constant.SingleChatType:
		return lifecycle.ConversationSingle
	case constant.ReadGroupChatType, constant.WriteGroupChatType:
		return lifecycle.ConversationGroup
	case constant.NotificationChatType:
		return lifecycle.ConversationNotification
	default:
		return lifecycle.ConversationUnknown
	}
}

// groupRole resolves the caller's role from the server side. A role that
// cannot be resolved stays unknown, which the policy refuses.
func (m *msgServer) groupRole(ctx context.Context, groupID string, userID string) lifecycle.GroupRole {
	member, err := m.GroupLocalCache.GetGroupMember(ctx, groupID, userID)
	if err != nil || member == nil {
		return lifecycle.GroupRoleUnknown
	}
	switch member.RoleLevel {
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

// ownedConversation returns the conversation owned by ownerUserID, or ErrNoPermission.
func (m *msgServer) ownedConversation(
	ctx context.Context,
	conversationID string,
	ownerUserID string,
) (*conversation.Conversation, error) {
	conv, err := m.conversationClient.GetConversation(ctx, conversationID, ownerUserID)
	if err != nil {
		if servererrs.ErrRecordNotFound.Is(err) {
			return nil, servererrs.ErrNoPermission.WrapMsg("conversation is not owned by the user")
		}
		return nil, err
	}
	return conv, nil
}

func (m *msgServer) DeleteMsgPhysicalBySeq(ctx context.Context, req *msg.DeleteMsgPhysicalBySeqReq) (*msg.DeleteMsgPhysicalBySeqResp, error) {
	if err := authverify.CheckAdmin(ctx); err != nil {
		return nil, err
	}
	// The gate runs before the first storage operation of this entry, so a
	// refusal writes nothing and deletes nothing (DEC-81 B1, B2).
	execReq := m.adminPhysicalDeleteExecution(ctx, req.ConversationID, req.Seqs)
	decision, err := m.checkIrreversibleExecution(ctx, execReq)
	if err != nil {
		m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessNotExecuted)
		return nil, err
	}
	if err := m.MsgDatabase.DeleteMsgsPhysicalBySeqs(ctx, req.ConversationID, req.Seqs); err != nil {
		m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessOutcomeFromError(err))
		return nil, err
	}
	m.recordExecutionOutcome(ctx, execReq, decision, lifecycle.BusinessExecuted)
	return &msg.DeleteMsgPhysicalBySeqResp{}, nil
}

func (m *msgServer) DeleteMsgPhysical(ctx context.Context, req *msg.DeleteMsgPhysicalReq) (*msg.DeleteMsgPhysicalResp, error) {
	if err := authverify.CheckAdmin(ctx); err != nil {
		return nil, err
	}
	// The only storage effect of this entry is DestructMsgs, which is gated
	// before its first storage operation, so this entry inherits the gate.
	remainTime := timeutil.GetCurrentTimestampBySecond() - req.Timestamp
	if _, err := m.DestructMsgs(ctx, &msg.DestructMsgsReq{Timestamp: remainTime, Limit: 9999}); err != nil {
		return nil, err
	}
	return &msg.DeleteMsgPhysicalResp{}, nil
}

func (m *msgServer) clearConversation(ctx context.Context, conversationIDs []string, userID string, deleteSyncOpt *msg.DeleteSyncOpt) error {
	conversations, err := m.conversationClient.GetConversations(ctx, conversationIDs, userID)
	if err != nil {
		return err
	}
	var existConversationIDs []string
	for _, conversation := range conversations {
		existConversationIDs = append(existConversationIDs, conversation.ConversationID)
	}
	log.ZDebug(ctx, "ClearConversationsMsg", "existConversationIDs", existConversationIDs)
	// The permission must be settled before anything is written: clearing a
	// history hides a whole range, so an unauthorized clear is worse than an
	// unauthorized single deletion. The batch is refused as a whole, because
	// a partially cleared batch cannot be undone by the caller.
	isSyncSelf, isSyncOther := m.validateDeleteSyncOpt(deleteSyncOpt)
	scope := lifecycle.ScopeForMe
	if isSyncOther {
		scope = lifecycle.ScopeForEveryone
	}
	for _, conv := range conversations {
		if err := m.authorizeClear(ctx, conv, userID, scope); err != nil {
			return err
		}
	}
	maxSeqs, err := m.MsgDatabase.GetMaxSeqs(ctx, existConversationIDs)
	if err != nil {
		return err
	}
	// The sequence lookup above opened a window in which a member could be
	// removed or a role could change, so the permission is verified again at
	// the moment of the commit. Nothing has been written yet, so the batch is
	// still refused as a whole (maintainer decision 2026-12-31, ADR 0021).
	for _, conv := range conversations {
		if err := m.authorizeClear(ctx, conv, userID, scope); err != nil {
			return err
		}
	}
	// The deletion evidence must exist before anything is written: a message
	// without a tombstone can come back from an old snapshot, an old cache, an
	// old push or a restored backup. A cleared history is one range record per
	// conversation, and its end is the server own maximum sequence, so a
	// message sent while the clear runs stays visible.
	//
	// The request carries no operation identifier yet, so the server allocates
	// one. A retry of such a request is therefore not idempotent across
	// requests; it only records the same range again, which hides the same
	// messages and nothing more.
	for _, conv := range conversations {
		through := maxSeqs[conv.ConversationID]
		if through <= 0 {
			// Nothing was ever written to this conversation.
			continue
		}
		if _, err := m.recordRangeDeletion(ctx, conv.ConversationID, userID, scope, lifecycle.ReasonCleared, 1, through, ""); err != nil {
			return err
		}
	}
	if !isSyncOther {
		setSeqs := m.getMinSeqs(maxSeqs)
		if err := m.MsgDatabase.SetUserConversationsMinSeqs(ctx, userID, setSeqs); err != nil {
			return err
		}
		ownerUserIDs := []string{userID}
		for conversationID, seq := range setSeqs {
			if err := m.conversationClient.SetConversationMinSeq(ctx, conversationID, ownerUserIDs, seq); err != nil {
				return err
			}
		}
		// notification 2 self
		if isSyncSelf {
			tips := &sdkws.ClearConversationTips{UserID: userID, ConversationIDs: existConversationIDs}
			m.notificationSender.NotificationWithSessionType(ctx, userID, userID, constant.ClearConversationNotification, constant.SingleChatType, tips)
		}
	} else {
		if err := m.MsgDatabase.SetMinSeqs(ctx, m.getMinSeqs(maxSeqs)); err != nil {
			return err
		}
		for _, conversation := range conversations {
			tips := &sdkws.ClearConversationTips{UserID: userID, ConversationIDs: []string{conversation.ConversationID}}
			m.notificationSender.NotificationWithSessionType(ctx, userID, m.conversationAndGetRecvID(conversation, userID), constant.ClearConversationNotification, conversation.ConversationType, tips)
		}
	}
	if err := m.MsgDatabase.UserSetHasReadSeqs(ctx, userID, maxSeqs); err != nil {
		return err
	}
	return nil
}
