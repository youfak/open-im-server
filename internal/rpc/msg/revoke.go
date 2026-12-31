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
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/mcontext"
	"github.com/openimsdk/tools/utils/datautil"
)

// RevokeMsg revokes one message.
//
// The subject is the authenticated caller taken from the context: a request
// field can never name it, and an administrator is never disguised as a
// user. An administrator revoking another account's message needs the
// explicit im.message.revoke grant; holding an administrator account is
// never enough (maintainer decision 2026-12-31). The decision is taken by
// the unified authorization module, and a revocation replaces content
// instead of hiding a message, so no tombstone is written.
func (m *msgServer) RevokeMsg(ctx context.Context, req *msg.RevokeMsgReq) (*msg.RevokeMsgResp, error) {
	opUserID := mcontext.GetOpUserID(ctx)
	if opUserID == "" {
		return nil, errs.ErrNoPermission.WrapMsg("caller is not authenticated")
	}
	if req.UserID == "" {
		return nil, errs.ErrArgs.WrapMsg("user_id is empty")
	}
	// A request may not name a subject other than the authenticated caller.
	if req.UserID != opUserID {
		return nil, errs.ErrNoPermission.WrapMsg("user_id does not match the authenticated caller")
	}
	if req.ConversationID == "" {
		return nil, errs.ErrArgs.WrapMsg("conversation_id is empty")
	}
	if req.Seq < 0 {
		return nil, errs.ErrArgs.WrapMsg("seq is invalid")
	}
	if err := authverify.CheckAccess(ctx, opUserID); err != nil {
		return nil, err
	}
	user, err := m.UserLocalCache.GetUserInfo(ctx, opUserID)
	if err != nil {
		return nil, err
	}
	_, _, msgs, err := m.MsgDatabase.GetMsgBySeqs(ctx, opUserID, req.ConversationID, []int64{req.Seq})
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 || msgs[0] == nil {
		return nil, errs.ErrRecordNotFound.WrapMsg("msg not found")
	}
	if msgs[0].ContentType == constant.MsgRevokeNotification {
		return nil, servererrs.ErrMsgAlreadyRevoke.WrapMsg("msg already revoke")
	}
	kind, ok := revokeConversationKind(msgs[0].SessionType)
	if !ok {
		return nil, errs.ErrInternalServer.WrapMsg("msg sessionType not supported", "sessionType", msgs[0].SessionType)
	}

	target := revokeTarget{
		ConversationID: req.ConversationID,
		Seq:            req.Seq,
		SendID:         msgs[0].SendID,
		SessionType:    msgs[0].SessionType,
	}
	subject := revokeSubject{UserID: opUserID, IsAdmin: authverify.IsAdmin(ctx)}
	action := revokeAction(subject, target)

	// role is the revoker role stored with the revoked content. An
	// administrative revocation stores no group role, exactly as before.
	var role int32
	if action == lifecycle.ActionRevoke {
		if kind == lifecycle.ConversationGroup {
			members, err := m.GroupLocalCache.GetGroupMemberInfoMap(ctx, msgs[0].GroupID,
				datautil.Distinct([]string{opUserID, msgs[0].SendID}))
			if err != nil {
				return nil, err
			}
			if member := members[opUserID]; member != nil {
				role = member.RoleLevel
				target.CallerGroupRole = revokeGroupRole(member.RoleLevel)
			}
			if sender := members[msgs[0].SendID]; sender != nil {
				target.SenderGroupRole = revokeGroupRole(sender.RoleLevel)
			}
		} else {
			role = user.AppMangerLevel
		}
	}

	var (
		grant        lifecycle.Grant
		auditTraceID string
	)
	if action == lifecycle.ActionAdminRevoke {
		auditTraceID, err = newAuditTraceID()
		if err != nil {
			return nil, errs.ErrInternalServer.WrapMsg("audit trace id is unavailable")
		}
		verifier := m.revokeGrants
		if verifier == nil {
			// Fail closed: an unwired verifier denies every permission.
			verifier = lifecycle.DenyAllGrants()
		}
		// A missing grant is not an error here: the policy refuses the request
		// and the refusal is audited like any other.
		grant, _ = verifier.Verify(lifecycle.PermissionMessageRevoke, opUserID)
	}

	authzReq := buildRevokeRequest(action, subject, target, kind, mcontext.GetOperationID(ctx), auditTraceID, grant)
	decision := lifecycle.Authorize(authzReq)
	rec := lifecycle.NewAuditRecordAt(authzReq, decision, time.Now().UnixMilli(), auditTraceID)
	if !decision.Allowed {
		logRevokeAudit(ctx, rec, revokeExecutionNotAttempted)
		return nil, errs.ErrNoPermission.WrapMsg("no permission", "authzReason", int(decision.Reason))
	}

	now := time.Now().UnixMilli()
	if err := m.MsgDatabase.RevokeMsg(ctx, req.ConversationID, req.Seq, &model.RevokeModel{
		Role:     role,
		UserID:   opUserID,
		Nickname: user.Nickname,
		Time:     now,
	}); err != nil {
		logRevokeAudit(ctx, rec, revokeExecutionFailed)
		return nil, err
	}
	logRevokeAudit(ctx, rec, revokeExecutionSucceeded)

	tips := sdkws.RevokeMsgTips{
		RevokerUserID:  opUserID,
		ClientMsgID:    msgs[0].ClientMsgID,
		RevokeTime:     now,
		Seq:            req.Seq,
		SesstionType:   msgs[0].SessionType,
		ConversationID: req.ConversationID,
		// Only a revocation authorized through the administrative policy is a
		// system administrator revocation; a group manager revocation and a
		// self revocation are told apart by the revoker and the stored role.
		IsAdminRevoke: decision.RevokeKind == lifecycle.RevokeKindSystemAdmin,
	}
	var recvID string
	if msgs[0].SessionType == constant.ReadGroupChatType {
		recvID = msgs[0].GroupID
	} else {
		recvID = msgs[0].RecvID
	}
	m.notificationSender.NotificationWithSessionType(ctx, opUserID, recvID, constant.MsgRevokeNotification, msgs[0].SessionType, &tips)
	m.webhookAfterRevokeMsg(ctx, &m.config.WebhooksConfig.AfterRevokeMsg, req)
	return &msg.RevokeMsgResp{}, nil
}
