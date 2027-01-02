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

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// A notification conversation is the one session type whose delivery skips
// the ordinary send authorization, so it carries its own gate.
//
// The gate asks four questions and refuses unless all four answer yes:
//
//  1. the authenticated subject of the request is the sender named in the
//     payload. An administrator is not an exception: the long connection
//     authenticated one account and that account may notify only in its own
//     name, so no caller can speak for a notification account.
//  2. the event type is the one this conversation carries. The business
//     notification and the server's own notification range travel in an
//     ordinary conversation, where the ordinary authorization applies.
//  3. the sender account the server reads may notify. The permission comes
//     from server state, never from the request, and an account the server
//     cannot read is refused instead of guessed.
//  4. the target is exactly one user. A group target would reach every member
//     through a path that never checks membership.
//
// The gate reads identifiers and an account level only. It never reads the
// body of a notification, so nothing it logs can carry one.

// notificationSenderReader reads the account of a notification sender from
// server state.
type notificationSenderReader interface {
	GetUserInfo(ctx context.Context, userID string) (*sdkws.UserInfo, error)
}

// notificationRequest is what the gate decided on. It holds routing
// identifiers only.
type notificationRequest struct {
	opUserID    string
	sendID      string
	recvID      string
	groupID     string
	contentType int32
}

// refuseNotification records one refusal and returns it. The record names
// the identifiers of the attempt and the reason, never the body.
func refuseNotification(ctx context.Context, reason string, r notificationRequest) error {
	err := servererrs.ErrNoPermission.WrapMsg("notification send refused: " + reason)
	// The logger already records the operation user of the context, which is
	// the subject this gate compared, so the record does not repeat it.
	log.ZWarn(ctx, "notification send refused", err,
		"reason", reason,
		"sendID", r.sendID,
		"recvID", r.recvID,
		"groupID", r.groupID,
		"contentType", r.contentType,
	)
	return err
}

// authorizeNotificationSend decides whether one message may travel in a
// notification conversation.
func authorizeNotificationSend(ctx context.Context, data *sdkws.MsgData, reader notificationSenderReader) error {
	if data == nil {
		return servererrs.ErrArgs.WrapMsg("msgData is nil")
	}
	r := notificationRequest{
		opUserID:    mcontext.GetOpUserID(ctx),
		sendID:      data.SendID,
		recvID:      data.RecvID,
		groupID:     data.GroupID,
		contentType: data.ContentType,
	}
	if r.opUserID == "" || r.opUserID != r.sendID {
		return refuseNotification(ctx, "the authenticated subject is not the sender", r)
	}
	if r.contentType != constant.OANotification {
		return refuseNotification(ctx, "the event type is not carried in a notification conversation", r)
	}
	if r.recvID == "" || r.groupID != "" {
		return refuseNotification(ctx, "the target is not exactly one user", r)
	}
	if reader == nil {
		return refuseNotification(ctx, "the sender account cannot be read", r)
	}
	info, err := reader.GetUserInfo(ctx, r.sendID)
	if err != nil || info == nil {
		return refuseNotification(ctx, "the sender account cannot be read", r)
	}
	if info.AppMangerLevel < constant.AppAdmin {
		return refuseNotification(ctx, "the sender account may not notify", r)
	}
	return nil
}

// authorizeNotificationSend resolves the sender account of this server and
// applies the gate. A server without an account source refuses every
// notification.
func (m *msgServer) authorizeNotificationSend(ctx context.Context, data *sdkws.MsgData) error {
	var reader notificationSenderReader
	if m.UserLocalCache != nil {
		reader = m.UserLocalCache
	}
	return authorizeNotificationSend(ctx, data, reader)
}
