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
	"strconv"
	"strings"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/conversation"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// Conversation identifier prefixes the pull entry can interpret. Notification
// conversations (n_, sn_) and every other prefix are deliberately absent: a
// stream whose conversation type cannot be established is refused instead of
// being treated as readable.
const (
	singleConversationPrefix = "si_"
	groupConversationPrefix  = "g_"
	superGroupPrefix         = "sg_"
)

// lifecycleConversationReader reads the caller's own conversation record. It is
// satisfied by the conversation RPC client and exists so the pull entry can be
// tested without a live conversation service.
type lifecycleConversationReader interface {
	GetConversation(ctx context.Context, conversationID string, ownerUserID string) (*conversation.Conversation, error)
}

// lifecycleGroupMemberReader reads one group member. It is satisfied by the
// group local cache and exists for the same reason.
type lifecycleGroupMemberReader interface {
	GetGroupMember(ctx context.Context, groupID string, userID string) (*sdkws.GroupMemberFullInfo, error)
}

// lifecycleConversationAccess decides from server side state only whether the
// authenticated account participates in a conversation. Every path that cannot
// establish participation returns false (or an error), never an implicit yes.
type lifecycleConversationAccess interface {
	Member(ctx context.Context, conversationID string, userID string) (bool, error)
}

// lifecycleAccess is the production membership resolver backed by the
// conversation RPC client and the group member cache.
type lifecycleAccess struct {
	conversations lifecycleConversationReader
	groups        lifecycleGroupMemberReader
}

func newLifecycleAccess(conversations lifecycleConversationReader, groups lifecycleGroupMemberReader) lifecycleAccess {
	return lifecycleAccess{conversations: conversations, groups: groups}
}

// Member implements lifecycleConversationAccess.
//
// A notification conversation or an unknown prefix is refused. A single chat
// requires the server to resolve both parties of the conversation and the
// caller to be one of them. A group chat requires the server side member
// lookup to resolve the caller as a member of the group. Any lookup failure or
// malformed record is a refusal.
func (a lifecycleAccess) Member(ctx context.Context, conversationID string, userID string) (bool, error) {
	if userID == "" || conversationID == "" {
		return false, nil
	}
	switch {
	case strings.HasPrefix(conversationID, singleConversationPrefix):
		return a.singleChatMember(ctx, conversationID, userID)
	case strings.HasPrefix(conversationID, groupConversationPrefix),
		strings.HasPrefix(conversationID, superGroupPrefix):
		return a.groupChatMember(ctx, conversationID, userID)
	default:
		// Notification conversations (n_, sn_) and unknown prefixes.
		return false, nil
	}
}

func (a lifecycleAccess) singleChatMember(ctx context.Context, conversationID string, userID string) (bool, error) {
	if a.conversations == nil {
		return false, nil
	}
	conv, err := a.conversations.GetConversation(ctx, conversationID, userID)
	if err != nil {
		return false, err
	}
	if conv == nil {
		return false, nil
	}
	// The conversation type must be established as a single chat; a record of
	// another type is not accepted just because its identifier has that shape.
	if conversationKind(conv.ConversationType) != lifecycle.ConversationSingle {
		return false, nil
	}
	if conv.ConversationID != conversationID {
		return false, nil
	}
	// Both parties must come from the server record, and the caller must be
	// one of them. A record missing a side, or naming one account twice, does
	// not describe a single chat between two parties.
	if conv.OwnerUserID == "" || conv.UserID == "" || conv.OwnerUserID == conv.UserID {
		return false, nil
	}
	if userID != conv.OwnerUserID && userID != conv.UserID {
		return false, nil
	}
	return true, nil
}

func (a lifecycleAccess) groupChatMember(ctx context.Context, conversationID string, userID string) (bool, error) {
	if a.groups == nil {
		return false, nil
	}
	var groupID string
	if strings.HasPrefix(conversationID, superGroupPrefix) {
		groupID = strings.TrimPrefix(conversationID, superGroupPrefix)
	} else {
		groupID = strings.TrimPrefix(conversationID, groupConversationPrefix)
	}
	if groupID == "" {
		return false, nil
	}
	member, err := a.groups.GetGroupMember(ctx, groupID, userID)
	if err != nil {
		return false, err
	}
	if member == nil {
		return false, nil
	}
	if member.GroupID != "" && member.GroupID != groupID {
		return false, nil
	}
	if member.UserID != "" && member.UserID != userID {
		return false, nil
	}
	if !knownGroupRoleLevel(member.RoleLevel) {
		return false, nil
	}
	return true, nil
}

// knownGroupRoleLevel bounds the accepted role levels. A role value the server
// cannot interpret is not evidence of membership.
func knownGroupRoleLevel(level int32) bool {
	switch level {
	case constant.GroupOwner, constant.GroupAdmin, constant.GroupOrdinaryUsers:
		return true
	default:
		return false
	}
}

// ListTombstones serves one page of the deletion ledger for the authenticated
// caller's view of a conversation.
//
// The caller identity is taken only from the request context
// (mcontext.GetOpUserID). No request field can select an account. Membership is
// resolved by the server before the ledger is read, and the ledger is read for
// the authenticated account so another account's private deletions are never
// disclosed. Every error is reported as a gRPC error; a page is never invented
// when the ledger cannot answer, because an empty success would be read as
// "nothing was deleted".
func (m *msgServer) ListTombstones(ctx context.Context, req *pblifecycle.ListTombstonesReq) (*pblifecycle.ListTombstonesResp, error) {
	caller := mcontext.GetOpUserID(ctx)
	if caller == "" {
		return nil, servererrs.ErrNoPermission.WrapMsg("tombstone stream requires an authenticated account")
	}
	if req == nil {
		return nil, servererrs.ErrArgs.WrapMsg("tombstone request is missing")
	}
	if req.ConversationID == "" {
		return nil, servererrs.ErrArgs.WrapMsg("conversationID is required")
	}
	if req.Limit <= 0 {
		return nil, servererrs.ErrArgs.WrapMsg("limit must be positive")
	}
	limit := int(req.Limit)
	if limit > lifecycle.MaxPageLimit {
		limit = lifecycle.MaxPageLimit
	}
	cursor := req.SinceDeleteVersion
	if req.PageToken != "" {
		parsed, err := strconv.ParseInt(req.PageToken, 10, 64)
		if err != nil {
			return nil, servererrs.ErrArgs.WrapMsg("pageToken is malformed")
		}
		// Two cursors that disagree are ambiguous; refuse the request rather
		// than guessing which one the caller meant.
		if req.SinceDeleteVersion != 0 && req.SinceDeleteVersion != parsed {
			return nil, servererrs.ErrArgs.WrapMsg("pageToken conflicts with sinceDeleteVersion")
		}
		cursor = parsed
	}
	if cursor < 0 {
		return nil, servererrs.ErrArgs.WrapMsg("cursor must not be negative")
	}
	if m.tombstoneAccess == nil {
		return nil, servererrs.ErrNoPermission.WrapMsg("conversation membership cannot be verified")
	}
	allowed, err := m.tombstoneAccess.Member(ctx, req.ConversationID, caller)
	if err != nil || !allowed {
		log.ZDebug(ctx, "ListTombstones refused", "conversationID", req.ConversationID, "memberCheckError", err != nil)
		return nil, servererrs.ErrNoPermission.WrapMsg("tombstone stream is not allowed")
	}
	if m.tombstones == nil {
		return nil, servererrs.ErrInternalServer.WrapMsg("deletion evidence is not available")
	}
	page, err := m.tombstones.List(ctx, req.ConversationID, caller, cursor, limit)
	if err != nil {
		log.ZWarn(ctx, "ListTombstones ledger read failed", err, "conversationID", req.ConversationID)
		return nil, servererrs.ErrInternalServer.WrapMsg("deletion evidence could not be read")
	}

	resp := &pblifecycle.ListTombstonesResp{
		DeleteVersion:     page.DeleteVersion,
		HasMore:           page.HasMore,
		NeedsFullSnapshot: page.NeedsFullSnapshot,
	}
	if page.HasMore {
		resp.NextPageToken = strconv.FormatInt(page.NextSince, 10)
	}
	if len(page.Tombstones) > 0 {
		resp.Tombstones = make([]*pblifecycle.MessageTombstone, 0, len(page.Tombstones))
		for _, t := range page.Tombstones {
			resp.Tombstones = append(resp.Tombstones, &pblifecycle.MessageTombstone{
				ConversationID: t.ConversationID,
				Seq:            t.Seq,
				ServerMsgID:    t.ServerMsgID,
				Scope:          pblifecycle.DeleteScope(t.Scope),
				VisibleTo:      append([]string(nil), t.VisibleTo...),
				Reason:         pblifecycle.DeleteReason(t.Reason),
				DeleteVersion:  t.DeleteVersion,
				DeletedAt:      t.DeletedAt,
			})
		}
	}
	if len(page.Ranges) > 0 {
		resp.Ranges = make([]*pblifecycle.TombstoneRange, 0, len(page.Ranges))
		for _, r := range page.Ranges {
			resp.Ranges = append(resp.Ranges, &pblifecycle.TombstoneRange{
				ConversationID: r.ConversationID,
				FromSeq:        r.From,
				ThroughSeq:     r.Through,
				Scope:          pblifecycle.DeleteScope(r.Scope),
				VisibleTo:      append([]string(nil), r.VisibleTo...),
				Reason:         pblifecycle.DeleteReason(r.Reason),
				DeleteVersion:  r.DeleteVersion,
				DeletedAt:      r.DeletedAt,
			})
		}
	}
	return resp, nil
}
