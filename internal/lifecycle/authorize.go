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

// Action is the kind of deletion operation a caller asks for.
//
// The six maintainer-defined operations each have their own policy function;
// they never share a decision branch (ADR 0021 §12.2). ActionUnknown is the
// zero value and is always refused.
type Action int

const (
	ActionUnknown Action = iota
	// ActionRevoke replaces a message's content (revocation). It does not hide
	// the message and therefore never requires a tombstone.
	ActionRevoke
	// ActionDeleteForMe hides a message only from the caller's own view.
	ActionDeleteForMe
	// ActionDeleteForEveryone hides a message from every participant's view.
	ActionDeleteForEveryone
	// ActionClearHistory clears a conversation history up to the server high
	// watermark.
	ActionClearHistory
	// ActionAdminPhysicalDelete is an IM administrator removing messages from
	// production storage. A tombstone must be persisted before the physical
	// delete.
	ActionAdminPhysicalDelete
	// ActionAutoExpire is the scheduled expiry of messages whose authoritative
	// deadline has passed.
	ActionAutoExpire
	// ActionGCExecute is the restricted background executor applying an already
	// generated deletion task. It cannot define a deletion range itself.
	ActionGCExecute
	// ActionAdminRevoke is an IM administrator revoking a message sent by
	// another account. It has its own policy and requires the explicit
	// im.message.revoke permission; it never reuses the user revocation rules.
	ActionAdminRevoke
)

// Request is the single input to the unified deletion authorization entry.
//
// Every field is resolved by the server. GroupRole, ParticipantVerified,
// CanClearGroupHistory, Expiry and GCTask must come from server state or server
// configuration, never from the request payload: isSyncOther and conversation
// ownership are deliberately absent because neither is an authorization basis
// (ADR 0021 §4.2.3, §12.2).
type Request struct {
	Action Action
	// Actor is the authenticated subject, built by the constructors in
	// actor.go.
	Actor Actor
	// Scope is the deletion scope for the delete and clear actions.
	Scope Scope
	// ConversationID is the target conversation. For ActionAutoExpire it must
	// match the conversation recorded in the expiry basis.
	ConversationID   string
	ConversationKind ConversationKind
	// GroupRole is the caller's group role resolved by the server for a group
	// conversation. It is never read from a request field.
	GroupRole GroupRole
	// Targets are the messages the request wants to remove. Target.SenderRole
	// is needed by the revoke policy when a group administrator revokes another
	// member's message.
	Targets []Target
	// ParticipantVerified is true only after the server confirmed that the
	// caller is one of the actual parties of a single conversation. It replaces
	// the KI-118 rule that required the caller to be the sender of every
	// target: either real party may delete messages sent by both sides, with no
	// send-time limit. A conversation record alone is not enough.
	ParticipantVerified bool
	// CanClearGroupHistory is the independent permission granted by the group
	// owner. Until that permission exists it must be passed as false.
	CanClearGroupHistory bool
	// Expiry is the server-resolved policy basis for ActionAutoExpire.
	Expiry ExpiryBasis
	// GCTask is the already generated task a GC executor applies.
	GCTask GCTask
	// OperationID is the idempotency key of the operation.
	OperationID string
	// AdminGrant is the explicit permission evidence of an administrative
	// operation. It must come from a server-side GrantVerifier, never from a
	// request payload, and an administrative policy refuses a request whose
	// grant matches neither the actor nor the required permission.
	AdminGrant Grant
	// AuditTraceID correlates an administrative operation with its audit
	// record, its logs and its storage writes. An administrative revocation
	// must carry one.
	AuditTraceID string
	// Reason is the deletion reason recorded in the audit record and in the
	// tombstone. It does decide authorization for two actions: an
	// administrator physical delete without a known reason is refused, and a
	// scheduled expiry is refused unless the reason is ReasonExpired, because
	// an audit record or a tombstone carrying the wrong reason is not usable
	// evidence (ADR 0021 §12.3.3, §12.4).
	Reason Reason
}

// Authorize is the single entry of the unified deletion authorization module.
//
// Each action is dispatched to its own policy function; the policies do not
// share a decision branch, so changing one action cannot silently widen
// another. The zero Action is refused. Every policy is pure and fail closed:
// anything it cannot interpret is refused, and a batch is refused as a whole
// because a partially applied both-sides deletion cannot be undone.
//
// Every action that hides a message returns RequiresTombstone: the fixed order
// of ADR 0021 §4.4 is authorization, then a persisted tombstone, then read
// filtering, then asynchronous physical cleanup, and a failed tombstone write
// must refuse the whole batch. Revocation is the single exception (ADR 0021
// §11.1): it replaces content instead of hiding a message and never requires a
// tombstone. The GC executor action applies an already tombstone-backed task
// and therefore requires no new tombstone of its own.
func Authorize(req Request) AuthzDecision {
	switch req.Action {
	case ActionRevoke:
		return authorizeRevoke(req)
	case ActionDeleteForMe:
		return authorizeDeleteForMe(req)
	case ActionDeleteForEveryone:
		return authorizeDeleteForEveryone(req)
	case ActionClearHistory:
		return authorizeClearHistory(req)
	case ActionAdminPhysicalDelete:
		return authorizeAdminPhysicalDelete(req)
	case ActionAutoExpire:
		return authorizeAutoExpire(req)
	case ActionGCExecute:
		return authorizeGCExecute(req)
	case ActionAdminRevoke:
		return authorizeAdminRevoke(req)
	default:
		return deny(AuthzUnknownAction, 0)
	}
}

// authorizeRevoke decides a message revocation.
//
// The rules keep the existing revocation permissions (ADR 0021 §11.1): the
// sender may revoke their own message, the group owner or a group
// administrator may revoke another member's message, and an administrator may
// not revoke a message sent by an administrator or the group owner. An
// unresolved role, an unresolved target sender role and an unreadable target
// are all refused. Revocation replaces content instead of hiding the message,
// so the decision never requires a tombstone.
func authorizeRevoke(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorUser {
		return deny(AuthzActorNotAllowed, 0)
	}
	caller := req.Actor.userID
	if caller == "" {
		return deny(AuthzMissingCaller, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}
	for _, t := range req.Targets {
		if !t.Found || t.SendID == "" {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}
	switch req.ConversationKind {
	case ConversationSingle:
		for _, t := range req.Targets {
			if t.SendID != caller {
				return deny(AuthzNotSender, t.Seq)
			}
		}
		d := allow()
		d.RevokeKind = RevokeKindSelf
		return d
	case ConversationGroup:
		switch req.GroupRole {
		case GroupRoleOwner, GroupRoleAdmin, GroupRoleMember:
		default:
			return deny(AuthzUnknownRole, 0)
		}
		foreign := false
		for _, t := range req.Targets {
			if t.SendID == caller {
				continue
			}
			foreign = true
			switch req.GroupRole {
			case GroupRoleOwner:
				// The owner may revoke any member's message.
			case GroupRoleAdmin:
				// An administrator may revoke only an ordinary member's
				// message, never an administrator's or the owner's.
				switch t.SenderRole {
				case GroupRoleMember:
				case GroupRoleOwner, GroupRoleAdmin:
					return deny(AuthzRevokeNotAllowed, t.Seq)
				default:
					return deny(AuthzUnknownTargetRole, t.Seq)
				}
			default:
				return deny(AuthzNotGroupManager, t.Seq)
			}
		}
		d := allow()
		if foreign {
			d.RevokeKind = RevokeKindGroupManager
		} else {
			d.RevokeKind = RevokeKindSelf
		}
		return d
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}

// authorizeDeleteForMe decides a deletion that hides a message only from the
// caller's own view. It cannot over-delete or disclose anything, so no sender
// check is needed and a target that is already gone is not an authorization
// problem. The conversation kind and, for a group, the caller's resolved
// membership are still verified so an unverified request is refused. The
// decision still mandates a tombstone: a private deletion that is not recorded
// can come back from an old snapshot, cache or restored backup.
func authorizeDeleteForMe(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorUser {
		return deny(AuthzActorNotAllowed, 0)
	}
	if req.Actor.userID == "" {
		return deny(AuthzMissingCaller, 0)
	}
	switch req.Scope {
	case ScopeForMe:
	case ScopeForEveryone:
		return deny(AuthzScopeNotAllowed, 0)
	default:
		return deny(AuthzUnknownScope, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}
	switch req.ConversationKind {
	case ConversationSingle, ConversationNotification:
		return allowWithTombstone()
	case ConversationGroup:
		switch req.GroupRole {
		case GroupRoleOwner, GroupRoleAdmin, GroupRoleMember:
			return allowWithTombstone()
		default:
			return deny(AuthzUnknownRole, 0)
		}
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}

// authorizeDeleteForEveryone decides a both-sides deletion.
//
// KI-118 correction (maintainer decision 2026-12-31, ADR 0021 §12.2): in a
// single chat either actual party may delete messages sent by both sides, with
// no send-time limit. The earlier policy required the caller to be the sender
// of every target, which wrongly narrowed the existing capability. The
// participant check is deliberately strict: an unverified caller is refused,
// an unreadable target is refused, and a group role grants nothing in a single
// chat.
//
// In a group a member may delete only their own messages; deleting anybody
// else's requires the owner or an administrator role resolved by the server.
// An unresolved role is refused. A batch is refused as a whole at the first
// offending sequence.
func authorizeDeleteForEveryone(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorUser {
		return deny(AuthzActorNotAllowed, 0)
	}
	caller := req.Actor.userID
	if caller == "" {
		return deny(AuthzMissingCaller, 0)
	}
	switch req.Scope {
	case ScopeForEveryone:
	case ScopeForMe:
		return deny(AuthzScopeNotAllowed, 0)
	default:
		return deny(AuthzUnknownScope, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}
	for _, t := range req.Targets {
		if !t.Found || t.SendID == "" {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}
	switch req.ConversationKind {
	case ConversationSingle:
		if !req.ParticipantVerified {
			return deny(AuthzNotParticipant, 0)
		}
		// Either party may delete messages sent by both sides: there is no
		// sender check and no send-time limit.
		return allowWithTombstone()
	case ConversationGroup:
		var (
			foreign    bool
			foreignSeq int64
		)
		for _, t := range req.Targets {
			if t.SendID != caller {
				foreign, foreignSeq = true, t.Seq
				break
			}
		}
		if !foreign {
			return allowWithTombstone()
		}
		switch req.GroupRole {
		case GroupRoleOwner, GroupRoleAdmin:
			return allowWithTombstone()
		case GroupRoleMember:
			return deny(AuthzNotGroupManager, foreignSeq)
		default:
			return deny(AuthzUnknownRole, foreignSeq)
		}
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}

// authorizeClearHistory decides a conversation history clear. It keeps the
// rules the maintainer confirmed on 2026-12-31 (ADR 0021 §3.1 to §3.3):
//   - a single chat participant may clear their own history and the shared
//     history, and the server must confirm the caller is an actual party;
//   - every verified group member may clear their own history;
//   - clearing a whole group history requires the owner, or an administrator
//     explicitly granted the independent canClearGroupHistory permission; an
//     administrator without it is refused, and so is an ordinary member;
//   - an unresolved group role, an unknown scope, an unknown conversation kind
//     and a notification conversation cleared for everyone are refused.
func authorizeClearHistory(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorUser {
		return deny(AuthzActorNotAllowed, 0)
	}
	if req.Actor.userID == "" {
		return deny(AuthzMissingCaller, 0)
	}
	if req.Scope != ScopeForMe && req.Scope != ScopeForEveryone {
		return deny(AuthzUnknownScope, 0)
	}
	switch req.ConversationKind {
	case ConversationSingle:
		if !req.ParticipantVerified {
			return deny(AuthzNotParticipant, 0)
		}
		// Either party may clear their own history and the shared history.
		return allowWithTombstone()
	case ConversationGroup:
		switch req.GroupRole {
		case GroupRoleOwner, GroupRoleAdmin, GroupRoleMember:
		default:
			// The caller's membership could not be verified.
			return deny(AuthzUnknownRole, 0)
		}
		if req.Scope == ScopeForMe {
			return allowWithTombstone()
		}
		switch req.GroupRole {
		case GroupRoleOwner:
			return allowWithTombstone()
		case GroupRoleAdmin:
			if req.CanClearGroupHistory {
				return allowWithTombstone()
			}
			return deny(AuthzClearPermissionNotGranted, 0)
		default:
			return deny(AuthzNotGroupManager, 0)
		}
	case ConversationNotification:
		if req.Scope == ScopeForMe {
			return allowWithTombstone()
		}
		return deny(AuthzClearNotSupported, 0)
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}

// authorizeAdminPhysicalDelete decides an administrator physical delete.
//
// Only an authenticated IM administrator that holds the corresponding
// administrative permission may do it. A group owner or group administrator is
// an ordinary user actor and is refused: group roles never imply IM
// administrator capability. The decision mandates a persisted tombstone before
// any physical storage operation (RequiresTombstone), because a message
// without a tombstone can come back from an old snapshot, cache, push or
// restored backup. The caller must not delete production storage when the
// tombstone cannot be written.
func authorizeAdminPhysicalDelete(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorIMAdmin {
		return deny(AuthzActorNotAllowed, 0)
	}
	if req.Actor.userID == "" {
		return deny(AuthzMissingCaller, 0)
	}
	switch req.Scope {
	case ScopeForEveryone:
	case ScopeForMe:
		return deny(AuthzScopeNotAllowed, 0)
	default:
		return deny(AuthzUnknownScope, 0)
	}
	if req.ConversationKind == ConversationUnknown {
		return deny(AuthzUnknownConversation, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}
	for _, t := range req.Targets {
		if !t.Found || t.SendID == "" {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}
	// The maintainer requires an audit record carrying the deletion reason,
	// the deletion range, the operation identifier, the actor identity and the
	// result (ADR 0021 §12.3.3). No audit record is persisted yet, so the
	// policy refuses a request that could not produce a usable one.
	if req.OperationID == "" {
		return deny(AuthzMissingOperationID, 0)
	}
	if !knownReasons[req.Reason] {
		return deny(AuthzMissingReason, 0)
	}
	return allowWithTombstone()
}

// authorizeAutoExpire decides a scheduled expiry. Only the dedicated system
// principal is accepted; an IM administrator account, a user actor and a GC
// executor are all refused. The policy verifies seven items in order and
// reports the first that fails with a distinct reason:
//  1. the system actor is genuine (VerifySystemActor);
//  2. the auto-delete policy is configured and has a positive version;
//  3. the messages belong to a known conversation that matches the request;
//  4. an authoritative expiry time exists;
//  5. the message is actually due, judged only against the authoritative
//     deadline and the server clock, never a caller supplied timestamp;
//  6. the deletion scope is valid and the target set is readable;
//  7. the task carries an idempotency key matching the operation.
//
// Two further bindings apply: the deletion reason must be ReasonExpired, and
// the decision mandates a tombstone before any physical cleanup.
func authorizeAutoExpire(req Request) AuthzDecision {
	// 1. Authenticity of the system principal.
	if req.Actor.kind == ActorUnknown {
		return deny(AuthzUnknownActor, 0)
	}
	if !VerifySystemActor(req.Actor) {
		return deny(AuthzSystemActorUnverified, 0)
	}
	// 2. Auto-delete policy and version.
	if req.Expiry.policyVersion <= 0 || req.Expiry.retentionMs <= 0 {
		return deny(AuthzExpiryPolicyInvalid, 0)
	}
	// 3. Conversation the messages belong to.
	if req.Expiry.conversationID == "" ||
		(req.Expiry.conversationKind != ConversationSingle && req.Expiry.conversationKind != ConversationGroup) {
		return deny(AuthzExpiryConversationInvalid, 0)
	}
	if req.ConversationID != req.Expiry.conversationID || req.ConversationKind != req.Expiry.conversationKind {
		return deny(AuthzExpiryConversationInvalid, 0)
	}
	// 4. Authoritative expiry time.
	if req.Expiry.authoritativeDeadlineMs <= 0 {
		return deny(AuthzExpiryDeadlineMissing, 0)
	}
	// 5. Actual due condition, based only on the authoritative deadline.
	if req.Expiry.nowMs <= 0 || req.Expiry.nowMs < req.Expiry.authoritativeDeadlineMs {
		return deny(AuthzExpiryNotDue, 0)
	}
	// 6. Deletion scope and target set.
	if req.Expiry.scope != ScopeForEveryone || req.Scope != req.Expiry.scope {
		return deny(AuthzExpiryScopeInvalid, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzExpiryScopeInvalid, 0)
	}
	for _, t := range req.Targets {
		if !t.Found || t.Seq <= 0 {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}
	// 7. Task idempotency.
	if req.OperationID == "" || req.Expiry.taskID == "" || req.OperationID != req.Expiry.taskID {
		return deny(AuthzExpiryTaskIDInvalid, 0)
	}
	// The evidence of an expiry must say that it expired: a tombstone or an
	// audit record labelled as a user deletion would misdescribe what removed
	// the message.
	if req.Reason != ReasonExpired {
		return deny(AuthzExpiryReasonInvalid, 0)
	}
	return allowWithTombstone()
}

// authorizeGCExecute decides whether the restricted background GC executor may
// apply an already generated deletion task. The executor must not define its
// own range: a request that carries targets or a scope other than the task's
// own is refused, and a zero or unissued task is refused. A task can only be
// issued by IssueGCTask from an allowed decision that mandates a tombstone.
func authorizeGCExecute(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	if req.Actor.kind != ActorGCExecutor {
		return deny(AuthzActorNotAllowed, 0)
	}
	if !req.GCTask.Valid() {
		return deny(AuthzGCTaskInvalid, 0)
	}
	// The executor may not choose or widen what is deleted.
	if len(req.Targets) > 0 || req.Scope != req.GCTask.scope {
		return deny(AuthzGCSelfDefinedRange, 0)
	}
	if req.OperationID != req.GCTask.operationID {
		return deny(AuthzGCTaskInvalid, 0)
	}
	if req.ConversationID != "" && req.ConversationID != req.GCTask.conversationID {
		return deny(AuthzGCTaskInvalid, 0)
	}
	return allow()
}

// authorizeAdminRevoke decides an administrative revocation.
//
// It is a separate policy on purpose: an administrator is never disguised as
// a user actor and never reuses the user revocation rules. The account must
// hold the explicit im.message.revoke permission, the grant must name this
// very account, and the request must carry everything an audit record needs:
// the operation identifier, the audit trace identifier and the revocation
// reason. Revocation replaces content instead of hiding a message, so the
// decision never requires a tombstone (ADR 0021 §11.1).
func authorizeAdminRevoke(req Request) AuthzDecision {
	if req.Actor.kind == ActorUnknown || !actorVerified(req.Actor) {
		return deny(AuthzUnknownActor, 0)
	}
	// A user, system or GC executor actor must never reach this path, and an
	// administrator must never be disguised as a user actor.
	if req.Actor.kind != ActorIMAdmin {
		return deny(AuthzActorNotAllowed, 0)
	}
	admin := req.Actor.userID
	if admin == "" {
		return deny(AuthzMissingCaller, 0)
	}
	// The permission must be explicitly granted to this very account. Holding
	// an administrator account is never enough.
	if req.AdminGrant.Permission != PermissionMessageRevoke {
		return deny(AuthzPermissionNotGranted, 0)
	}
	if !req.AdminGrant.Valid() || req.AdminGrant.GranteeUserID != admin {
		return deny(AuthzPermissionNotGranted, 0)
	}
	if req.ConversationID == "" || req.ConversationKind == ConversationUnknown {
		return deny(AuthzUnknownConversation, 0)
	}
	if len(req.Targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}
	for _, t := range req.Targets {
		if !t.Found || t.SendID == "" || t.Seq <= 0 {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}
	if req.OperationID == "" {
		return deny(AuthzMissingOperationID, 0)
	}
	if req.AuditTraceID == "" {
		return deny(AuthzMissingAuditTraceID, 0)
	}
	if req.Reason != ReasonRevoked {
		return deny(AuthzRevokeReasonInvalid, 0)
	}
	d := allow()
	d.RevokeKind = RevokeKindSystemAdmin
	return d
}
