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

// ConversationKind is the kind of conversation a deletion targets. It is
// deliberately independent of the protocol enum so the policy can be tested
// without a protocol dependency; the caller maps it.
type ConversationKind int

const (
	ConversationUnknown ConversationKind = iota
	ConversationSingle
	ConversationGroup
	ConversationNotification
)

// GroupRole is the caller's role in a group conversation.
type GroupRole int

const (
	// GroupRoleUnknown means the role could not be resolved. It must never be
	// treated as a manager.
	GroupRoleUnknown GroupRole = iota
	GroupRoleOwner
	GroupRoleAdmin
	GroupRoleMember
)

// Target is one message a deletion request wants to remove.
type Target struct {
	Seq int64
	// SendID is the account that sent the message. It is empty when the
	// message could not be read.
	SendID string
	// Found is false when the message does not exist or could not be read.
	Found bool
	// SenderRole is the server-resolved group role of SendID. It is needed
	// only when a group administrator revokes another member's message, where
	// the role must be GroupRoleMember; an unresolved role is refused instead
	// of assumed. It is never taken from a request.
	SenderRole GroupRole
}

// AuthzReason is why a deletion was allowed or refused.
type AuthzReason int

const (
	AuthzOK AuthzReason = iota
	AuthzMissingCaller
	AuthzNoTargets
	AuthzTargetNotFound
	AuthzUnknownScope
	AuthzUnknownConversation
	AuthzNotSender
	AuthzNotGroupManager
	AuthzUnknownRole
	// AuthzClearPermissionNotGranted means the caller holds a manager role
	// but was not granted the independent permission the operation requires.
	AuthzClearPermissionNotGranted
	// AuthzClearNotSupported means the operation is not defined for the
	// conversation kind, so it is refused instead of guessed.
	AuthzClearNotSupported
	// AuthzUnknownAction means the action is the zero value or not one of the
	// defined operations.
	AuthzUnknownAction
	// AuthzUnknownActor means the actor is the zero value or could not be
	// verified as a server-built identity.
	AuthzUnknownActor
	// AuthzActorNotAllowed means the actor class cannot perform this action.
	AuthzActorNotAllowed
	// AuthzScopeNotAllowed means the scope is a known value this action does
	// not accept.
	AuthzScopeNotAllowed
	// AuthzNotParticipant means the server could not confirm that the caller
	// is an actual party of the single conversation.
	AuthzNotParticipant
	// AuthzRevokeNotAllowed means a group administrator may not revoke a
	// message sent by an administrator or the group owner.
	AuthzRevokeNotAllowed
	// AuthzUnknownTargetRole means the sender role of a target message could
	// not be resolved, so a group administrator's revoke is refused.
	AuthzUnknownTargetRole
	// AuthzSystemActorUnverified means the expiry request did not carry a
	// genuine system principal.
	AuthzSystemActorUnverified
	// AuthzExpiryPolicyInvalid means the auto-delete policy is missing or has
	// no valid version or retention window.
	AuthzExpiryPolicyInvalid
	// AuthzExpiryConversationInvalid means the conversation owning the
	// messages could not be verified or does not match the request.
	AuthzExpiryConversationInvalid
	// AuthzExpiryDeadlineMissing means no authoritative expiry time exists.
	AuthzExpiryDeadlineMissing
	// AuthzExpiryNotDue means the authoritative deadline has not passed, or
	// the server clock is unavailable.
	AuthzExpiryNotDue
	// AuthzExpiryScopeInvalid means the expiry deletion scope or target set is
	// not valid.
	AuthzExpiryScopeInvalid
	// AuthzExpiryTaskIDInvalid means the expiry task carries no matching
	// idempotency key.
	AuthzExpiryTaskIDInvalid
	// AuthzGCTaskInvalid means the GC executor did not present an already
	// generated task, or its operation identity does not match.
	AuthzGCTaskInvalid
	// AuthzGCSelfDefinedRange means the GC executor tried to supply its own
	// deletion range or scope instead of applying the generated task.
	AuthzGCSelfDefinedRange
	// AuthzMissingOperationID means the request carries no operation
	// identifier, so no idempotent operation record and no usable audit
	// record can be produced.
	AuthzMissingOperationID
	// AuthzMissingReason means the request carries no known deletion reason,
	// so the audit record and the tombstone could not describe why the
	// message was removed.
	AuthzMissingReason
	// AuthzExpiryReasonInvalid means a scheduled expiry carried a deletion
	// reason other than ReasonExpired.
	AuthzExpiryReasonInvalid
	// AuthzPermissionNotGranted means an administrative operation was asked
	// for without an explicit grant of the permission it requires. Holding an
	// administrator account never implies the grant.
	AuthzPermissionNotGranted
	// AuthzMissingAuditTraceID means an administrative operation carried no
	// audit trace identifier, so its audit record could not be correlated.
	AuthzMissingAuditTraceID
	// AuthzRevokeReasonInvalid means a revocation carried a deletion reason
	// other than ReasonRevoked, so its audit record would misdescribe it.
	AuthzRevokeReasonInvalid
)

// RevokeKind distinguishes who performed a revocation, so a client and an
// audit record can tell a self revocation from a group manager revocation and
// from a system administrator revocation (maintainer decision 2026-12-31).
type RevokeKind int

const (
	RevokeKindUnknown RevokeKind = iota
	// RevokeKindSelf is the sender revoking their own message.
	RevokeKindSelf
	// RevokeKindGroupManager is a group owner or group administrator revoking
	// another member's message.
	RevokeKindGroupManager
	// RevokeKindSystemAdmin is an IM administrator holding the explicit
	// im.message.revoke permission.
	RevokeKindSystemAdmin
)

// AuthzDecision is the result of an authorization check.
type AuthzDecision struct {
	Allowed bool
	Reason  AuthzReason
	// RevokeKind is set by the revocation policies only.
	RevokeKind RevokeKind
	// DeniedSeq is the first sequence that caused a refusal, or zero.
	DeniedSeq int64
	// RequiresTombstone is true when the action mandates persisting a
	// tombstone before any physical storage operation, which is every action
	// that hides a message: delete for me, delete for everyone, clear history,
	// administrator physical delete and scheduled expiry (ADR 0021 §4.4).
	// Revocation never requires a tombstone because it replaces content instead
	// of hiding the message (ADR 0021 §11.1), and the GC executor action
	// applies an already tombstone-backed task. A refused decision never
	// requires a tombstone.
	RequiresTombstone bool
}

func allow() AuthzDecision { return AuthzDecision{Allowed: true, Reason: AuthzOK} }

// allowWithTombstone allows an action only together with a persisted tombstone.
func allowWithTombstone() AuthzDecision {
	return AuthzDecision{Allowed: true, Reason: AuthzOK, RequiresTombstone: true}
}

func deny(reason AuthzReason, seq int64) AuthzDecision {
	return AuthzDecision{Allowed: false, Reason: reason, DeniedSeq: seq}
}

// AuthorizeDelete decides whether callerUserID may delete the given targets.
//
// It is kept for existing callers and delegates to the unified Authorize
// entry. The scope selects the action: ScopeForMe maps to ActionDeleteForMe
// and ScopeForEveryone maps to ActionDeleteForEveryone. The policy is fail
// closed and a batch is refused as a whole rather than partially applied,
// because a partially applied both-sides deletion cannot be undone by the
// caller.
//
// KI-118: the old single-chat rule that required the caller to be the sender
// of every target conflicted with the maintainer decision that either actual
// party may delete messages sent by both sides with no send-time limit. It is
// replaced by the participant check in ActionDeleteForEveryone. This legacy
// entry sets ParticipantVerified because its callers (the message RPC) have
// already verified that the conversation belongs to the caller; new callers
// must use Request and set the field from their own server-side check.
func AuthorizeDelete(scope Scope, callerUserID string, kind ConversationKind, role GroupRole, targets []Target) AuthzDecision {
	action := ActionDeleteForEveryone
	if scope == ScopeForMe {
		action = ActionDeleteForMe
	}
	return Authorize(Request{
		Action:              action,
		Actor:               UserActor(callerUserID),
		Scope:               scope,
		ConversationKind:    kind,
		GroupRole:           role,
		Targets:             targets,
		ParticipantVerified: true,
	})
}
