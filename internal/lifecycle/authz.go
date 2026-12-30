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
)

// AuthzDecision is the result of an authorization check.
type AuthzDecision struct {
	Allowed bool
	Reason  AuthzReason
	// DeniedSeq is the first sequence that caused a refusal, or zero.
	DeniedSeq int64
}

func allow() AuthzDecision { return AuthzDecision{Allowed: true, Reason: AuthzOK} }

func deny(reason AuthzReason, seq int64) AuthzDecision {
	return AuthzDecision{Allowed: false, Reason: reason, DeniedSeq: seq}
}

// AuthorizeDelete decides whether callerUserID may delete the given targets.
//
// The policy is deliberately fail closed: anything it cannot interpret is
// refused, and a batch is refused as a whole rather than partially applied,
// because a partially applied both-sides deletion cannot be undone by the
// caller.
//
// Rules:
//   - ScopeForMe only removes the caller's own view, so it can neither
//     over-delete nor disclose anything; it needs no sender check, and a
//     target that is already gone is not an authorization problem.
//   - ScopeForEveryone in a single chat requires the caller to be the sender
//     of every target.
//   - ScopeForEveryone in a group allows a member to delete only their own
//     messages; deleting anybody else's requires the owner or an
//     administrator role, resolved by the server and never supplied by the
//     client.
//   - A target that cannot be read, an unknown scope, an unknown conversation
//     kind and an unresolved group role are all refused.
func AuthorizeDelete(scope Scope, callerUserID string, kind ConversationKind, role GroupRole, targets []Target) AuthzDecision {
	if callerUserID == "" {
		return deny(AuthzMissingCaller, 0)
	}
	if scope != ScopeForMe && scope != ScopeForEveryone {
		return deny(AuthzUnknownScope, 0)
	}
	if len(targets) == 0 {
		return deny(AuthzNoTargets, 0)
	}

	if scope == ScopeForMe {
		return allow()
	}

	// ScopeForEveryone: the decision depends on who sent each target, so a
	// target that cannot be read must be refused instead of assumed.
	for _, t := range targets {
		if !t.Found || t.SendID == "" {
			return deny(AuthzTargetNotFound, t.Seq)
		}
	}

	switch kind {
	case ConversationSingle:
		for _, t := range targets {
			if t.SendID != callerUserID {
				return deny(AuthzNotSender, t.Seq)
			}
		}
		return allow()
	case ConversationGroup:
		var (
			foreign    bool
			foreignSeq int64
		)
		for _, t := range targets {
			if t.SendID != callerUserID {
				foreign, foreignSeq = true, t.Seq
				break
			}
		}
		if !foreign {
			return allow()
		}
		switch role {
		case GroupRoleOwner, GroupRoleAdmin:
			return allow()
		case GroupRoleMember:
			return deny(AuthzNotGroupManager, foreignSeq)
		default:
			return deny(AuthzUnknownRole, foreignSeq)
		}
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}
