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

// AuthorizeClear decides whether callerUserID may clear a conversation
// history up to the current high watermark.
//
// The rules are the ones the maintainer confirmed on 2026-12-31 (ADR 0021,
// AGENTS.md section 19.3). They are deliberately fail closed: anything the
// policy cannot interpret is refused, and the caller must be an actual
// participant of the conversation.
//
// Rules:
//   - ScopeForMe only removes the caller's own view, so it can neither
//     over-delete nor disclose anything. It is allowed for a single chat
//     participant, for a resolved group member of any role, and for the
//     caller's own notification conversation.
//   - ScopeForEveryone in a single chat is allowed for either party.
//   - ScopeForEveryone in a group requires the owner, or an administrator
//     that was explicitly granted the independent canClearGroupHistory
//     permission. An administrator without that permission is refused, and
//     so is an ordinary member.
//   - A group role that could not be resolved is refused even for
//     ScopeForMe, because an unresolved role means the caller's membership
//     could not be verified.
//   - An unknown scope and an unknown conversation kind are refused.
//   - Clearing a notification conversation for everyone is not defined and
//     is therefore refused rather than guessed.
//
// canClearGroupHistory must come from the server side permission store and
// never from the request. Until that permission exists it must be passed as
// false, which refuses every administrator.
func AuthorizeClear(scope Scope, callerUserID string, kind ConversationKind, role GroupRole, canClearGroupHistory bool) AuthzDecision {
	if callerUserID == "" {
		return deny(AuthzMissingCaller, 0)
	}
	if scope != ScopeForMe && scope != ScopeForEveryone {
		return deny(AuthzUnknownScope, 0)
	}
	switch kind {
	case ConversationSingle:
		// Either party may clear their own history and the shared history.
		return allow()
	case ConversationGroup:
		switch role {
		case GroupRoleOwner, GroupRoleAdmin, GroupRoleMember:
		default:
			// The caller's membership could not be verified.
			return deny(AuthzUnknownRole, 0)
		}
		if scope == ScopeForMe {
			// Every group member may clear their own history.
			return allow()
		}
		switch role {
		case GroupRoleOwner:
			return allow()
		case GroupRoleAdmin:
			if canClearGroupHistory {
				return allow()
			}
			return deny(AuthzClearPermissionNotGranted, 0)
		default:
			return deny(AuthzNotGroupManager, 0)
		}
	case ConversationNotification:
		if scope == ScopeForMe {
			return allow()
		}
		return deny(AuthzClearNotSupported, 0)
	default:
		return deny(AuthzUnknownConversation, 0)
	}
}
