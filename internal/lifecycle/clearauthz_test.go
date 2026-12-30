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

import "testing"

func TestClearForMeIsAllowedForEveryVerifiedParticipant(t *testing.T) {
	for _, role := range []GroupRole{GroupRoleOwner, GroupRoleAdmin, GroupRoleMember} {
		if d := AuthorizeClear(ScopeForMe, "u1", ConversationGroup, role, false); !d.Allowed {
			t.Fatalf("every group member may clear their own history, role %v got %+v", role, d)
		}
	}
	if d := AuthorizeClear(ScopeForMe, "u1", ConversationSingle, GroupRoleUnknown, false); !d.Allowed {
		t.Fatalf("a single chat participant may clear their own history, got %+v", d)
	}
	if d := AuthorizeClear(ScopeForMe, "u1", ConversationNotification, GroupRoleUnknown, false); !d.Allowed {
		t.Fatalf("the caller may clear their own notification conversation, got %+v", d)
	}
}

func TestClearForMeRefusesAnUnverifiedGroupMembership(t *testing.T) {
	// An unresolved role means the membership could not be verified, so even
	// the caller's own view is refused instead of assumed.
	d := AuthorizeClear(ScopeForMe, "u1", ConversationGroup, GroupRoleUnknown, false)
	if d.Allowed || d.Reason != AuthzUnknownRole {
		t.Fatalf("an unresolved group role must be refused, got %+v", d)
	}
}

func TestClearForEveryoneInSingleChatAllowsEitherParty(t *testing.T) {
	// The maintainer confirmed that either party may clear the shared
	// history, and that no group role grants anything in a single chat.
	for _, role := range []GroupRole{GroupRoleUnknown, GroupRoleOwner, GroupRoleAdmin, GroupRoleMember} {
		if d := AuthorizeClear(ScopeForEveryone, "u1", ConversationSingle, role, false); !d.Allowed {
			t.Fatalf("either party may clear the shared history, role %v got %+v", role, d)
		}
	}
}

func TestClearForEveryoneInGroupRequiresOwnerOrThePermission(t *testing.T) {
	if d := AuthorizeClear(ScopeForEveryone, "u1", ConversationGroup, GroupRoleOwner, false); !d.Allowed {
		t.Fatalf("the owner may clear the whole group history, got %+v", d)
	}
	// An administrator is refused by default and allowed only with the
	// independent permission.
	d := AuthorizeClear(ScopeForEveryone, "u1", ConversationGroup, GroupRoleAdmin, false)
	if d.Allowed || d.Reason != AuthzClearPermissionNotGranted {
		t.Fatalf("an administrator without the permission must be refused, got %+v", d)
	}
	if d := AuthorizeClear(ScopeForEveryone, "u1", ConversationGroup, GroupRoleAdmin, true); !d.Allowed {
		t.Fatalf("an administrator with the permission may clear, got %+v", d)
	}
	// The permission must not help an ordinary member.
	d = AuthorizeClear(ScopeForEveryone, "u1", ConversationGroup, GroupRoleMember, true)
	if d.Allowed || d.Reason != AuthzNotGroupManager {
		t.Fatalf("an ordinary member must be refused even with the permission, got %+v", d)
	}
	d = AuthorizeClear(ScopeForEveryone, "u1", ConversationGroup, GroupRoleUnknown, true)
	if d.Allowed || d.Reason != AuthzUnknownRole {
		t.Fatalf("an unresolved role must be refused, got %+v", d)
	}
}

func TestClearRefusesWhatItCannotInterpret(t *testing.T) {
	if d := AuthorizeClear(ScopeForEveryone, "", ConversationSingle, GroupRoleUnknown, false); d.Allowed || d.Reason != AuthzMissingCaller {
		t.Fatalf("a missing caller must be refused, got %+v", d)
	}
	if d := AuthorizeClear(ScopeUnspecified, "u1", ConversationSingle, GroupRoleUnknown, false); d.Allowed || d.Reason != AuthzUnknownScope {
		t.Fatalf("an unknown scope must be refused, got %+v", d)
	}
	if d := AuthorizeClear(Scope(7), "u1", ConversationSingle, GroupRoleUnknown, false); d.Allowed || d.Reason != AuthzUnknownScope {
		t.Fatalf("an unknown scope value must be refused, got %+v", d)
	}
	if d := AuthorizeClear(ScopeForEveryone, "u1", ConversationUnknown, GroupRoleOwner, true); d.Allowed || d.Reason != AuthzUnknownConversation {
		t.Fatalf("an unknown conversation kind must be refused, got %+v", d)
	}
	if d := AuthorizeClear(ScopeForMe, "u1", ConversationUnknown, GroupRoleOwner, true); d.Allowed || d.Reason != AuthzUnknownConversation {
		t.Fatalf("an unknown conversation kind must be refused for me as well, got %+v", d)
	}
	// Clearing a notification conversation for everyone is not defined.
	if d := AuthorizeClear(ScopeForEveryone, "u1", ConversationNotification, GroupRoleOwner, true); d.Allowed || d.Reason != AuthzClearNotSupported {
		t.Fatalf("clearing a notification conversation for everyone must be refused, got %+v", d)
	}
}
