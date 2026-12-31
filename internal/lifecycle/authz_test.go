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

func target(seq int64, sendID string) Target {
	return Target{Seq: seq, SendID: sendID, Found: true}
}

func TestDeleteForMeNeedsNoSenderCheck(t *testing.T) {
	// A deletion for me only removes the caller's own view, so another
	// party's message and an already removed message are both fine.
	decision := AuthorizeDelete(ScopeForMe, "u1", ConversationSingle, GroupRoleUnknown,
		[]Target{target(1, "u2"), {Seq: 2, Found: false}})
	if !decision.Allowed || decision.Reason != AuthzOK {
		t.Fatalf("a deletion for me must be allowed, got %+v", decision)
	}
}

// KI-118 correction (maintainer decision 2026-12-31, ADR 0021 §12.2): the
// earlier policy required the caller to be the sender of every target in a
// single chat. That conflicted with the decision that either actual party may
// delete messages sent by both sides with no send-time limit, so the single
// chat branch now relies on the verified participant check instead of a sender
// check. The legacy AuthorizeDelete entry sets ParticipantVerified because its
// caller already verified conversation ownership; the fail-closed participant
// check is covered through the unified Request entry in authorize_test.go.
func TestDeleteForEveryoneInSingleChatAllowsEitherParty(t *testing.T) {
	if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown,
		[]Target{target(1, "u1"), target(2, "u1")}); !d.Allowed {
		t.Fatalf("deleting one's own messages must be allowed, got %+v", d)
	}
	// KI-118: deleting the other party's message must be allowed as well,
	// including a batch that contains messages from both sides.
	if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown,
		[]Target{target(1, "u1"), target(2, "u2")}); !d.Allowed {
		t.Fatalf("deleting the other party's message in a single chat must be allowed (KI-118), got %+v", d)
	}
	if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown,
		[]Target{target(1, "u2")}); !d.Allowed {
		t.Fatalf("deleting a message sent by the other party must be allowed (KI-118), got %+v", d)
	}
	// A group role must not change a single chat decision: it grants nothing
	// there and the caller is already a verified participant.
	for _, role := range []GroupRole{GroupRoleOwner, GroupRoleAdmin, GroupRoleMember, GroupRoleUnknown} {
		if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, role,
			[]Target{target(1, "u2")}); !d.Allowed {
			t.Fatalf("a group role %v must not change a single chat decision, got %+v", role, d)
		}
	}
}

func TestDeleteForEveryoneInGroup(t *testing.T) {
	// A member may delete their own messages.
	if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationGroup, GroupRoleMember,
		[]Target{target(1, "u1")}); !d.Allowed {
		t.Fatalf("a member must be able to delete their own message, got %+v", d)
	}
	// Deleting somebody else's requires a manager role.
	for _, role := range []GroupRole{GroupRoleOwner, GroupRoleAdmin} {
		if d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationGroup, role,
			[]Target{target(1, "u2")}); !d.Allowed {
			t.Fatalf("role %v must be allowed to delete another member's message, got %+v", role, d)
		}
	}
	d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationGroup, GroupRoleMember,
		[]Target{target(1, "u1"), target(2, "u2")})
	if d.Allowed || d.Reason != AuthzNotGroupManager || d.DeniedSeq != 2 {
		t.Fatalf("a member must not delete another member's message, got %+v", d)
	}
	// An unresolved role must never be treated as a manager.
	d = AuthorizeDelete(ScopeForEveryone, "u1", ConversationGroup, GroupRoleUnknown,
		[]Target{target(1, "u2")})
	if d.Allowed || d.Reason != AuthzUnknownRole {
		t.Fatalf("an unresolved role must be refused, got %+v", d)
	}
}

func TestDeleteForEveryoneRefusesWhatItCannotInterpret(t *testing.T) {
	cases := []struct {
		name     string
		decision AuthzDecision
		reason   AuthzReason
	}{
		{"missing caller", AuthorizeDelete(ScopeForEveryone, "", ConversationSingle, GroupRoleUnknown, []Target{target(1, "u1")}), AuthzMissingCaller},
		{"no targets", AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown, nil), AuthzNoTargets},
		{"unknown scope", AuthorizeDelete(Scope(9), "u1", ConversationSingle, GroupRoleUnknown, []Target{target(1, "u1")}), AuthzUnknownScope},
		{"unspecified scope", AuthorizeDelete(ScopeUnspecified, "u1", ConversationSingle, GroupRoleUnknown, []Target{target(1, "u1")}), AuthzUnknownScope},
		{"unknown conversation", AuthorizeDelete(ScopeForEveryone, "u1", ConversationUnknown, GroupRoleOwner, []Target{target(1, "u1")}), AuthzUnknownConversation},
		{"notification conversation", AuthorizeDelete(ScopeForEveryone, "u1", ConversationNotification, GroupRoleOwner, []Target{target(1, "u1")}), AuthzUnknownConversation},
		{"target not found", AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown, []Target{{Seq: 7}}), AuthzTargetNotFound},
		{"target without sender", AuthorizeDelete(ScopeForEveryone, "u1", ConversationSingle, GroupRoleUnknown, []Target{target(7, "")}), AuthzTargetNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.decision.Allowed || tc.decision.Reason != tc.reason {
				t.Fatalf("got %+v, want reason %v", tc.decision, tc.reason)
			}
		})
	}
}

func TestDeleteForEveryoneReportsTheFirstOffendingSequence(t *testing.T) {
	d := AuthorizeDelete(ScopeForEveryone, "u1", ConversationGroup, GroupRoleMember,
		[]Target{target(3, "u1"), target(5, "u2"), target(9, "u3")})
	if d.Allowed || d.DeniedSeq != 5 {
		t.Fatalf("want the first foreign sequence reported, got %+v", d)
	}
}
