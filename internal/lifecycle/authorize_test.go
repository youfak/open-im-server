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

import (
	"errors"
	"testing"
)

func validExpiryRequest() Request {
	return Request{
		Action:           ActionAutoExpire,
		Actor:            SystemActor(),
		ConversationID:   "c1",
		ConversationKind: ConversationSingle,
		Scope:            ScopeForEveryone,
		Targets:          []Target{{Seq: 1, Found: true}},
		OperationID:      "task-1",
		Reason:           ReasonExpired,
		Expiry: NewExpiryBasis(ExpiryBasisParams{
			PolicyVersion:           3,
			RetentionMs:             86400000,
			ConversationID:          "c1",
			ConversationKind:        ConversationSingle,
			AuthoritativeDeadlineMs: 1000,
			NowMs:                   2000,
			Scope:                   ScopeForEveryone,
			TaskID:                  "task-1",
		}),
	}
}

func TestActionsHaveIndependentPolicies(t *testing.T) {
	// Each action is decided by its own policy function. A table of inputs
	// that fail for action specific reasons proves the six policies do not
	// collapse into one shared decision branch.
	cases := []struct {
		name   string
		req    Request
		reason AuthzReason
	}{
		{
			"revoke",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
				GroupRole: GroupRoleMember, Targets: []Target{{Seq: 1, SendID: "u2", Found: true}}},
			AuthzNotGroupManager,
		},
		{
			"delete for me",
			Request{Action: ActionDeleteForMe, Actor: UserActor("u1"), Scope: ScopeForEveryone,
				ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")}},
			AuthzScopeNotAllowed,
		},
		{
			"delete for everyone",
			Request{Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
				ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")}},
			AuthzNotParticipant,
		},
		{
			"clear history",
			Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
				ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin},
			AuthzClearPermissionNotGranted,
		},
		{
			"admin physical delete",
			Request{Action: ActionAdminPhysicalDelete, Actor: UserActor("u1"), Scope: ScopeForEveryone,
				ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")}},
			AuthzActorNotAllowed,
		},
		{
			"auto expire",
			Request{Action: ActionAutoExpire, Actor: UserActor("system")},
			AuthzSystemActorUnverified,
		},
	}
	seen := make(map[AuthzReason]string, len(cases))
	for _, tc := range cases {
		d := Authorize(tc.req)
		if d.Allowed || d.Reason != tc.reason {
			t.Fatalf("%s: got %+v, want denied with reason %v", tc.name, d, tc.reason)
		}
		if prev, dup := seen[tc.reason]; dup {
			t.Fatalf("%s and %s share reason %v; actions must be independent", prev, tc.name, tc.reason)
		}
		seen[tc.reason] = tc.name
	}
}

func TestZeroAndUnknownValuesAreRefused(t *testing.T) {
	for _, action := range []Action{ActionUnknown, Action(99)} {
		d := Authorize(Request{Action: action, Actor: UserActor("u1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")}, ParticipantVerified: true})
		if d.Allowed || d.Reason != AuthzUnknownAction {
			t.Fatalf("action %v must be refused as unknown, got %+v", action, d)
		}
	}

	// The zero Actor is refused by every action.
	for _, action := range []Action{ActionRevoke, ActionDeleteForMe, ActionDeleteForEveryone, ActionClearHistory,
		ActionAdminPhysicalDelete, ActionAutoExpire, ActionGCExecute} {
		d := Authorize(Request{Action: action, Scope: ScopeForEveryone, ConversationKind: ConversationGroup,
			GroupRole: GroupRoleOwner, Targets: []Target{target(1, "u1")}})
		if d.Allowed || d.Reason != AuthzUnknownActor {
			t.Fatalf("action %v with zero actor must be refused, got %+v", action, d)
		}
	}

	// An unknown conversation kind is refused wherever a conversation kind is
	// checked.
	unknownKind := []struct {
		name string
		req  Request
	}{
		{"revoke", Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationUnknown,
			Targets: []Target{target(1, "u1")}}},
		{"delete for me", Request{Action: ActionDeleteForMe, Actor: UserActor("u1"), Scope: ScopeForMe,
			ConversationKind: ConversationUnknown, Targets: []Target{target(1, "u1")}}},
		{"delete for everyone", Request{Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationUnknown, Targets: []Target{target(1, "u1")}, ParticipantVerified: true}},
		{"clear history", Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationUnknown}},
		{"admin physical delete", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"),
			Scope: ScopeForEveryone, ConversationKind: ConversationUnknown, Targets: []Target{target(1, "u1")}}},
	}
	for _, tc := range unknownKind {
		d := Authorize(tc.req)
		if d.Allowed || d.Reason != AuthzUnknownConversation {
			t.Fatalf("%s with unknown conversation kind must be refused, got %+v", tc.name, d)
		}
	}

	// An unresolved group role is refused in a group conversation.
	unknownRole := []struct {
		name string
		req  Request
	}{
		{"revoke", Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
			GroupRole: GroupRoleUnknown, Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}},
		{"delete for me", Request{Action: ActionDeleteForMe, Actor: UserActor("u1"), Scope: ScopeForMe,
			ConversationKind: ConversationGroup, GroupRole: GroupRoleUnknown, Targets: []Target{target(1, "u1")}}},
		{"delete for everyone", Request{Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationGroup, GroupRole: GroupRoleUnknown, Targets: []Target{target(1, "u2")}}},
		{"clear history", Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForMe,
			ConversationKind: ConversationGroup, GroupRole: GroupRoleUnknown}},
	}
	for _, tc := range unknownRole {
		d := Authorize(tc.req)
		if d.Allowed || d.Reason != AuthzUnknownRole {
			t.Fatalf("%s with unresolved group role must be refused, got %+v", tc.name, d)
		}
	}

	// An unknown or unspecified scope is refused by the actions that read it.
	for _, scope := range []Scope{ScopeUnspecified, Scope(9)} {
		d := Authorize(Request{Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: scope,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")}, ParticipantVerified: true})
		if d.Allowed || d.Reason != AuthzUnknownScope {
			t.Fatalf("delete with unknown scope %v must be refused, got %+v", scope, d)
		}
		d = Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: scope,
			ConversationKind: ConversationSingle, ParticipantVerified: true})
		if d.Allowed || d.Reason != AuthzUnknownScope {
			t.Fatalf("clear with unknown scope %v must be refused, got %+v", scope, d)
		}
	}
}

func TestKI118SingleChatDeleteForEveryoneAllowsEitherParty(t *testing.T) {
	// Either actual party may delete messages sent by both sides, regardless
	// of the sender and with no send-time limit.
	for _, targets := range [][]Target{
		{target(1, "u2")},
		{target(1, "u1"), target(2, "u2")},
		{target(100, "u2"), target(101, "u2")},
	} {
		d := Authorize(Request{
			Action:              ActionDeleteForEveryone,
			Actor:               UserActor("u1"),
			Scope:               ScopeForEveryone,
			ConversationKind:    ConversationSingle,
			Targets:             targets,
			ParticipantVerified: true,
			OperationID:         "op-1",
		})
		if !d.Allowed || d.Reason != AuthzOK {
			t.Fatalf("KI-118: either party must be able to delete both sides' messages, got %+v", d)
		}
	}
	// Fail closed: when the server cannot confirm the caller is an actual
	// participant, the request is refused; a group role does not replace the
	// check.
	for _, role := range []GroupRole{GroupRoleUnknown, GroupRoleOwner, GroupRoleAdmin, GroupRoleMember} {
		d := Authorize(Request{
			Action:           ActionDeleteForEveryone,
			Actor:            UserActor("u1"),
			Scope:            ScopeForEveryone,
			ConversationKind: ConversationSingle,
			GroupRole:        role,
			Targets:          []Target{target(1, "u1")},
		})
		if d.Allowed || d.Reason != AuthzNotParticipant {
			t.Fatalf("unconfirmed participant with role %v must be refused, got %+v", role, d)
		}
	}
	// An unreadable target refuses the batch even for a verified participant.
	d := Authorize(Request{
		Action:              ActionDeleteForEveryone,
		Actor:               UserActor("u1"),
		Scope:               ScopeForEveryone,
		ConversationKind:    ConversationSingle,
		Targets:             []Target{target(1, "u2"), {Seq: 2}},
		ParticipantVerified: true,
	})
	if d.Allowed || d.Reason != AuthzTargetNotFound || d.DeniedSeq != 2 {
		t.Fatalf("an unreadable target must refuse the batch, got %+v", d)
	}
}

func TestGroupRoleIsNotIMAdmin(t *testing.T) {
	// An authenticated IM administrator may physically delete and the decision
	// mandates a tombstone.
	d := Authorize(Request{
		Action:           ActionAdminPhysicalDelete,
		Actor:            IMAdminActor("admin1"),
		Scope:            ScopeForEveryone,
		ConversationKind: ConversationSingle,
		Targets:          []Target{target(1, "u1")},
		OperationID:      "op-admin-1",
		Reason:           ReasonUserDeleted,
	})
	if !d.Allowed || !d.RequiresTombstone || d.Reason != AuthzOK {
		t.Fatalf("an authenticated IM administrator must be allowed and require a tombstone, got %+v", d)
	}
	// A group owner or group administrator is a user actor, never an IM
	// administrator: physical delete must be refused for every group role.
	for _, role := range []GroupRole{GroupRoleOwner, GroupRoleAdmin, GroupRoleMember, GroupRoleUnknown} {
		d := Authorize(Request{
			Action:           ActionAdminPhysicalDelete,
			Actor:            UserActor("u1"),
			Scope:            ScopeForEveryone,
			ConversationKind: ConversationGroup,
			GroupRole:        role,
			Targets:          []Target{target(1, "u2")},
		})
		if d.Allowed || d.Reason != AuthzActorNotAllowed {
			t.Fatalf("group role %v must not grant IM administrator capability, got %+v", role, d)
		}
		if d.RequiresTombstone {
			t.Fatalf("a refused decision must not require a tombstone, got %+v", d)
		}
	}
	// An IM administrator does not need a group role.
	d = Authorize(Request{
		Action:           ActionAdminPhysicalDelete,
		Actor:            IMAdminActor("admin1"),
		Scope:            ScopeForEveryone,
		ConversationKind: ConversationGroup,
		GroupRole:        GroupRoleUnknown,
		Targets:          []Target{target(1, "u1")},
		OperationID:      "op-admin-2",
		Reason:           ReasonUserDeleted,
	})
	if !d.Allowed || !d.RequiresTombstone {
		t.Fatalf("an IM administrator must not depend on a group role, got %+v", d)
	}
	// Admin physical delete is fail closed: unreadable target, empty target
	// set, unknown or wrong scope are refused without a tombstone requirement.
	refused := []struct {
		name   string
		req    Request
		reason AuthzReason
	}{
		{"unreadable target", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1"), {Seq: 2}}}, AuthzTargetNotFound},
		{"no targets", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle}, AuthzNoTargets},
		{"scope for me", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: ScopeForMe,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")}}, AuthzScopeNotAllowed},
		{"unknown scope", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: Scope(9),
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")}}, AuthzUnknownScope},
	}
	for _, tc := range refused {
		d := Authorize(tc.req)
		if d.Allowed || d.Reason != tc.reason || d.RequiresTombstone {
			t.Fatalf("%s: got %+v, want refused with %v and no tombstone", tc.name, d, tc.reason)
		}
	}
}

func TestRevokePolicy(t *testing.T) {
	revoke := func(req Request) AuthzDecision {
		req.Action = ActionRevoke
		return Authorize(req)
	}
	// A sender may revoke their own message in a single chat.
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationSingle,
		Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}); !d.Allowed || d.RequiresTombstone {
		t.Fatalf("a sender must revoke their own message without a tombstone, got %+v", d)
	}
	// Another party in a single chat may not revoke it.
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationSingle,
		Targets: []Target{{Seq: 1, SendID: "u2", Found: true}}}); d.Allowed || d.Reason != AuthzNotSender {
		t.Fatalf("a single chat non-sender must be refused, got %+v", d)
	}
	// In a group a member may revoke their own message but not another's.
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleMember,
		Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}); !d.Allowed || d.RequiresTombstone {
		t.Fatalf("a member must revoke their own message, got %+v", d)
	}
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleMember,
		Targets: []Target{{Seq: 1, SendID: "u2", Found: true}}}); d.Allowed || d.Reason != AuthzNotGroupManager {
		t.Fatalf("a member must not revoke another member's message, got %+v", d)
	}
	// A group administrator may revoke an ordinary member's message.
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin,
		Targets: []Target{{Seq: 1, SendID: "u2", Found: true, SenderRole: GroupRoleMember}}}); !d.Allowed || d.RequiresTombstone {
		t.Fatalf("an administrator must revoke an ordinary member's message, got %+v", d)
	}
	// An administrator must not revoke an administrator's or the owner's.
	for _, senderRole := range []GroupRole{GroupRoleAdmin, GroupRoleOwner} {
		if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin,
			Targets: []Target{{Seq: 1, SendID: "u2", Found: true, SenderRole: senderRole}}}); d.Allowed || d.Reason != AuthzRevokeNotAllowed {
			t.Fatalf("an administrator must not revoke role %v, got %+v", senderRole, d)
		}
	}
	// An unresolved target sender role is refused rather than taken as
	// ordinary.
	if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin,
		Targets: []Target{{Seq: 1, SendID: "u2", Found: true}}}); d.Allowed || d.Reason != AuthzUnknownTargetRole {
		t.Fatalf("an unresolved target role must be refused, got %+v", d)
	}
	// The owner may revoke any member's message.
	for _, senderRole := range []GroupRole{GroupRoleMember, GroupRoleAdmin} {
		if d := revoke(Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleOwner,
			Targets: []Target{{Seq: 1, SendID: "u2", Found: true, SenderRole: senderRole}}}); !d.Allowed || d.RequiresTombstone {
			t.Fatalf("the owner must revoke role %v, got %+v", senderRole, d)
		}
	}
	// Unresolved caller role, unreadable target, unknown kind, missing
	// targets and a non-user actor are all refused, and revocation never asks
	// for a tombstone.
	refused := []struct {
		name   string
		req    Request
		reason AuthzReason
	}{
		{"unknown caller role", Request{Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleUnknown,
			Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}, AuthzUnknownRole},
		{"unreadable target", Request{Actor: UserActor("u1"), ConversationKind: ConversationSingle,
			Targets: []Target{{Seq: 7}}}, AuthzTargetNotFound},
		{"unknown conversation", Request{Actor: UserActor("u1"), ConversationKind: ConversationUnknown,
			Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}, AuthzUnknownConversation},
		{"notification conversation", Request{Actor: UserActor("u1"), ConversationKind: ConversationNotification,
			Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}, AuthzUnknownConversation},
		{"missing caller", Request{Actor: UserActor(""), ConversationKind: ConversationSingle,
			Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}, AuthzMissingCaller},
		{"no targets", Request{Actor: UserActor("u1"), ConversationKind: ConversationSingle}, AuthzNoTargets},
		{"IM admin actor", Request{Actor: IMAdminActor("admin1"), ConversationKind: ConversationSingle,
			Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}}, AuthzActorNotAllowed},
	}
	for _, tc := range refused {
		d := revoke(tc.req)
		if d.Allowed || d.Reason != tc.reason || d.RequiresTombstone {
			t.Fatalf("%s: got %+v, want refused with %v and no tombstone", tc.name, d, tc.reason)
		}
	}
}

func TestAutoExpireValidatesSevenItems(t *testing.T) {
	if d := Authorize(validExpiryRequest()); !d.Allowed || d.Reason != AuthzOK || !d.RequiresTombstone {
		t.Fatalf("a valid expiry request must be allowed and mandate a tombstone, got %+v", d)
	}
	cases := []struct {
		name   string
		mutate func(*Request)
		reason AuthzReason
	}{
		{"1 forged system actor", func(r *Request) { r.Actor = Actor{kind: ActorSystem} }, AuthzSystemActorUnverified},
		{"1 IM admin is not the system", func(r *Request) { r.Actor = IMAdminActor("admin1") }, AuthzSystemActorUnverified},
		{"1 user named system is not the system", func(r *Request) { r.Actor = UserActor("system") }, AuthzSystemActorUnverified},
		{"1 GC executor is not the system", func(r *Request) { r.Actor = GCExecutorActor() }, AuthzSystemActorUnverified},
		{"2 policy version missing", func(r *Request) { r.Expiry.policyVersion = 0 }, AuthzExpiryPolicyInvalid},
		{"2 retention missing", func(r *Request) { r.Expiry.retentionMs = 0 }, AuthzExpiryPolicyInvalid},
		{"3 conversation id missing", func(r *Request) { r.Expiry.conversationID = "" }, AuthzExpiryConversationInvalid},
		{"3 conversation kind unknown", func(r *Request) { r.Expiry.conversationKind = ConversationUnknown }, AuthzExpiryConversationInvalid},
		{"3 conversation mismatch", func(r *Request) { r.ConversationID = "c2" }, AuthzExpiryConversationInvalid},
		{"4 authoritative deadline missing", func(r *Request) { r.Expiry.authoritativeDeadlineMs = 0 }, AuthzExpiryDeadlineMissing},
		{"5 not yet due", func(r *Request) { r.Expiry.nowMs = 999 }, AuthzExpiryNotDue},
		{"5 server clock missing", func(r *Request) { r.Expiry.nowMs = 0 }, AuthzExpiryNotDue},
		{"6 scope for me", func(r *Request) { r.Scope = ScopeForMe; r.Expiry.scope = ScopeForMe }, AuthzExpiryScopeInvalid},
		{"6 scope mismatch", func(r *Request) { r.Scope = ScopeForMe }, AuthzExpiryScopeInvalid},
		{"6 no targets", func(r *Request) { r.Targets = nil }, AuthzExpiryScopeInvalid},
		{"6 unreadable target", func(r *Request) { r.Targets = []Target{{Seq: 2}} }, AuthzTargetNotFound},
		{"7 task id missing", func(r *Request) { r.Expiry.taskID = "" }, AuthzExpiryTaskIDInvalid},
		{"7 operation id missing", func(r *Request) { r.OperationID = "" }, AuthzExpiryTaskIDInvalid},
		{"7 task id mismatch", func(r *Request) { r.OperationID = "other" }, AuthzExpiryTaskIDInvalid},
		{"reason unspecified", func(r *Request) { r.Reason = ReasonUnspecified }, AuthzExpiryReasonInvalid},
		{"reason user deleted", func(r *Request) { r.Reason = ReasonUserDeleted }, AuthzExpiryReasonInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validExpiryRequest()
			tc.mutate(&req)
			d := Authorize(req)
			if d.Allowed || d.Reason != tc.reason {
				t.Fatalf("got %+v, want refused with %v", d, tc.reason)
			}
		})
	}
	// A message before its authoritative deadline must never be deleted, even
	// with an otherwise complete basis.
	notDue := validExpiryRequest()
	notDue.Expiry.nowMs = notDue.Expiry.authoritativeDeadlineMs - 1
	if d := Authorize(notDue); d.Allowed || d.Reason != AuthzExpiryNotDue {
		t.Fatalf("a message before its authoritative deadline must not be deleted, got %+v", d)
	}
}

func TestSystemActorCannotBeForged(t *testing.T) {
	if !VerifySystemActor(SystemActor()) {
		t.Fatal("SystemActor must verify as the system principal")
	}
	cases := map[string]Actor{
		"zero actor":         {},
		"forged system kind": {kind: ActorSystem},
		"user named system":  UserActor("system"),
		"IM admin actor":     IMAdminActor("system"),
		"GC executor actor":  GCExecutorActor(),
	}
	for name, actor := range cases {
		if VerifySystemActor(actor) {
			t.Fatalf("%s must not verify as the system principal", name)
		}
	}
	// There is no request field that can turn a string into a system
	// identity: a request without a genuine system actor is refused even when
	// its ordinary fields contain "system".
	req := validExpiryRequest()
	req.Actor = Actor{}
	req.OperationID = "system"
	req.ConversationID = "system"
	if d := Authorize(req); d.Allowed || d.Reason != AuthzUnknownActor {
		t.Fatalf("a request without a genuine system actor must be refused, got %+v", d)
	}
	req = validExpiryRequest()
	req.Actor = Actor{kind: ActorSystem}
	if d := Authorize(req); d.Allowed || d.Reason != AuthzSystemActorUnverified {
		t.Fatalf("a forged system actor must be refused, got %+v", d)
	}
}

func TestGCExecutorIsRestricted(t *testing.T) {
	persisted := Result{DeleteVersion: 7}
	adminDecision := Authorize(Request{
		Action:           ActionAdminPhysicalDelete,
		Actor:            IMAdminActor("admin1"),
		Scope:            ScopeForEveryone,
		ConversationKind: ConversationSingle,
		Targets:          []Target{target(1, "u1")},
		OperationID:      "op-1",
		Reason:           ReasonUserDeleted,
	})
	if !adminDecision.Allowed || !adminDecision.RequiresTombstone {
		t.Fatalf("admin physical delete must be allowed with a tombstone requirement, got %+v", adminDecision)
	}
	task, err := IssueGCTask(adminDecision, persisted, "op-1", "c1", ScopeForEveryone, []int64{1, 2})
	if err != nil {
		t.Fatalf("a tombstone-mandating decision with a persisted tombstone must issue a GC task, got %v", err)
	}
	if task.DeleteVersion() != persisted.DeleteVersion {
		t.Fatalf("the task must carry the tombstone version, got %d", task.DeleteVersion())
	}
	// A GC task cannot be issued from a refused decision.
	if _, err := IssueGCTask(deny(AuthzActorNotAllowed, 0), persisted, "op-2", "c1", ScopeForEveryone, []int64{1}); !errors.Is(err, ErrGCTaskNotAllowed) {
		t.Fatalf("a refused decision must not issue a GC task, got %v", err)
	}
	// Nor without a persisted tombstone: physical cleanup must never run
	// before the tombstone is committed.
	if _, err := IssueGCTask(adminDecision, Result{}, "op-2", "c1", ScopeForEveryone, []int64{1}); !errors.Is(err, ErrTombstoneNotPersisted) {
		t.Fatalf("a decision without a persisted tombstone must not issue a GC task, got %v", err)
	}
	// Nor from an allowed decision that does not mandate a tombstone. A
	// revocation replaces content instead of hiding a message, so it never
	// mandates one.
	revokeDecision := Authorize(Request{
		Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationSingle,
		Targets: []Target{{Seq: 1, SendID: "u1", Found: true}},
	})
	if !revokeDecision.Allowed || revokeDecision.RequiresTombstone {
		t.Fatalf("a revocation must be allowed without a tombstone requirement, got %+v", revokeDecision)
	}
	if _, err := IssueGCTask(revokeDecision, persisted, "op-3", "c1", ScopeForEveryone, []int64{1}); !errors.Is(err, ErrGCTaskNotAllowed) {
		t.Fatalf("a decision without a tombstone requirement must not issue a GC task, got %v", err)
	}

	validGC := func() Request {
		return Request{
			Action:         ActionGCExecute,
			Actor:          GCExecutorActor(),
			Scope:          task.Scope(),
			ConversationID: task.ConversationID(),
			OperationID:    task.OperationID(),
			GCTask:         task,
		}
	}
	if !VerifyGCExecutorActor(GCExecutorActor()) {
		t.Fatal("GCExecutorActor must verify as the GC executor principal")
	}
	if d := Authorize(validGC()); !d.Allowed || d.Reason != AuthzOK {
		t.Fatalf("the executor must apply a generated task, got %+v", d)
	}
	// An unissued or forged task is refused.
	noTask := validGC()
	noTask.GCTask = GCTask{}
	if d := Authorize(noTask); d.Allowed || d.Reason != AuthzGCTaskInvalid {
		t.Fatalf("the executor must not run without a generated task, got %+v", d)
	}
	forgedTask := validGC()
	forgedTask.GCTask = GCTask{operationID: "op-1", conversationID: "c1", scope: ScopeForEveryone, seqs: []int64{1}}
	if d := Authorize(forgedTask); d.Allowed || d.Reason != AuthzGCTaskInvalid {
		t.Fatalf("the executor must not run an unissued task, got %+v", d)
	}
	// The executor must not generate its own deletion range or choose a scope.
	selfRange := validGC()
	selfRange.Targets = []Target{{Seq: 99, Found: true}}
	if d := Authorize(selfRange); d.Allowed || d.Reason != AuthzGCSelfDefinedRange {
		t.Fatalf("the executor must not supply its own range, got %+v", d)
	}
	selfScope := validGC()
	selfScope.Scope = ScopeForMe
	if d := Authorize(selfScope); d.Allowed || d.Reason != AuthzGCSelfDefinedRange {
		t.Fatalf("the executor must not choose its own scope, got %+v", d)
	}
	wrongOp := validGC()
	wrongOp.OperationID = "op-999"
	if d := Authorize(wrongOp); d.Allowed || d.Reason != AuthzGCTaskInvalid {
		t.Fatalf("the operation id must match the generated task, got %+v", d)
	}
	// A user or forged GC actor cannot run the executor action.
	if d := Authorize(Request{Action: ActionGCExecute, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		GCTask: task, OperationID: task.OperationID()}); d.Allowed || d.Reason != AuthzActorNotAllowed {
		t.Fatalf("a user must not run GC, got %+v", d)
	}
	if d := Authorize(Request{Action: ActionGCExecute, Actor: Actor{kind: ActorGCExecutor}, Scope: ScopeForEveryone,
		GCTask: task, OperationID: task.OperationID()}); d.Allowed || d.Reason != AuthzUnknownActor {
		t.Fatalf("a forged GC actor must be refused, got %+v", d)
	}
	// The GC executor cannot run any other action.
	other := []Request{
		{Action: ActionAdminPhysicalDelete, Actor: GCExecutorActor(), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")}},
		{Action: ActionDeleteForEveryone, Actor: GCExecutorActor(), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")}, ParticipantVerified: true},
		{Action: ActionAutoExpire, Actor: GCExecutorActor()},
	}
	for _, req := range other {
		if d := Authorize(req); d.Allowed {
			t.Fatalf("the GC executor must not run action %v, got %+v", req.Action, d)
		}
	}
}

func TestClearHistoryPolicyUnified(t *testing.T) {
	// Clearing the shared history of a single chat requires a verified
	// participant: a conversation record alone is not enough.
	d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, ConversationID: "si_1_2"})
	if d.Allowed || d.Reason != AuthzNotParticipant {
		t.Fatalf("an unconfirmed single chat participant must not clear the shared history, got %+v", d)
	}
	if d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, ParticipantVerified: true}); !d.Allowed {
		t.Fatalf("a verified participant may clear the shared history, got %+v", d)
	}
	// Group: every member clears their own view; the owner clears the whole
	// history; the administrator needs the independent permission.
	if d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForMe,
		ConversationKind: ConversationGroup, GroupRole: GroupRoleMember}); !d.Allowed {
		t.Fatalf("a group member may clear their own history, got %+v", d)
	}
	if d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationGroup, GroupRole: GroupRoleOwner}); !d.Allowed {
		t.Fatalf("the owner may clear the whole group history, got %+v", d)
	}
	if d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin}); d.Allowed || d.Reason != AuthzClearPermissionNotGranted {
		t.Fatalf("an administrator without the permission must be refused, got %+v", d)
	}
	if d := Authorize(Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin, CanClearGroupHistory: true}); !d.Allowed {
		t.Fatalf("an administrator with the permission may clear the whole history, got %+v", d)
	}
}

func TestBatchIsRejectedAsAWhole(t *testing.T) {
	// Group both-sides delete: one foreign target refuses the whole batch at
	// that sequence.
	d := Authorize(Request{
		Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationGroup, GroupRole: GroupRoleMember,
		Targets: []Target{target(3, "u1"), target(5, "u2"), target(9, "u3")},
	})
	if d.Allowed || d.Reason != AuthzNotGroupManager || d.DeniedSeq != 5 {
		t.Fatalf("want the first offending sequence reported, got %+v", d)
	}
	// Revocation: a batch with a privileged target is refused at that target.
	d = Authorize(Request{
		Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup, GroupRole: GroupRoleAdmin,
		Targets: []Target{
			{Seq: 1, SendID: "u1", Found: true},
			{Seq: 2, SendID: "u2", Found: true, SenderRole: GroupRoleAdmin},
		},
	})
	if d.Allowed || d.Reason != AuthzRevokeNotAllowed || d.DeniedSeq != 2 {
		t.Fatalf("an administrator must not revoke an administrator's message in a batch, got %+v", d)
	}
	// Admin physical delete: one unreadable target refuses the batch and must
	// not require a tombstone.
	d = Authorize(Request{
		Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1"), {Seq: 2}},
	})
	if d.Allowed || d.Reason != AuthzTargetNotFound || d.DeniedSeq != 2 || d.RequiresTombstone {
		t.Fatalf("an unreadable target must refuse the admin batch, got %+v", d)
	}
	// Single chat delete for everyone: one unreadable target refuses the batch.
	d = Authorize(Request{
		Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, ParticipantVerified: true,
		Targets: []Target{target(1, "u1"), {Seq: 2}},
	})
	if d.Allowed || d.Reason != AuthzTargetNotFound || d.DeniedSeq != 2 {
		t.Fatalf("an unreadable target must refuse the single chat batch, got %+v", d)
	}
}

func TestAuditRecordFillsBothOutcomes(t *testing.T) {
	req := validExpiryRequest()
	req.Reason = ReasonExpired
	rec := NewAuditRecord(req, Authorize(req))
	if rec.Action != ActionAutoExpire || rec.DeleteReason != ReasonExpired || rec.Scope != ScopeForEveryone ||
		rec.OperationID != "task-1" || rec.Actor != ActorSystem || rec.ActorUserID != "" ||
		!rec.Allowed || rec.AuthzReason != AuthzOK || !rec.RequiresTombstone {
		t.Fatalf("unexpected allowed audit record: %+v", rec)
	}

	deniedReq := Request{
		Action: ActionAdminPhysicalDelete, Actor: UserActor("u1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")},
		OperationID: "op-9", Reason: ReasonUserDeleted,
	}
	rec = NewAuditRecord(deniedReq, Authorize(deniedReq))
	if rec.Action != ActionAdminPhysicalDelete || rec.DeleteReason != ReasonUserDeleted || rec.Scope != ScopeForEveryone ||
		rec.OperationID != "op-9" || rec.Actor != ActorUser || rec.ActorUserID != "u1" ||
		rec.Allowed || rec.AuthzReason != AuthzActorNotAllowed || rec.RequiresTombstone {
		t.Fatalf("unexpected refused audit record: %+v", rec)
	}
}

// Every action that hides a message must mandate a tombstone, and revocation
// must never do so (ADR 0021 §4.4, §11.1).
func TestEveryHidingActionMandatesATombstone(t *testing.T) {
	cases := []struct {
		name string
		req  Request
	}{
		{"delete for me", Request{Action: ActionDeleteForMe, Actor: UserActor("u1"), Scope: ScopeForMe,
			ConversationKind: ConversationSingle, Targets: []Target{target(1, "u2")}}},
		{"delete for everyone", Request{Action: ActionDeleteForEveryone, Actor: UserActor("u1"), Scope: ScopeForEveryone,
			ConversationKind: ConversationSingle, ParticipantVerified: true, Targets: []Target{target(1, "u2")}}},
		{"clear history", Request{Action: ActionClearHistory, Actor: UserActor("u1"), Scope: ScopeForMe,
			ConversationKind: ConversationGroup, GroupRole: GroupRoleMember}},
		{"admin physical delete", Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"),
			Scope: ScopeForEveryone, ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")},
			OperationID: "op-1", Reason: ReasonUserDeleted}},
		{"auto expire", validExpiryRequest()},
	}
	for _, tc := range cases {
		d := Authorize(tc.req)
		if !d.Allowed || !d.RequiresTombstone {
			t.Fatalf("%s must be allowed and mandate a tombstone, got %+v", tc.name, d)
		}
	}
	d := Authorize(Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
		GroupRole: GroupRoleMember, Targets: []Target{{Seq: 1, SendID: "u1", Found: true}}})
	if !d.Allowed || d.RequiresTombstone {
		t.Fatalf("a revocation must never require a tombstone, got %+v", d)
	}
}

// An administrator physical delete must carry the operation identifier and a
// known deletion reason, because the audit record is built from them and no
// audit record is persisted yet (ADR 0021 §12.3.3).
func TestAdminPhysicalDeleteRequiresAuditFields(t *testing.T) {
	base := Request{Action: ActionAdminPhysicalDelete, Actor: IMAdminActor("admin1"), Scope: ScopeForEveryone,
		ConversationKind: ConversationSingle, Targets: []Target{target(1, "u1")},
		OperationID: "op-1", Reason: ReasonUserDeleted}
	if d := Authorize(base); !d.Allowed {
		t.Fatalf("a complete admin request must be allowed, got %+v", d)
	}
	noOp := base
	noOp.OperationID = ""
	if d := Authorize(noOp); d.Allowed || d.Reason != AuthzMissingOperationID {
		t.Fatalf("a missing operation id must be refused, got %+v", d)
	}
	for _, reason := range []Reason{ReasonUnspecified, Reason(99)} {
		bad := base
		bad.Reason = reason
		if d := Authorize(bad); d.Allowed || d.Reason != AuthzMissingReason {
			t.Fatalf("reason %v must be refused, got %+v", reason, d)
		}
	}
}
