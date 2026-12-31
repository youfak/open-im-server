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
	"testing"
)

// validAdminRevokeRequest is an administrative revocation that carries
// everything the policy requires. Every refusal test changes exactly one
// thing.
func validAdminRevokeRequest() Request {
	return Request{
		Action:           ActionAdminRevoke,
		Actor:            IMAdminActor("admin1"),
		ConversationID:   "c1",
		ConversationKind: ConversationSingle,
		Targets:          []Target{target(7, "u2")},
		OperationID:      "op-1",
		AuditTraceID:     "trace-1",
		AdminGrant:       validGrant(),
		Reason:           ReasonRevoked,
	}
}

func TestAdminRevokeAllowsAGrantedAdministrator(t *testing.T) {
	d := Authorize(validAdminRevokeRequest())
	if !d.Allowed || d.Reason != AuthzOK {
		t.Fatalf("a granted administrator must be allowed, got %+v", d)
	}
	if d.RevokeKind != RevokeKindSystemAdmin {
		t.Fatalf("RevokeKind = %v, want RevokeKindSystemAdmin", d.RevokeKind)
	}
	if d.RequiresTombstone {
		t.Fatal("a revocation replaces content instead of hiding a message and must never require a tombstone")
	}
}

func TestAdminRevokeRefusals(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Request)
		reason  AuthzReason
		denySeq int64
	}{
		{"zero actor", func(r *Request) { r.Actor = Actor{} }, AuthzUnknownActor, 0},
		{"unverified administrator", func(r *Request) { r.Actor = Actor{kind: ActorIMAdmin, userID: "admin1"} }, AuthzUnknownActor, 0},
		{"user actor", func(r *Request) { r.Actor = UserActor("admin1") }, AuthzActorNotAllowed, 0},
		{"system actor", func(r *Request) { r.Actor = SystemActor() }, AuthzActorNotAllowed, 0},
		{"gc executor", func(r *Request) { r.Actor = GCExecutorActor() }, AuthzActorNotAllowed, 0},
		{"administrator without an account", func(r *Request) { r.Actor = IMAdminActor("") }, AuthzMissingCaller, 0},
		{"no grant at all", func(r *Request) { r.AdminGrant = Grant{} }, AuthzPermissionNotGranted, 0},
		{"grant of another permission", func(r *Request) { r.AdminGrant.Permission = Permission("im.message.delete") }, AuthzPermissionNotGranted, 0},
		{"grant for another account", func(r *Request) { r.AdminGrant.GranteeUserID = "admin2" }, AuthzPermissionNotGranted, 0},
		{"grant without a basis", func(r *Request) { r.AdminGrant.Basis = "  " }, AuthzPermissionNotGranted, 0},
		{"no conversation", func(r *Request) { r.ConversationID = "" }, AuthzUnknownConversation, 0},
		{"unknown conversation kind", func(r *Request) { r.ConversationKind = ConversationUnknown }, AuthzUnknownConversation, 0},
		{"no targets", func(r *Request) { r.Targets = nil }, AuthzNoTargets, 0},
		{"unreadable target", func(r *Request) { r.Targets = []Target{{Seq: 7, SendID: "u2"}} }, AuthzTargetNotFound, 7},
		{"target without a sender", func(r *Request) { r.Targets = []Target{{Seq: 7, Found: true}} }, AuthzTargetNotFound, 7},
		{"target without a sequence", func(r *Request) { r.Targets = []Target{{Seq: 0, SendID: "u2", Found: true}} }, AuthzTargetNotFound, 0},
		{"no operation id", func(r *Request) { r.OperationID = "" }, AuthzMissingOperationID, 0},
		{"no audit trace id", func(r *Request) { r.AuditTraceID = "" }, AuthzMissingAuditTraceID, 0},
		{"a deletion reason", func(r *Request) { r.Reason = ReasonUserDeleted }, AuthzRevokeReasonInvalid, 0},
		{"no reason", func(r *Request) { r.Reason = ReasonUnspecified }, AuthzRevokeReasonInvalid, 0},
	}
	for _, c := range cases {
		req := validAdminRevokeRequest()
		c.mutate(&req)
		d := Authorize(req)
		if d.Allowed {
			t.Fatalf("%s: must be refused", c.name)
		}
		if d.Reason != c.reason {
			t.Fatalf("%s: reason = %v, want %v", c.name, d.Reason, c.reason)
		}
		if d.DeniedSeq != c.denySeq {
			t.Fatalf("%s: denied sequence = %d, want %d", c.name, d.DeniedSeq, c.denySeq)
		}
		if d.RequiresTombstone {
			t.Fatalf("%s: a refused revocation must never require a tombstone", c.name)
		}
		if d.RevokeKind != RevokeKindUnknown {
			t.Fatalf("%s: a refused revocation must not claim a revoke kind, got %v", c.name, d.RevokeKind)
		}
	}
}

// An administrator is never disguised as a user actor: the user revocation
// policy refuses an administrator actor outright.
func TestAdministratorCannotUseTheUserRevokePolicy(t *testing.T) {
	d := Authorize(Request{
		Action:           ActionRevoke,
		Actor:            IMAdminActor("admin1"),
		ConversationID:   "c1",
		ConversationKind: ConversationSingle,
		Targets:          []Target{target(1, "admin1")},
		OperationID:      "op-1",
		Reason:           ReasonRevoked,
	})
	if d.Allowed || d.Reason != AuthzActorNotAllowed {
		t.Fatalf("an administrator actor must be refused by the user policy, got %+v", d)
	}
}

// A user actor must never reach the administrative policy, even when it
// carries a grant that names it.
func TestUserCannotUseTheAdminRevokePolicy(t *testing.T) {
	req := validAdminRevokeRequest()
	req.Actor = UserActor("admin1")
	d := Authorize(req)
	if d.Allowed || d.Reason != AuthzActorNotAllowed {
		t.Fatalf("a user actor must be refused by the administrative policy, got %+v", d)
	}
}

// The client must be able to tell a self revocation from a group manager
// revocation and from a system administrator revocation.
func TestRevokeKindDistinguishesWhoRevoked(t *testing.T) {
	member := Target{Seq: 2, SendID: "u2", Found: true, SenderRole: GroupRoleMember}
	cases := []struct {
		name string
		req  Request
		want RevokeKind
	}{
		{
			"self in a single chat",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationSingle,
				Targets: []Target{target(1, "u1")}},
			RevokeKindSelf,
		},
		{
			"self in a group",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
				GroupRole: GroupRoleMember, Targets: []Target{target(1, "u1")}},
			RevokeKindSelf,
		},
		{
			"group owner revoking a member",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
				GroupRole: GroupRoleOwner, Targets: []Target{member}},
			RevokeKindGroupManager,
		},
		{
			"group administrator revoking a member",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
				GroupRole: GroupRoleAdmin, Targets: []Target{member}},
			RevokeKindGroupManager,
		},
		{
			"a batch containing a foreign message",
			Request{Action: ActionRevoke, Actor: UserActor("u1"), ConversationKind: ConversationGroup,
				GroupRole: GroupRoleOwner, Targets: []Target{target(1, "u1"), member}},
			RevokeKindGroupManager,
		},
		{"granted administrator", validAdminRevokeRequest(), RevokeKindSystemAdmin},
	}
	for _, c := range cases {
		d := Authorize(c.req)
		if !d.Allowed {
			t.Fatalf("%s: must be allowed, got %+v", c.name, d)
		}
		if d.RevokeKind != c.want {
			t.Fatalf("%s: RevokeKind = %v, want %v", c.name, d.RevokeKind, c.want)
		}
		if d.RequiresTombstone {
			t.Fatalf("%s: a revocation must never require a tombstone", c.name)
		}
	}
}

// The audit record of an administrative revocation must carry the operation
// identifier, the administrator identity, the permission basis, the reason,
// the conversation and message identifiers, the time, the result and the
// audit trace identifier.
func TestAdminRevokeAuditRecordCarriesTheEvidence(t *testing.T) {
	req := validAdminRevokeRequest()
	d := Authorize(req)
	rec := NewAuditRecordAt(req, d, 1700000000123, "trace-1")
	if rec.Action != ActionAdminRevoke {
		t.Fatalf("action = %v, want ActionAdminRevoke", rec.Action)
	}
	if rec.Actor != ActorIMAdmin || rec.ActorUserID != "admin1" {
		t.Fatalf("actor = %v %q, want an IM administrator admin1", rec.Actor, rec.ActorUserID)
	}
	if rec.AdminGrant != req.AdminGrant {
		t.Fatalf("permission basis = %+v, want %+v", rec.AdminGrant, req.AdminGrant)
	}
	if rec.DeleteReason != ReasonRevoked {
		t.Fatalf("reason = %v, want ReasonRevoked", rec.DeleteReason)
	}
	if rec.ConversationID != "c1" || len(rec.TargetSeqs) != 1 || rec.TargetSeqs[0] != 7 {
		t.Fatalf("target = %q %v, want c1 [7]", rec.ConversationID, rec.TargetSeqs)
	}
	if rec.AtMs != 1700000000123 {
		t.Fatalf("time = %d, want 1700000000123", rec.AtMs)
	}
	if !rec.Allowed || rec.AuthzReason != AuthzOK {
		t.Fatalf("result = %v %v, want an allowed decision", rec.Allowed, rec.AuthzReason)
	}
	if rec.AuditTraceID != "trace-1" {
		t.Fatalf("audit trace id = %q, want trace-1", rec.AuditTraceID)
	}
	if rec.RevokeKind != RevokeKindSystemAdmin {
		t.Fatalf("revoke kind = %v, want RevokeKindSystemAdmin", rec.RevokeKind)
	}
	if rec.RequiresTombstone {
		t.Fatal("an administrative revocation must never require a tombstone")
	}
}

// The legacy constructor must keep working and must not invent a time or a
// trace identifier.
func TestNewAuditRecordLeavesTimeAndTraceUnset(t *testing.T) {
	req := validAdminRevokeRequest()
	rec := NewAuditRecord(req, Authorize(req))
	if rec.AtMs != 0 || rec.AuditTraceID != "" {
		t.Fatalf("NewAuditRecord must not set a time or a trace id, got %d %q", rec.AtMs, rec.AuditTraceID)
	}
}
