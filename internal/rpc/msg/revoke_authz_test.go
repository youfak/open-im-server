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
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/protocol/constant"
)

func validConfigGrant() config.PermissionGrant {
	return config.PermissionGrant{
		Permission:    string(lifecycle.PermissionMessageRevoke),
		GranteeUserID: "imAdmin",
		GrantedBy:     "deploy-config",
		Basis:         "ticket-2026-12-31",
		GrantedAtMs:   1700000000000,
		Source:        "config",
	}
}

func grantedGrant() lifecycle.Grant {
	return lifecycle.Grant{
		Permission:    lifecycle.PermissionMessageRevoke,
		GranteeUserID: "imAdmin",
		GrantedBy:     "deploy-config",
		Basis:         "ticket-2026-12-31",
		GrantedAtMs:   1700000000000,
		Source:        "config",
	}
}

// A new deployment grants nothing: an administrator account never implies a
// permission.
func TestNewGrantVerifierDeniesByDefault(t *testing.T) {
	v, err := newGrantVerifier(config.Permissions{})
	if err != nil {
		t.Fatalf("an empty configuration must build: %v", err)
	}
	if _, err := v.Verify(lifecycle.PermissionMessageRevoke, "imAdmin"); !errors.Is(err, lifecycle.ErrPermissionNotGranted) {
		t.Fatalf("want ErrPermissionNotGranted, got %v", err)
	}
}

func TestNewGrantVerifierRejectsAnUnusableGrant(t *testing.T) {
	unregistered := validConfigGrant()
	unregistered.Permission = "im.message.delete"
	noGrantee := validConfigGrant()
	noGrantee.GranteeUserID = ""
	noBasis := validConfigGrant()
	noBasis.Basis = "  "
	cases := []struct {
		name  string
		grant config.PermissionGrant
	}{
		{"unregistered permission", unregistered},
		{"missing grantee", noGrantee},
		{"missing basis", noBasis},
	}
	for _, c := range cases {
		if _, err := newGrantVerifier(config.Permissions{Grants: []config.PermissionGrant{c.grant}}); !errors.Is(err, lifecycle.ErrInvalidGrant) {
			t.Fatalf("%s: want ErrInvalidGrant, got %v", c.name, err)
		}
	}
}

func TestNewGrantVerifierGrantsOnlyTheNamedAccount(t *testing.T) {
	v, err := newGrantVerifier(config.Permissions{Grants: []config.PermissionGrant{validConfigGrant()}})
	if err != nil {
		t.Fatalf("newGrantVerifier: %v", err)
	}
	g, err := v.Verify(lifecycle.PermissionMessageRevoke, "imAdmin")
	if err != nil {
		t.Fatalf("the granted account must verify: %v", err)
	}
	if g.Basis != "ticket-2026-12-31" {
		t.Fatalf("the grant must carry its basis, got %q", g.Basis)
	}
	if _, err := v.Verify(lifecycle.PermissionMessageRevoke, "someoneElse"); !errors.Is(err, lifecycle.ErrPermissionNotGranted) {
		t.Fatalf("another account must not verify, got %v", err)
	}
}

func TestRevokeConversationKindRefusesWhatItCannotInterpret(t *testing.T) {
	if kind, ok := revokeConversationKind(constant.SingleChatType); !ok || kind != lifecycle.ConversationSingle {
		t.Fatalf("single chat = %v %v", kind, ok)
	}
	if kind, ok := revokeConversationKind(constant.ReadGroupChatType); !ok || kind != lifecycle.ConversationGroup {
		t.Fatalf("group chat = %v %v", kind, ok)
	}
	if kind, ok := revokeConversationKind(int32(99)); ok || kind != lifecycle.ConversationUnknown {
		t.Fatalf("an unsupported session type must be reported, got %v %v", kind, ok)
	}
}

func TestRevokeGroupRoleNeverGuessesAManager(t *testing.T) {
	cases := []struct {
		level int32
		want  lifecycle.GroupRole
	}{
		{constant.GroupOwner, lifecycle.GroupRoleOwner},
		{constant.GroupAdmin, lifecycle.GroupRoleAdmin},
		{constant.GroupOrdinaryUsers, lifecycle.GroupRoleMember},
		{int32(999), lifecycle.GroupRoleUnknown},
	}
	for _, c := range cases {
		if got := revokeGroupRole(c.level); got != c.want {
			t.Fatalf("level %d = %v, want %v", c.level, got, c.want)
		}
	}
}

// An administrator revoking another account's message is always decided by
// the administrative policy and is never disguised as a user actor.
func TestRevokeActionRoutesByTheAuthenticatedActor(t *testing.T) {
	cases := []struct {
		name    string
		subject revokeSubject
		target  revokeTarget
		want    lifecycle.Action
	}{
		{"administrator revoking another account", revokeSubject{UserID: "imAdmin", IsAdmin: true}, revokeTarget{SendID: "u2"}, lifecycle.ActionAdminRevoke},
		{"administrator revoking their own message", revokeSubject{UserID: "imAdmin", IsAdmin: true}, revokeTarget{SendID: "imAdmin"}, lifecycle.ActionRevoke},
		{"user revoking another account", revokeSubject{UserID: "u1"}, revokeTarget{SendID: "u2"}, lifecycle.ActionRevoke},
		{"user revoking their own message", revokeSubject{UserID: "u1"}, revokeTarget{SendID: "u1"}, lifecycle.ActionRevoke},
	}
	for _, c := range cases {
		if got := revokeAction(c.subject, c.target); got != c.want {
			t.Fatalf("%s: action = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBuildRevokeRequestCarriesServerStateOnly(t *testing.T) {
	target := revokeTarget{
		ConversationID:  "c1",
		Seq:             7,
		SendID:          "u2",
		SessionType:     constant.ReadGroupChatType,
		CallerGroupRole: lifecycle.GroupRoleAdmin,
		SenderGroupRole: lifecycle.GroupRoleMember,
	}
	admin := buildRevokeRequest(lifecycle.ActionAdminRevoke,
		revokeSubject{UserID: "imAdmin", IsAdmin: true}, target, lifecycle.ConversationGroup,
		"op-1", "trace-1", grantedGrant())
	if admin.Actor.Kind() != lifecycle.ActorIMAdmin || admin.Actor.UserID() != "imAdmin" {
		t.Fatalf("an administrative request must carry an administrator actor, got %v %q", admin.Actor.Kind(), admin.Actor.UserID())
	}
	if admin.AdminGrant != grantedGrant() {
		t.Fatalf("the permission basis must be carried, got %+v", admin.AdminGrant)
	}
	if admin.Reason != lifecycle.ReasonRevoked || admin.OperationID != "op-1" || admin.AuditTraceID != "trace-1" {
		t.Fatalf("reason, operation id and audit trace id must be carried, got %v %q %q", admin.Reason, admin.OperationID, admin.AuditTraceID)
	}
	if admin.ConversationID != "c1" || admin.ConversationKind != lifecycle.ConversationGroup {
		t.Fatalf("conversation = %q %v", admin.ConversationID, admin.ConversationKind)
	}
	if len(admin.Targets) != 1 || admin.Targets[0].Seq != 7 || admin.Targets[0].SendID != "u2" || !admin.Targets[0].Found {
		t.Fatalf("target = %+v", admin.Targets)
	}

	user := buildRevokeRequest(lifecycle.ActionRevoke,
		revokeSubject{UserID: "u1"}, target, lifecycle.ConversationGroup, "op-2", "", lifecycle.Grant{})
	if user.Actor.Kind() != lifecycle.ActorUser || user.Actor.UserID() != "u1" {
		t.Fatalf("a user request must carry a user actor, got %v %q", user.Actor.Kind(), user.Actor.UserID())
	}
	if user.GroupRole != lifecycle.GroupRoleAdmin {
		t.Fatalf("the server resolved group role must be carried, got %v", user.GroupRole)
	}
	if user.AdminGrant != (lifecycle.Grant{}) {
		t.Fatalf("a user request must carry no permission basis, got %+v", user.AdminGrant)
	}
}

func TestAdminRevokeIsRefusedWithoutTheGrant(t *testing.T) {
	req := buildRevokeRequest(lifecycle.ActionAdminRevoke,
		revokeSubject{UserID: "imAdmin", IsAdmin: true},
		revokeTarget{ConversationID: "c1", Seq: 7, SendID: "u2", SessionType: constant.SingleChatType},
		lifecycle.ConversationSingle, "op-1", "trace-1", lifecycle.Grant{})
	d := lifecycle.Authorize(req)
	if d.Allowed || d.Reason != lifecycle.AuthzPermissionNotGranted {
		t.Fatalf("an administrator without the grant must be refused, got %+v", d)
	}
}

func TestAdminRevokeIsAllowedWithTheGrant(t *testing.T) {
	req := buildRevokeRequest(lifecycle.ActionAdminRevoke,
		revokeSubject{UserID: "imAdmin", IsAdmin: true},
		revokeTarget{ConversationID: "c1", Seq: 7, SendID: "u2", SessionType: constant.SingleChatType},
		lifecycle.ConversationSingle, "op-1", "trace-1", grantedGrant())
	d := lifecycle.Authorize(req)
	if !d.Allowed {
		t.Fatalf("a granted administrator must be allowed, got %+v", d)
	}
	if d.RevokeKind != lifecycle.RevokeKindSystemAdmin {
		t.Fatalf("revoke kind = %v, want RevokeKindSystemAdmin", d.RevokeKind)
	}
	if d.RequiresTombstone {
		t.Fatal("a revocation must never require a tombstone")
	}
}

// The user path keeps the existing rules: a group manager may revoke an
// ordinary member's message, an ordinary member may not revoke another
// member's message, and in a single chat only the sender may revoke.
func TestUserRevokeKeepsTheExistingRules(t *testing.T) {
	groupTarget := revokeTarget{
		ConversationID:  "g1",
		Seq:             7,
		SendID:          "u2",
		SessionType:     constant.ReadGroupChatType,
		SenderGroupRole: lifecycle.GroupRoleMember,
	}
	cases := []struct {
		name   string
		target revokeTarget
		kind   lifecycle.ConversationKind
		role   lifecycle.GroupRole
		want   bool
	}{
		{"group administrator revoking a member", groupTarget, lifecycle.ConversationGroup, lifecycle.GroupRoleAdmin, true},
		{"group owner revoking a member", groupTarget, lifecycle.ConversationGroup, lifecycle.GroupRoleOwner, true},
		{"group member revoking another member", groupTarget, lifecycle.ConversationGroup, lifecycle.GroupRoleMember, false},
		{"unresolved group role", groupTarget, lifecycle.ConversationGroup, lifecycle.GroupRoleUnknown, false},
		{
			"single chat, not the sender",
			revokeTarget{ConversationID: "c1", Seq: 7, SendID: "u2", SessionType: constant.SingleChatType},
			lifecycle.ConversationSingle,
			lifecycle.GroupRoleUnknown,
			false,
		},
	}
	for _, c := range cases {
		c.target.CallerGroupRole = c.role
		req := buildRevokeRequest(lifecycle.ActionRevoke, revokeSubject{UserID: "u1"}, c.target, c.kind, "op-1", "", lifecycle.Grant{})
		d := lifecycle.Authorize(req)
		if d.Allowed != c.want {
			t.Fatalf("%s: allowed = %v, want %v (%+v)", c.name, d.Allowed, c.want, d)
		}
		if d.RequiresTombstone {
			t.Fatalf("%s: a revocation must never require a tombstone", c.name)
		}
	}
}

func TestNewAuditTraceIDIsUnpredictable(t *testing.T) {
	first, err := newAuditTraceID()
	if err != nil {
		t.Fatalf("newAuditTraceID: %v", err)
	}
	second, err := newAuditTraceID()
	if err != nil {
		t.Fatalf("newAuditTraceID: %v", err)
	}
	if len(first) != 32 {
		t.Fatalf("audit trace id length = %d, want 32", len(first))
	}
	if first == second {
		t.Fatal("two audit trace identifiers must differ")
	}
}
