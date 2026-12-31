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
	"regexp"
	"testing"
)

// validGrant is the grant an administrative test uses. The grantee is
// admin1 and every test that needs a different grantee changes it.
func validGrant() Grant {
	return Grant{
		Permission:    PermissionMessageRevoke,
		GranteeUserID: "admin1",
		GrantedBy:     "deploy-config",
		Basis:         "ticket-2026-12-31",
		GrantedAtMs:   1700000000000,
		Source:        "config",
	}
}

// A permission name is im.<resource>.<action> (maintainer decision
// 2026-12-31). The registry entry must agree with the name it carries.
func TestPermissionNamesFollowTheNamingConvention(t *testing.T) {
	re := regexp.MustCompile(`^im\.[a-z][a-z0-9]*\.[a-z][a-z0-9]*$`)
	specs := RegisteredPermissions()
	if len(specs) == 0 {
		t.Fatal("no permission is registered")
	}
	for _, spec := range specs {
		if !re.MatchString(string(spec.Name)) {
			t.Fatalf("permission %q does not follow im.<resource>.<action>", spec.Name)
		}
		if want := "im." + spec.Resource + "." + spec.Action; string(spec.Name) != want {
			t.Fatalf("permission %q disagrees with its resource and action: want %q", spec.Name, want)
		}
	}
}

// Every registered permission is denied until it is explicitly granted, has
// a scope and names the subject classes that may hold it.
func TestRegisteredPermissionsAreDeniedByDefault(t *testing.T) {
	for _, spec := range RegisteredPermissions() {
		if spec.DefaultGranted {
			t.Fatalf("permission %q must not be granted by default", spec.Name)
		}
		if !spec.RequiresExplicitGrant {
			t.Fatalf("permission %q must require an explicit grant", spec.Name)
		}
		if spec.Scope == "" {
			t.Fatalf("permission %q carries no scope", spec.Name)
		}
		if len(spec.AllowedSubjects) == 0 {
			t.Fatalf("permission %q names no allowed subject", spec.Name)
		}
	}
}

// im.message.revoke may only be held by an IM administrator and must
// declare every audit field the maintainer requires.
func TestMessageRevokePermissionSpec(t *testing.T) {
	spec, ok := LookupPermission(PermissionMessageRevoke)
	if !ok {
		t.Fatal("im.message.revoke is not registered")
	}
	if len(spec.AllowedSubjects) != 1 || spec.AllowedSubjects[0] != ActorIMAdmin {
		t.Fatalf("im.message.revoke must be held by an IM administrator only, got %v", spec.AllowedSubjects)
	}
	required := []string{
		"operationID",
		"actorUserID",
		"permissionBasis",
		"reason",
		"conversationID",
		"targetSeqs",
		"atMs",
		"result",
		"auditTraceID",
	}
	have := make(map[string]bool, len(spec.AuditFields))
	for _, field := range spec.AuditFields {
		have[field] = true
	}
	for _, field := range required {
		if !have[field] {
			t.Fatalf("im.message.revoke does not require the audit field %q", field)
		}
	}
}

func TestAnUnregisteredPermissionDoesNotResolve(t *testing.T) {
	if _, ok := LookupPermission(Permission("im.message.delete")); ok {
		t.Fatal("an unregistered permission must not resolve")
	}
}

func TestGrantValid(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Grant)
		want   bool
	}{
		{"valid", func(*Grant) {}, true},
		{"unregistered permission", func(g *Grant) { g.Permission = Permission("im.message.delete") }, false},
		{"empty permission", func(g *Grant) { g.Permission = "" }, false},
		{"missing grantee", func(g *Grant) { g.GranteeUserID = "" }, false},
		{"missing basis", func(g *Grant) { g.Basis = "   " }, false},
	}
	for _, c := range cases {
		g := validGrant()
		c.mutate(&g)
		if got := g.Valid(); got != c.want {
			t.Fatalf("%s: Valid() = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDenyAllGrantsDeniesEveryAccount(t *testing.T) {
	if _, err := DenyAllGrants().Verify(PermissionMessageRevoke, "admin1"); !errors.Is(err, ErrPermissionNotGranted) {
		t.Fatalf("want ErrPermissionNotGranted, got %v", err)
	}
}

func TestStaticGrantsZeroValueDenies(t *testing.T) {
	var s StaticGrants
	if _, err := s.Verify(PermissionMessageRevoke, "admin1"); !errors.Is(err, ErrPermissionNotGranted) {
		t.Fatalf("want ErrPermissionNotGranted, got %v", err)
	}
}

func TestNewStaticGrantsWithoutGrantsDeniesEverything(t *testing.T) {
	s, err := NewStaticGrants()
	if err != nil {
		t.Fatalf("an empty grant set must build: %v", err)
	}
	if _, err := s.Verify(PermissionMessageRevoke, "admin1"); !errors.Is(err, ErrPermissionNotGranted) {
		t.Fatalf("want ErrPermissionNotGranted, got %v", err)
	}
}

func TestStaticGrantsVerifyOnlyTheGrantedAccount(t *testing.T) {
	g := validGrant()
	s, err := NewStaticGrants(g)
	if err != nil {
		t.Fatalf("NewStaticGrants: %v", err)
	}
	got, err := s.Verify(PermissionMessageRevoke, "admin1")
	if err != nil {
		t.Fatalf("the granted account must verify: %v", err)
	}
	if got != g {
		t.Fatalf("Verify returned %+v, want the granted grant %+v", got, g)
	}
	denied := []struct {
		name       string
		permission Permission
		grantee    string
	}{
		{"another account", PermissionMessageRevoke, "admin2"},
		{"another permission", Permission("im.message.delete"), "admin1"},
		{"no account", PermissionMessageRevoke, ""},
	}
	for _, c := range denied {
		if _, err := s.Verify(c.permission, c.grantee); !errors.Is(err, ErrPermissionNotGranted) {
			t.Fatalf("%s: want ErrPermissionNotGranted, got %v", c.name, err)
		}
	}
}

func TestNewStaticGrantsRejectsUnusableGrants(t *testing.T) {
	unregistered := validGrant()
	unregistered.Permission = Permission("im.message.delete")
	noGrantee := validGrant()
	noGrantee.GranteeUserID = ""
	noBasis := validGrant()
	noBasis.Basis = " "
	cases := []struct {
		name   string
		grants []Grant
	}{
		{"unregistered permission", []Grant{unregistered}},
		{"missing grantee", []Grant{noGrantee}},
		{"missing basis", []Grant{noBasis}},
		{"granted twice", []Grant{validGrant(), validGrant()}},
	}
	for _, c := range cases {
		if _, err := NewStaticGrants(c.grants...); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("%s: want ErrInvalidGrant, got %v", c.name, err)
		}
	}
}
