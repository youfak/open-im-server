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
	"fmt"
	"sort"
	"strings"
)

// Permission is a fine-grained administrative permission name. Every name
// follows im.<resource>.<action> (maintainer decision 2026-12-31). A
// permission is denied until it is explicitly granted: holding an
// administrator account never implies a permission.
type Permission string

const (
	// PermissionMessageRevoke authorizes an IM administrator to revoke a
	// message sent by another account. It grants no decryption capability and
	// no ability to forge the original sender.
	PermissionMessageRevoke Permission = "im.message.revoke"
)

// PermissionSpec is the registry entry of one permission. A permission that
// is not registered cannot be granted and cannot authorize anything.
type PermissionSpec struct {
	Name     Permission
	Resource string
	Action   string
	// Scope describes exactly what the permission authorizes.
	Scope string
	// AllowedSubjects lists the actor classes that may hold the permission.
	AllowedSubjects []ActorType
	// DefaultGranted is false for every registered permission.
	DefaultGranted bool
	// RequiresExplicitGrant is true for every registered permission.
	RequiresExplicitGrant bool
	// AuditFields lists what an operation using this permission must record.
	AuditFields []string
}

var permissionRegistry = map[Permission]PermissionSpec{
	PermissionMessageRevoke: {
		Name:                  PermissionMessageRevoke,
		Resource:              "message",
		Action:                "revoke",
		Scope:                 "revoke a message sent by another account in any conversation; it grants no decryption capability and no ability to forge the original sender",
		AllowedSubjects:       []ActorType{ActorIMAdmin},
		DefaultGranted:        false,
		RequiresExplicitGrant: true,
		AuditFields: []string{
			"operationID",
			"actorUserID",
			"permissionBasis",
			"reason",
			"conversationID",
			"targetSeqs",
			"atMs",
			"result",
			"auditTraceID",
		},
	},
}

// LookupPermission returns the registry entry of a permission.
func LookupPermission(p Permission) (PermissionSpec, bool) {
	spec, ok := permissionRegistry[p]
	return spec, ok
}

// RegisteredPermissions returns every registered permission, sorted by name,
// so a configuration check and a document can enumerate them.
func RegisteredPermissions() []PermissionSpec {
	specs := make([]PermissionSpec, 0, len(permissionRegistry))
	for _, spec := range permissionRegistry {
		specs = append(specs, spec)
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

// Errors of the permission surface.
var (
	// ErrPermissionNotGranted means the account does not hold the permission.
	ErrPermissionNotGranted = errors.New("lifecycle: permission is not granted")
	// ErrInvalidGrant means a grant cannot be used as permission evidence.
	ErrInvalidGrant = errors.New("lifecycle: grant is invalid")
)

// Grant is the evidence that a permission was explicitly granted to one
// account. It is the permission basis recorded in an audit record, so a
// grant without a basis is refused instead of accepted silently.
type Grant struct {
	Permission    Permission
	GranteeUserID string
	GrantedBy     string
	Basis         string
	GrantedAtMs   int64
	Source        string
}

// Valid reports whether the grant can authorize an operation.
func (g Grant) Valid() bool {
	if g.Permission == "" || g.GranteeUserID == "" {
		return false
	}
	if strings.TrimSpace(g.Basis) == "" {
		return false
	}
	if _, ok := LookupPermission(g.Permission); !ok {
		return false
	}
	return true
}

// GrantVerifier resolves whether an account holds an explicitly granted
// permission. The default implementation denies everything, so an
// unconfigured deployment cannot perform a permissioned operation.
type GrantVerifier interface {
	Verify(permission Permission, granteeUserID string) (Grant, error)
}

type denyAllGrants struct{}

// DenyAllGrants returns a verifier that refuses every permission.
func DenyAllGrants() GrantVerifier { return denyAllGrants{} }

func (denyAllGrants) Verify(Permission, string) (Grant, error) {
	return Grant{}, ErrPermissionNotGranted
}

// StaticGrants is an explicit grant set, typically loaded from configuration.
// The zero value denies everything.
type StaticGrants struct {
	byPermission map[Permission]map[string]Grant
}

// NewStaticGrants validates every grant and builds the set. An unregistered
// permission, a missing grantee, a missing basis and a conflicting duplicate
// are all errors, so a misconfigured deployment fails instead of running
// with an unusable grant.
func NewStaticGrants(grants ...Grant) (StaticGrants, error) {
	s := StaticGrants{byPermission: make(map[Permission]map[string]Grant)}
	for _, g := range grants {
		if !g.Valid() {
			return StaticGrants{}, fmt.Errorf("%w: permission=%q grantee=%q", ErrInvalidGrant, g.Permission, g.GranteeUserID)
		}
		byGrantee, ok := s.byPermission[g.Permission]
		if !ok {
			byGrantee = make(map[string]Grant)
			s.byPermission[g.Permission] = byGrantee
		}
		if _, dup := byGrantee[g.GranteeUserID]; dup {
			return StaticGrants{}, fmt.Errorf("%w: permission %q is granted twice to %q", ErrInvalidGrant, g.Permission, g.GranteeUserID)
		}
		byGrantee[g.GranteeUserID] = g
	}
	return s, nil
}

// Verify returns the grant of an account, or ErrPermissionNotGranted.
func (s StaticGrants) Verify(permission Permission, granteeUserID string) (Grant, error) {
	if granteeUserID == "" {
		return Grant{}, ErrPermissionNotGranted
	}
	byGrantee, ok := s.byPermission[permission]
	if !ok {
		return Grant{}, ErrPermissionNotGranted
	}
	g, ok := byGrantee[granteeUserID]
	if !ok {
		return Grant{}, ErrPermissionNotGranted
	}
	return g, nil
}
