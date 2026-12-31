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

// Package internalrpc guards the standalone cross-instance RPC entry
// (POST /internal/api_invoke_rpc).
//
// The entry is reachable without a token because the published caller in
// github.com/openimsdk/tools sends only a shared secret. This package replaces
// that single shared secret with per-caller credentials, an explicit method
// allowlist per credential, and per-credential control over whether the caller
// may assert an operating user or administrator authority.
package internalrpc

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

// MinSecretLength is the shortest credential secret the entry accepts. The
// entry needs no token, so a short or guessable secret would make the whole
// authorization model bypassable.
const MinSecretLength = 32

// Errors returned by the guard.
var (
	ErrDisabled            = errors.New("internal rpc entry is disabled")
	ErrInvalidConfig       = errors.New("internal rpc configuration is invalid")
	ErrUnknownCredential   = errors.New("internal rpc credential is not accepted")
	ErrMethodNotAllowed    = errors.New("internal rpc method is not allowed for this credential")
	ErrAssertionNotAllowed = errors.New("internal rpc identity assertion is not allowed for this credential")
)

// forbiddenMethodSuffixes lists method names that can never be reached through
// the generic entry, whatever an operator allowlists. They either change a
// visibility watermark, delete or revoke messages, rewrite the configuration,
// or mint tokens, and their own entry-level authorization is not wired yet
// (KI-113 / KI-117 / KI-119 / KI-122). Allowing them here would turn this entry
// into the bypass the maintainer decision forbids. The list is deliberately
// not configurable.
var forbiddenMethodSuffixes = []string{
	"/SetUserConversationsMinSeq",
	"/SetUserConversationsMinSeqs",
	"/SetUserConversationMaxSeq",
	"/SetUserConversationMinSeq",
	"/SetConversationMaxSeq",
	"/SetConversationMinSeq",
	"/SetConversation",
	"/UpdateConversation",
	"/ClearUserConversationMsg",
	"/ClearConversationsMsg",
	"/DestructMsgs",
	"/DeleteMsgs",
	"/DeleteMsgPhysical",
	"/DeleteMsgPhysicalBySeq",
	"/RevokeMsg",
	"/SetConfig",
	"/ResetConfig",
	"/Restart",
	"/GetAdminToken",
	"/ParseToken",
}

// weakSecrets are values that must never be used as a credential. The check is
// case insensitive and also refuses a weak value repeated to reach the minimum
// length and a secret made of one repeated character. It is a denylist, not an
// entropy proof: a secret that passes this check can still be guessable.
var weakSecrets = map[string]struct{}{
	"openim123": {},
	"123456":    {},
	"secret":    {},
	"changeme":  {},
	"password":  {},
	"openim":    {},
	"admin":     {},
	"test":      {},
}

// Credential is one accepted caller identity.
type Credential struct {
	// ID identifies the caller in audit records.
	ID string
	// AllowAssertOpUserID allows the caller to assert the operating user.
	AllowAssertOpUserID bool
	// AllowAssertAdmin allows the caller to assert administrator authority.
	AllowAssertAdmin bool

	secret  string
	methods map[string]struct{}
}

// AllowsMethod reports whether the credential may invoke the full method name.
func (c *Credential) AllowsMethod(method string) bool {
	if c == nil {
		return false
	}
	_, ok := c.methods[method]
	return ok
}

// Guard decides whether a cross-instance call may run.
type Guard struct {
	enabled bool
	self    *Credential
	list    []*Credential
}

// New validates the configuration and builds the guard. A disabled entry
// yields a guard that refuses everything; a configuration that is enabled but
// unusable is an error, so a deployment cannot silently run with a weak or
// missing credential.
func New(share config.Share) (*Guard, error) {
	g := &Guard{}
	cfg := share.InternalRPC
	if !cfg.Enabled {
		return g, nil
	}
	if len(cfg.Credentials) == 0 {
		return nil, fmt.Errorf("%w: enabled but no credential is configured", ErrInvalidConfig)
	}
	seenIDs := make(map[string]struct{}, len(cfg.Credentials))
	seenSecrets := make(map[string]struct{}, len(cfg.Credentials))
	byID := make(map[string]*Credential, len(cfg.Credentials))
	for _, cc := range cfg.Credentials {
		id := strings.TrimSpace(cc.ID)
		if id == "" {
			return nil, fmt.Errorf("%w: a credential has no id", ErrInvalidConfig)
		}
		if _, dup := seenIDs[id]; dup {
			return nil, fmt.Errorf("%w: credential id %q is declared twice", ErrInvalidConfig, id)
		}
		seenIDs[id] = struct{}{}
		if len(cc.Secret) < MinSecretLength {
			return nil, fmt.Errorf("%w: credential %q secret must be at least %d characters", ErrInvalidConfig, id, MinSecretLength)
		}
		if isWeakSecret(cc.Secret) {
			return nil, fmt.Errorf("%w: credential %q uses a well known secret", ErrInvalidConfig, id)
		}
		if share.Secret != "" && cc.Secret == share.Secret {
			return nil, fmt.Errorf("%w: credential %q reuses share.secret; the entry needs its own secret", ErrInvalidConfig, id)
		}
		if _, dup := seenSecrets[cc.Secret]; dup {
			return nil, fmt.Errorf("%w: two credentials share one secret, so the caller cannot be identified", ErrInvalidConfig)
		}
		seenSecrets[cc.Secret] = struct{}{}
		if len(cc.AllowMethods) == 0 {
			return nil, fmt.Errorf("%w: credential %q has an empty method allowlist", ErrInvalidConfig, id)
		}
		methods := make(map[string]struct{}, len(cc.AllowMethods))
		for _, method := range cc.AllowMethods {
			if err := validateMethod(method); err != nil {
				return nil, fmt.Errorf("%w: credential %q: %v", ErrInvalidConfig, id, err)
			}
			if IsForbiddenMethod(method) {
				return nil, fmt.Errorf("%w: credential %q must not allow %q: its own entry authorization is not wired yet", ErrInvalidConfig, id, method)
			}
			methods[method] = struct{}{}
		}
		cred := &Credential{
			ID:                  id,
			AllowAssertOpUserID: cc.AllowAssertOpUserID,
			AllowAssertAdmin:    cc.AllowAssertAdmin,
			secret:              cc.Secret,
			methods:             methods,
		}
		g.list = append(g.list, cred)
		byID[id] = cred
	}
	self := strings.TrimSpace(cfg.Self)
	if self == "" {
		return nil, fmt.Errorf("%w: self must name the credential this instance presents", ErrInvalidConfig)
	}
	cred, ok := byID[self]
	if !ok {
		return nil, fmt.Errorf("%w: self %q is not a configured credential", ErrInvalidConfig, self)
	}
	g.self = cred
	g.enabled = true
	return g, nil
}

// Enabled reports whether the entry may be registered at all.
func (g *Guard) Enabled() bool {
	return g != nil && g.enabled
}

// OutgoingSecret returns the secret this instance presents to its peers.
func (g *Guard) OutgoingSecret() (string, error) {
	if !g.Enabled() {
		return "", ErrDisabled
	}
	return g.self.secret, nil
}

// Authenticate resolves the caller from the presented secret and checks the
// method allowlist. Every credential is compared, without an early exit, so
// the answer does not leak which credential was close.
func (g *Guard) Authenticate(secret, method string) (*Credential, error) {
	if !g.Enabled() {
		return nil, ErrDisabled
	}
	var matched *Credential
	for _, cred := range g.list {
		if subtle.ConstantTimeCompare([]byte(secret), []byte(cred.secret)) == 1 {
			matched = cred
		}
	}
	if matched == nil {
		return nil, ErrUnknownCredential
	}
	if IsForbiddenMethod(method) || !matched.AllowsMethod(method) {
		return nil, fmt.Errorf("%w: %s", ErrMethodNotAllowed, method)
	}
	return matched, nil
}

// IsForbiddenMethod reports whether a method can never be reached through the
// generic entry.
func IsForbiddenMethod(method string) bool {
	for _, suffix := range forbiddenMethodSuffixes {
		if strings.HasSuffix(method, suffix) {
			return true
		}
	}
	return false
}

func isWeakSecret(secret string) bool {
	normalized := strings.ToLower(strings.TrimSpace(secret))
	if normalized == "" {
		return true
	}
	if _, weak := weakSecrets[normalized]; weak {
		return true
	}
	// A weak value repeated to reach the minimum length is still that weak value.
	for weak := range weakSecrets {
		if len(normalized)%len(weak) != 0 {
			continue
		}
		if strings.Repeat(weak, len(normalized)/len(weak)) == normalized {
			return true
		}
	}
	// A secret made of one repeated character carries no entropy.
	if strings.Count(normalized, normalized[:1]) == len(normalized) {
		return true
	}
	return false
}

func validateMethod(method string) error {
	if method == "" {
		return errors.New("a method is empty")
	}
	if strings.TrimSpace(method) != method || strings.ContainsAny(method, " \t\r\n") {
		return fmt.Errorf("method %q contains whitespace", method)
	}
	if strings.Contains(method, "*") {
		return fmt.Errorf("method %q uses a wildcard; the allowlist must be explicit", method)
	}
	if !strings.HasPrefix(method, "/") || strings.Count(method, "/") != 2 {
		return fmt.Errorf("method %q must be a full name such as /package.Service/Method", method)
	}
	service, name, _ := strings.Cut(method[1:], "/")
	if service == "" || name == "" {
		return fmt.Errorf("method %q must name both a service and a method", method)
	}
	return nil
}
