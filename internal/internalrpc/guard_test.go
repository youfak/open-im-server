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

package internalrpc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

const (
	testSecretA = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
	testSecretB = "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"
	testMethodA = "/openim.msggateway.msgGateway/GetUsersOnlineStatus"
	testMethodB = "/openim.msggateway.msgGateway/SuperGroupOnlineBatchPushOneMsg"
)

func testShare(creds ...config.InternalRPCCredential) config.Share {
	share := config.Share{Secret: "share-secret-is-not-a-credential"}
	share.InternalRPC = config.InternalRPC{
		Enabled:            true,
		Self:               "node-a",
		Credentials:        creds,
		AllowSourceCIDRs:   []string{"192.0.2.0/24", "2001:db8::/32"},
		RateLimitPerSecond: 100,
		RateLimitBurst:     10,
		InvokeTimeoutMs:    5000,
	}
	return share
}

func testCredential(id, secret string, methods ...string) config.InternalRPCCredential {
	return config.InternalRPCCredential{ID: id, Secret: secret, AllowMethods: methods}
}

func TestNewDisabledEntryRefusesEverything(t *testing.T) {
	guard, err := New(config.Share{})
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if guard.Enabled() {
		t.Fatal("guard is enabled for a zero configuration")
	}
	if _, err := guard.OutgoingSecret(); !errors.Is(err, ErrDisabled) {
		t.Fatalf("OutgoingSecret error = %v, want ErrDisabled", err)
	}
	if _, err := guard.Authenticate(testSecretA, testMethodA); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Authenticate error = %v, want ErrDisabled", err)
	}
	if err := guard.CheckSource("192.0.2.1:1234"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("CheckSource error = %v, want ErrDisabled", err)
	}
	if err := guard.Allow("node-a"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Allow error = %v, want ErrDisabled", err)
	}
	if got := guard.InvokeTimeout(); got != 0 {
		t.Fatalf("InvokeTimeout = %v, want 0", got)
	}
}

func TestNewRejectsUnusableConfiguration(t *testing.T) {
	withSelf := func(self string) config.Share {
		share := testShare(testCredential("node-a", testSecretA, testMethodA))
		share.InternalRPC.Self = self
		return share
	}
	cases := []struct {
		name  string
		share config.Share
	}{
		{"no credential", testShare()},
		{"empty id", testShare(testCredential("", testSecretA, testMethodA))},
		{"duplicate id", testShare(
			testCredential("node-a", testSecretA, testMethodA),
			testCredential("node-a", testSecretB, testMethodB),
		)},
		{"short secret", testShare(testCredential("node-a", strings.Repeat("a", MinSecretLength-1), testMethodA))},
		{"well known secret repeated", testShare(testCredential("node-a", strings.Repeat("openim123", 4), testMethodA))},
		{"one repeated character", testShare(testCredential("node-a", strings.Repeat("a", 40), testMethodA))},
		{"reuses share secret", testShare(testCredential("node-a", "share-secret-is-not-a-credential", testMethodA))},
		{"two credentials share one secret", testShare(
			testCredential("node-a", testSecretA, testMethodA),
			testCredential("node-b", testSecretA, testMethodB),
		)},
		{"empty allowlist", testShare(testCredential("node-a", testSecretA))},
		{"wildcard method", testShare(testCredential("node-a", testSecretA, "/openim.msggateway.msgGateway/*"))},
		{"method without leading slash", testShare(testCredential("node-a", testSecretA, "openim.msggateway.msgGateway/GetUsersOnlineStatus"))},
		{"method with an extra segment", testShare(testCredential("node-a", testSecretA, "/openim/msggateway/GetUsersOnlineStatus"))},
		{"method with whitespace", testShare(testCredential("node-a", testSecretA, "/openim.msggateway.msgGateway/Get UsersOnlineStatus"))},
		{"empty method", testShare(testCredential("node-a", testSecretA, ""))},
		{"forbidden method", testShare(testCredential("node-a", testSecretA, "/openim.msg.msg/RevokeMsg"))},
		{"empty self", withSelf("")},
		{"self is not a credential", withSelf("node-b")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			guard, err := New(tc.share)
			if err == nil {
				t.Fatalf("New accepted an unusable configuration, guard enabled=%v", guard.Enabled())
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
			if guard != nil {
				t.Fatal("New returned a guard together with an error")
			}
		})
	}
}

func TestAuthenticateResolvesCredentialAndMethod(t *testing.T) {
	guard, err := New(testShare(
		testCredential("node-a", testSecretA, testMethodA),
		testCredential("node-b", testSecretB, testMethodB),
	))
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if !guard.Enabled() {
		t.Fatal("guard is not enabled for a valid configuration")
	}
	secret, err := guard.OutgoingSecret()
	if err != nil {
		t.Fatalf("OutgoingSecret returned %v, want no error", err)
	}
	if secret != testSecretA {
		t.Fatal("OutgoingSecret did not return the self credential secret")
	}

	cred, err := guard.Authenticate(testSecretA, testMethodA)
	if err != nil {
		t.Fatalf("Authenticate(self, own method) = %v, want no error", err)
	}
	if cred.ID != "node-a" {
		t.Fatalf("credential = %q, want node-a", cred.ID)
	}
	cred, err = guard.Authenticate(testSecretB, testMethodB)
	if err != nil {
		t.Fatalf("Authenticate(peer, peer method) = %v, want no error", err)
	}
	if cred.ID != "node-b" {
		t.Fatalf("credential = %q, want node-b", cred.ID)
	}

	if _, err := guard.Authenticate(testSecretA, testMethodB); !errors.Is(err, ErrMethodNotAllowed) {
		t.Fatalf("Authenticate(self, peer method) = %v, want ErrMethodNotAllowed", err)
	}
	if _, err := guard.Authenticate(testSecretA, "/openim.msg.msg/RevokeMsg"); !errors.Is(err, ErrMethodNotAllowed) {
		t.Fatalf("Authenticate(forbidden method) = %v, want ErrMethodNotAllowed", err)
	}
	if _, err := guard.Authenticate(testSecretA, ""); !errors.Is(err, ErrMethodNotAllowed) {
		t.Fatalf("Authenticate(empty method) = %v, want ErrMethodNotAllowed", err)
	}
	if _, err := guard.Authenticate("another-secret-that-is-long-enough", testMethodA); !errors.Is(err, ErrUnknownCredential) {
		t.Fatalf("Authenticate(unknown secret) = %v, want ErrUnknownCredential", err)
	}
	if _, err := guard.Authenticate("", testMethodA); !errors.Is(err, ErrUnknownCredential) {
		t.Fatalf("Authenticate(empty secret) = %v, want ErrUnknownCredential", err)
	}
}

func TestCredentialAssertionFlags(t *testing.T) {
	guard, err := New(testShare(config.InternalRPCCredential{
		ID:                  "node-a",
		Secret:              testSecretA,
		AllowMethods:        []string{testMethodA},
		AllowAssertOpUserID: true,
	}))
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	cred, err := guard.Authenticate(testSecretA, testMethodA)
	if err != nil {
		t.Fatalf("Authenticate returned %v, want no error", err)
	}
	if !cred.AllowAssertOpUserID {
		t.Fatal("AllowAssertOpUserID = false, want true")
	}
	if cred.AllowAssertAdmin {
		t.Fatal("AllowAssertAdmin = true, want false unless it is configured")
	}
	if !cred.AllowsMethod(testMethodA) {
		t.Fatal("credential does not allow its own method")
	}
	if cred.AllowsMethod(testMethodB) {
		t.Fatal("credential allows a method outside its allowlist")
	}
	var missing *Credential
	if missing.AllowsMethod(testMethodA) {
		t.Fatal("a nil credential allows a method")
	}
}

func TestForbiddenMethodsCannotBeReached(t *testing.T) {
	forbidden := []string{
		"/openim.msg.msg/SetUserConversationsMinSeq",
		"/openim.msg.msg/SetUserConversationsMinSeqs",
		"/openim.conversation.conversation/SetUserConversationMaxSeq",
		"/openim.conversation.conversation/SetUserConversationMinSeq",
		"/openim.conversation.conversation/SetConversationMaxSeq",
		"/openim.conversation.conversation/SetConversationMinSeq",
		"/openim.conversation.conversation/SetConversation",
		"/openim.conversation.conversation/UpdateConversation",
		"/openim.conversation.conversation/ClearUserConversationMsg",
		"/openim.msg.msg/ClearConversationsMsg",
		"/openim.msg.msg/DestructMsgs",
		"/openim.msg.msg/DeleteMsgs",
		"/openim.msg.msg/DeleteMsgPhysical",
		"/openim.msg.msg/DeleteMsgPhysicalBySeq",
		"/openim.msg.msg/RevokeMsg",
		"/openim.config.config/SetConfig",
		"/openim.config.config/ResetConfig",
		"/openim.config.config/Restart",
		"/openim.auth.auth/GetAdminToken",
		"/openim.auth.auth/ParseToken",
	}
	for _, method := range forbidden {
		if !IsForbiddenMethod(method) {
			t.Errorf("IsForbiddenMethod(%q) = false, want true", method)
		}
	}
	allowed := []string{
		testMethodA,
		testMethodB,
		"/openim.msggateway.msgGateway/KickUserOffline",
		"/openim.msggateway.msgGateway/MultiTerminalLoginCheck",
		"/openim.conversation.conversation/SetConversations",
	}
	for _, method := range allowed {
		if IsForbiddenMethod(method) {
			t.Errorf("IsForbiddenMethod(%q) = true, want false", method)
		}
	}
}

func TestIsWeakSecret(t *testing.T) {
	weak := []string{
		"",
		"openim123",
		"OPENIM123",
		" openim123 ",
		strings.Repeat("openim123", 4),
		strings.Repeat("changeme", 4),
		strings.Repeat("x", 40),
	}
	for _, secret := range weak {
		if !isWeakSecret(secret) {
			t.Errorf("isWeakSecret(%q) = false, want true", secret)
		}
	}
	for _, secret := range []string{testSecretA, testSecretB} {
		if isWeakSecret(secret) {
			t.Errorf("isWeakSecret(%q) = true, want false", secret)
		}
	}
}

func TestNewRejectsAnUnrestrictedSourceAllowlist(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
	}{
		{"no entry", nil},
		{"empty entry", []string{""}},
		{"blank entry", []string{"   "}},
		{"not an address", []string{"peer.internal"}},
		{"catch-all ipv4", []string{"0.0.0.0/0"}},
		{"catch-all ipv6", []string{"::/0"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			share := testShare(testCredential("node-a", testSecretA, testMethodA))
			share.InternalRPC.AllowSourceCIDRs = tc.entries
			guard, err := New(share)
			if err == nil {
				t.Fatalf("New accepted the source allowlist %v, guard enabled=%v", tc.entries, guard.Enabled())
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
			if guard != nil {
				t.Fatal("New returned a guard together with an error")
			}
		})
	}
}

func TestNewRejectsAnUnusableRateLimitOrTimeout(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.InternalRPC)
	}{
		{"no rate", func(c *config.InternalRPC) { c.RateLimitPerSecond = 0 }},
		{"negative rate", func(c *config.InternalRPC) { c.RateLimitPerSecond = -1 }},
		{"rate above the bound", func(c *config.InternalRPC) { c.RateLimitPerSecond = MaxRateLimitPerSecond + 1 }},
		{"no burst", func(c *config.InternalRPC) { c.RateLimitBurst = 0 }},
		{"burst above the bound", func(c *config.InternalRPC) { c.RateLimitBurst = MaxRateLimitBurst + 1 }},
		{"no timeout", func(c *config.InternalRPC) { c.InvokeTimeoutMs = 0 }},
		{"timeout above the caller bound", func(c *config.InternalRPC) { c.InvokeTimeoutMs = MaxInvokeTimeoutMs + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			share := testShare(testCredential("node-a", testSecretA, testMethodA))
			tc.mutate(&share.InternalRPC)
			guard, err := New(share)
			if err == nil {
				t.Fatalf("New accepted the configuration, guard enabled=%v", guard.Enabled())
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestCheckSource(t *testing.T) {
	guard, err := New(testShare(testCredential("node-a", testSecretA, testMethodA)))
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	for _, addr := range []string{"192.0.2.1:1234", "192.0.2.1", "192.0.2.255:80", "2001:db8::1", "[2001:db8::1]:443"} {
		if err := guard.CheckSource(addr); err != nil {
			t.Errorf("CheckSource(%q) = %v, want no error", addr, err)
		}
	}
	for _, addr := range []string{"198.51.100.1:1234", "203.0.113.7", "peer.internal:443", "", "192.0.2.1%eth0"} {
		if err := guard.CheckSource(addr); !errors.Is(err, ErrSourceNotAllowed) {
			t.Errorf("CheckSource(%q) = %v, want ErrSourceNotAllowed", addr, err)
		}
	}
}

func TestAllowConsumesTheCredentialBudget(t *testing.T) {
	share := testShare(testCredential("node-a", testSecretA, testMethodA))
	share.InternalRPC.RateLimitPerSecond = 1
	share.InternalRPC.RateLimitBurst = 2
	guard, err := New(share)
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	base := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	now := base
	guard.now = func() time.Time { return now }

	if err := guard.Allow("node-a"); err != nil {
		t.Fatalf("first Allow = %v, want no error", err)
	}
	if err := guard.Allow("node-a"); err != nil {
		t.Fatalf("second Allow = %v, want no error", err)
	}
	if err := guard.Allow("node-a"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third Allow = %v, want ErrRateLimited", err)
	}

	// One second later exactly one call is refilled.
	now = base.Add(time.Second)
	if err := guard.Allow("node-a"); err != nil {
		t.Fatalf("Allow after one second = %v, want no error", err)
	}
	if err := guard.Allow("node-a"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second Allow after one second = %v, want ErrRateLimited", err)
	}

	// The refill is capped at the burst.
	now = base.Add(time.Hour)
	for i := 0; i < 2; i++ {
		if err := guard.Allow("node-a"); err != nil {
			t.Fatalf("Allow %d after an hour = %v, want no error", i, err)
		}
	}
	if err := guard.Allow("node-a"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("Allow beyond the burst = %v, want ErrRateLimited", err)
	}

	if err := guard.Allow("node-b"); !errors.Is(err, ErrUnknownCredential) {
		t.Fatalf("Allow(unknown credential) = %v, want ErrUnknownCredential", err)
	}
}

func TestInvokeTimeout(t *testing.T) {
	guard, err := New(testShare(testCredential("node-a", testSecretA, testMethodA)))
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if got := guard.InvokeTimeout(); got != 5*time.Second {
		t.Fatalf("InvokeTimeout = %v, want 5s", got)
	}
}

// TestNewFromYAMLConfiguration pins the configuration keys an operator writes,
// so a renamed yaml tag cannot silently drop a required condition.
func TestNewFromYAMLConfiguration(t *testing.T) {
	const document = `
secret: share-secret-is-not-a-credential
internalRpc:
  enabled: true
  self: node-a
  credentials:
    - id: node-a
      secret: A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6
      allowMethods:
        - /openim.msggateway.msgGateway/GetUsersOnlineStatus
  allowSourceCIDRs:
    - 192.0.2.0/24
  rateLimitPerSecond: 100
  rateLimitBurst: 10
  invokeTimeoutMs: 5000
`
	var share config.Share
	if err := yaml.Unmarshal([]byte(document), &share); err != nil {
		t.Fatalf("unmarshal returned %v", err)
	}
	guard, err := New(share)
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if !guard.Enabled() {
		t.Fatal("guard is not enabled for a complete configuration")
	}
	if err := guard.CheckSource("192.0.2.7:9000"); err != nil {
		t.Fatalf("CheckSource = %v, want no error", err)
	}
	if err := guard.Allow("node-a"); err != nil {
		t.Fatalf("Allow = %v, want no error", err)
	}
	if got := guard.InvokeTimeout(); got != 5*time.Second {
		t.Fatalf("InvokeTimeout = %v, want 5s", got)
	}

	// A deployment that does not configure the entry keeps it disabled.
	var disabled config.Share
	if err := yaml.Unmarshal([]byte("secret: share-secret-is-not-a-credential\ninternalRpc:\n  enabled: false\n"), &disabled); err != nil {
		t.Fatalf("unmarshal returned %v", err)
	}
	off, err := New(disabled)
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if off.Enabled() {
		t.Fatal("guard is enabled for a disabled entry")
	}
}

// TestNewFromViperConfiguration decodes the same document through the loader
// the standalone process actually uses (viper with config.ApplyDecoderConfig),
// so a key that only the yaml decoder understands cannot pass unnoticed.
func TestNewFromViperConfiguration(t *testing.T) {
	const document = `
secret: share-secret-is-not-a-credential
internalRpc:
  enabled: true
  self: node-a
  credentials:
    - id: node-a
      secret: A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6
      allowMethods:
        - /openim.msggateway.msgGateway/GetUsersOnlineStatus
  allowSourceCIDRs:
    - 192.0.2.0/24
  rateLimitPerSecond: 100
  rateLimitBurst: 10
  invokeTimeoutMs: 5000
`
	v := viper.New()
	v.SetConfigType(config.StructTagName)
	if err := v.ReadConfig(bytes.NewReader([]byte(document))); err != nil {
		t.Fatalf("read config returned %v", err)
	}
	var share config.Share
	if err := v.Unmarshal(&share, config.ApplyDecoderConfig); err != nil {
		t.Fatalf("unmarshal returned %v", err)
	}
	guard, err := New(share)
	if err != nil {
		t.Fatalf("New returned %v, want no error", err)
	}
	if !guard.Enabled() {
		t.Fatal("guard is not enabled for a complete configuration")
	}
	if err := guard.CheckSource("192.0.2.7:9000"); err != nil {
		t.Fatalf("CheckSource = %v, want no error", err)
	}
	if err := guard.Allow("node-a"); err != nil {
		t.Fatalf("Allow = %v, want no error", err)
	}
	if got := guard.InvokeTimeout(); got != 5*time.Second {
		t.Fatalf("InvokeTimeout = %v, want 5s", got)
	}
}
