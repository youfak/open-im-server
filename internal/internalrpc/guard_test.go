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
	"errors"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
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
		Enabled:     true,
		Self:        "node-a",
		Credentials: creds,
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
		"/openim.msg.msg/ClearUserConversationMsg",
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
