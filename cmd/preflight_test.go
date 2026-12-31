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

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

func writeShareConfig(t *testing.T, document string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, config.ShareFileName), []byte(document), 0o600); err != nil {
		t.Fatalf("write share config returned %v", err)
	}
	return dir
}

const preflightLegacyDocument = `secret: openIM123
`

const preflightIncompleteDocument = `secret: A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6
internalRpc:
  enabled: true
  self: node-a
  credentials:
    - id: node-a
      secret: Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4
      allowMethods:
        - /openim.msggateway.msgGateway/GetUsersOnlineStatus
`

const preflightCompleteDocument = `secret: A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6
internalRpc:
  enabled: true
  self: node-a
  credentials:
    - id: node-a
      secret: Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4
      allowMethods:
        - /openim.msggateway.msgGateway/GetUsersOnlineStatus
  allowSourceCIDRs:
    - 192.0.2.0/24
  rateLimitPerSecond: 100
  rateLimitBurst: 10
  invokeTimeoutMs: 5000
`

func TestPreflightReportsALegacyConfiguration(t *testing.T) {
	var out bytes.Buffer
	if code := preflight(writeShareConfig(t, preflightLegacyDocument), &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	for _, want := range []string{"entry_disabled", "share_secret_weak", "internal_rpc_section_absent"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %s", out.String(), want)
		}
	}
}

func TestPreflightFailsOnAnUnusableEnabledEntry(t *testing.T) {
	var out bytes.Buffer
	if code := preflight(writeShareConfig(t, preflightIncompleteDocument), &out); code != 1 {
		t.Fatalf("exit code = %d, want 1; output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "entry_enabled_but_unusable") {
		t.Fatalf("output = %q, want entry_enabled_but_unusable", out.String())
	}
}

func TestPreflightReportsACompleteEnabledEntry(t *testing.T) {
	var out bytes.Buffer
	if code := preflight(writeShareConfig(t, preflightCompleteDocument), &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "entry_enabled_without_anti_replay") {
		t.Fatalf("output = %q, want entry_enabled_without_anti_replay", out.String())
	}
}

func TestPreflightFailsOnAMissingConfiguration(t *testing.T) {
	var out bytes.Buffer
	if code := preflight(t.TempDir(), &out); code != 1 {
		t.Fatalf("exit code = %d, want 1; output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "preflight: read") {
		t.Fatalf("output = %q, want a read failure", out.String())
	}
}

func writeWebhooksConfig(t *testing.T, dir, document string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, config.WebhooksConfigFileName), []byte(document), 0o600); err != nil {
		t.Fatalf("write webhooks config returned %v", err)
	}
}

func TestPreflightReportsAnAbsentWebhooksDocument(t *testing.T) {
	var out bytes.Buffer
	if code := preflight(writeShareConfig(t, preflightLegacyDocument), &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "webhooks_document_absent") {
		t.Fatalf("output = %q, want webhooks_document_absent", out.String())
	}
}

func TestPreflightReportsAnEnabledBeforeMsgModifyCallback(t *testing.T) {
	dir := writeShareConfig(t, preflightLegacyDocument)
	writeWebhooksConfig(t, dir, "beforeMsgModify:\n  enable: true\n  timeout: 5\n  failedContinue: true\n")
	var out bytes.Buffer
	if code := preflight(dir, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	for _, want := range []string{"before_msg_modify_enabled", "clientMsgID", "serverMsgID"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %s", out.String(), want)
		}
	}
}

func TestPreflightReportsADisabledBeforeMsgModifyCallback(t *testing.T) {
	dir := writeShareConfig(t, preflightLegacyDocument)
	writeWebhooksConfig(t, dir, "beforeMsgModify:\n  enable: false\n")
	var out bytes.Buffer
	if code := preflight(dir, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	if !strings.Contains(out.String(), "before_msg_modify_disabled") {
		t.Fatalf("output = %q, want before_msg_modify_disabled", out.String())
	}
}

func TestPreflightReportsAnUnparsableWebhooksDocument(t *testing.T) {
	dir := writeShareConfig(t, preflightLegacyDocument)
	writeWebhooksConfig(t, dir, "beforeMsgModify: [unclosed\n")
	var out bytes.Buffer
	if code := preflight(dir, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0; output %q", code, out.String())
	}
	for _, want := range []string{"preflight: parse " + config.WebhooksConfigFileName, "webhooks_document_unreadable"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %s", out.String(), want)
		}
	}
}
