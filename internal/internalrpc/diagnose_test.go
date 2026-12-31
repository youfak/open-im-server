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
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

func findingCodes(findings []Finding) []string {
	codes := make([]string, 0, len(findings))
	for _, f := range findings {
		codes = append(codes, f.Code)
	}
	return codes
}

func hasCode(findings []Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestDiagnoseReportsADisabledEntryAndAWeakShareSecret(t *testing.T) {
	findings := Diagnose(config.Share{Secret: "openIM123"})
	if !hasCode(findings, "entry_disabled") {
		t.Fatalf("codes = %v, want entry_disabled", findingCodes(findings))
	}
	if !hasCode(findings, "share_secret_weak") {
		t.Fatalf("codes = %v, want share_secret_weak", findingCodes(findings))
	}
	if HasBlocking(findings) {
		t.Fatal("a disabled entry is reported as blocking")
	}
}

func TestDiagnoseReportsAnUnusableEnabledEntryAsBlocking(t *testing.T) {
	share := testShare(testCredential("node-a", testSecretA, testMethodA))
	share.InternalRPC.RateLimitBurst = 0
	findings := Diagnose(share)
	if !HasBlocking(findings) {
		t.Fatalf("codes = %v, want a blocking finding", findingCodes(findings))
	}
	if !hasCode(findings, "entry_enabled_but_unusable") {
		t.Fatalf("codes = %v, want entry_enabled_but_unusable", findingCodes(findings))
	}
	if hasCode(findings, "entry_enabled_without_anti_replay") {
		t.Fatal("an unusable entry is also reported as usable")
	}
}

func TestDiagnoseReportsAnEnabledEntryWithoutAntiReplay(t *testing.T) {
	findings := Diagnose(testShare(testCredential("node-a", testSecretA, testMethodA)))
	if !hasCode(findings, "entry_enabled_without_anti_replay") {
		t.Fatalf("codes = %v, want entry_enabled_without_anti_replay", findingCodes(findings))
	}
	if HasBlocking(findings) {
		t.Fatal("a complete configuration is reported as blocking")
	}
	if hasCode(findings, "share_secret_weak") {
		t.Fatal("a strong share secret is reported as weak")
	}
}

func TestDiagnoseDocumentReportsAnAbsentSection(t *testing.T) {
	findings, err := DiagnoseDocument([]byte("secret: openIM123\n"))
	if err != nil {
		t.Fatalf("DiagnoseDocument returned %v, want no error", err)
	}
	for _, code := range []string{"entry_disabled", "share_secret_weak", "internal_rpc_section_absent"} {
		if !hasCode(findings, code) {
			t.Fatalf("codes = %v, want %s", findingCodes(findings), code)
		}
	}
}

func TestDiagnoseDocumentAcceptsADeclaredSection(t *testing.T) {
	findings, err := DiagnoseDocument([]byte("secret: A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6\ninternalRpc:\n  enabled: false\n"))
	if err != nil {
		t.Fatalf("DiagnoseDocument returned %v, want no error", err)
	}
	if hasCode(findings, "internal_rpc_section_absent") {
		t.Fatal("a declared section is reported as absent")
	}
	if hasCode(findings, "share_secret_weak") {
		t.Fatal("a strong share secret is reported as weak")
	}
	if !hasCode(findings, "entry_disabled") {
		t.Fatalf("codes = %v, want entry_disabled", findingCodes(findings))
	}
}

func TestDiagnoseDocumentRejectsAnUnparsableDocument(t *testing.T) {
	if _, err := DiagnoseDocument([]byte("secret: [\n")); err == nil {
		t.Fatal("DiagnoseDocument accepted an unparsable document")
	}
}

func TestReportRendersEveryFinding(t *testing.T) {
	out := Report([]Finding{
		{Severity: SeverityBlocking, Code: "a", Detail: "first"},
		{Severity: SeverityInfo, Code: "b", Detail: "second"},
	})
	if !strings.Contains(out, "[blocking] a: first") {
		t.Fatalf("report = %q, want the blocking line", out)
	}
	if !strings.Contains(out, "[info] b: second") {
		t.Fatalf("report = %q, want the info line", out)
	}
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("report = %q, want one line per finding", out)
	}
}
