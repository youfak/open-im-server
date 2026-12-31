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

package webhookupgrade

import (
	"reflect"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/internalrpc"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

func TestAllowedFieldNamesAreTheDEC39Whitelist(t *testing.T) {
	want := []string{"AtUserIDList", "AttachedInfo", "Content", "Ex", "OfflinePushInfo", "SendTime"}
	if got := AllowedFieldNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowedFieldNames() = %v, want %v", got, want)
	}
}

func TestAllowedResponseFieldNamesOnlyReportExistingFields(t *testing.T) {
	// SendTime is on the policy whitelist but the response struct has no such
	// field, so it must not be reported as a rewritable response field.
	want := []string{"atUserIDList", "attachedInfo", "content", "ex", "offlinePushInfo"}
	if got := AllowedResponseFieldNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowedResponseFieldNames() = %v, want %v", got, want)
	}
}

func TestProtectedFieldNamesCoverEveryIdentityAndRoutingField(t *testing.T) {
	want := []string{
		"clientMsgID", "contentType", "groupID", "msgDataList", "msgFrom",
		"options", "recvID", "senderFaceURL", "senderNickname",
		"senderPlatformID", "serverMsgID", "sessionType", "status",
	}
	if got := ProtectedFieldNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ProtectedFieldNames() = %v, want %v", got, want)
	}
}

func TestProtectedFieldNamesExcludeTheWhitelist(t *testing.T) {
	allowed := AllowedResponseFieldNames()
	for _, name := range ProtectedFieldNames() {
		for _, a := range allowed {
			if name == a {
				t.Fatalf("field %q is both allowed and protected", name)
			}
		}
	}
}

func TestDiagnoseReportsADisabledCallbackAsInfo(t *testing.T) {
	findings := Diagnose(config.Webhooks{})
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want exactly one", findings)
	}
	if findings[0].Severity != internalrpc.SeverityInfo || findings[0].Code != CodeBeforeMsgModifyDisabled {
		t.Fatalf("finding = %+v, want info %s", findings[0], CodeBeforeMsgModifyDisabled)
	}
	if internalrpc.HasBlocking(findings) {
		t.Fatalf("findings = %v, want no blocking finding", findings)
	}
}

func TestDiagnoseReportsAnEnabledCallbackAsWarning(t *testing.T) {
	var webhooks config.Webhooks
	webhooks.BeforeMsgModify.Enable = true
	findings := Diagnose(webhooks)
	if len(findings) != 1 {
		t.Fatalf("findings = %v, want exactly one", findings)
	}
	if findings[0].Severity != internalrpc.SeverityWarning || findings[0].Code != CodeBeforeMsgModifyEnabled {
		t.Fatalf("finding = %+v, want warning %s", findings[0], CodeBeforeMsgModifyEnabled)
	}
	// DEC-39 requires detection, not a new start-up gate.
	if internalrpc.HasBlocking(findings) {
		t.Fatalf("findings = %v, want no blocking finding", findings)
	}
	for _, want := range []string{"clientMsgID", "serverMsgID", "content", "discarded as a whole", "redacted audit entry"} {
		if !strings.Contains(findings[0].Detail, want) {
			t.Fatalf("detail = %q, want it to mention %q", findings[0].Detail, want)
		}
	}
}

func TestDiagnoseDocumentReadsTheEnableFlag(t *testing.T) {
	const enabled = "url: http://127.0.0.1:10006/callbackExample\nbeforeMsgModify:\n  enable: true\n  timeout: 5\n  failedContinue: true\n"
	findings, err := DiagnoseDocument([]byte(enabled))
	if err != nil {
		t.Fatalf("DiagnoseDocument returned %v", err)
	}
	if len(findings) != 1 || findings[0].Code != CodeBeforeMsgModifyEnabled {
		t.Fatalf("findings = %v, want %s", findings, CodeBeforeMsgModifyEnabled)
	}

	const disabled = "beforeMsgModify:\n  enable: false\n"
	findings, err = DiagnoseDocument([]byte(disabled))
	if err != nil {
		t.Fatalf("DiagnoseDocument returned %v", err)
	}
	if len(findings) != 1 || findings[0].Code != CodeBeforeMsgModifyDisabled {
		t.Fatalf("findings = %v, want %s", findings, CodeBeforeMsgModifyDisabled)
	}
}

func TestDiagnoseDocumentRejectsAnUnparsableDocument(t *testing.T) {
	if _, err := DiagnoseDocument([]byte("beforeMsgModify: [unclosed\n")); err == nil {
		t.Fatal("DiagnoseDocument returned no error for an unparsable document")
	}
}
