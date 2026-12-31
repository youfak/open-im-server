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

// Package webhookupgrade reports, before any service starts, what an upgrade
// to this build changes for the BeforeMsgModify webhook callback.
//
// Maintainer decision DEC-39 (2026-12-31) forbids the callback from rewriting
// message identity, sender or recipient identity, conversation ownership,
// server acceptance time, sequence, auto-delete policy, crypto protocol or
// envelope, device authorization and security context, and requires an
// upgrade check and a migration note for deployments that relied on rewriting
// a message id.
//
// The check performs no I/O and reads the configuration only. It never
// blocks a start: DEC-39 requires detection and a migration note, not a new
// start-up gate, so every finding is a warning or an info.
package webhookupgrade

import (
	"bytes"
	"reflect"
	"sort"
	"strings"

	"github.com/openimsdk/open-im-server/v3/internal/internalrpc"
	cbapi "github.com/openimsdk/open-im-server/v3/pkg/callbackstruct"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/spf13/viper"
)

// Codes of the findings this package reports. They are stable and safe to
// match on.
const (
	// CodeBeforeMsgModifyEnabled marks an enabled callback whose field
	// whitelist changed with DEC-39.
	CodeBeforeMsgModifyEnabled = "before_msg_modify_enabled"
	// CodeBeforeMsgModifyDisabled marks a disabled callback, which the
	// whitelist does not affect.
	CodeBeforeMsgModifyDisabled = "before_msg_modify_disabled"
	// CodeWebhooksDocumentAbsent marks a configuration directory without a
	// webhooks document.
	CodeWebhooksDocumentAbsent = "webhooks_document_absent"
	// CodeWebhooksDocumentUnreadable marks a webhooks document this build
	// cannot parse.
	CodeWebhooksDocumentUnreadable = "webhooks_document_unreadable"
)

// allowedFieldNames is the whitelist of BeforeMsgModify response fields a
// webhook may rewrite (DEC-39). It is keyed by the Go field name of
// CallbackMsgModifyCommandResp and mirrors the whitelist the send path
// enforces; internal/rpc/msg keeps the two in sync with a test.
//
// SendTime is on the policy whitelist but the current response struct has no
// such field, so it is not reported as a rewritable response field.
var allowedFieldNames = map[string]struct{}{
	"Content":         {},
	"Ex":              {},
	"AttachedInfo":    {},
	"OfflinePushInfo": {},
	"AtUserIDList":    {},
	"SendTime":        {},
}

// AllowedFieldNames returns the sorted Go field names of the whitelist.
func AllowedFieldNames() []string {
	names := make([]string, 0, len(allowedFieldNames))
	for name := range allowedFieldNames {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// responseFields returns the exported, directly declared fields of the
// callback modification response. The embedded CommonCallbackResp is the
// protocol response envelope, not a message modification field, and is
// skipped, exactly as the send path skips it.
func responseFields() []reflect.StructField {
	t := reflect.TypeOf(cbapi.CallbackMsgModifyCommandResp{})
	fields := make([]reflect.StructField, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.Anonymous || sf.PkgPath != "" {
			continue
		}
		fields = append(fields, sf)
	}
	return fields
}

// jsonFieldName returns the JSON name a field is reported under. It follows
// the same rule as the send path, so the names here are the names the redacted
// audit entry carries.
func jsonFieldName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if tag == "" {
		return f.Name
	}
	name := strings.Split(tag, ",")[0]
	if name == "" || name == "-" {
		return f.Name
	}
	return name
}

// AllowedResponseFieldNames returns the sorted JSON names of the whitelisted
// fields that exist on the current response struct.
func AllowedResponseFieldNames() []string {
	var names []string
	for _, sf := range responseFields() {
		if _, ok := allowedFieldNames[sf.Name]; ok {
			names = append(names, jsonFieldName(sf))
		}
	}
	sort.Strings(names)
	return names
}

// ProtectedFieldNames returns the sorted JSON names of every response field
// the whitelist does not allow. A field upstream adds later is protected by
// default and therefore appears here without any change to this package.
func ProtectedFieldNames() []string {
	var names []string
	for _, sf := range responseFields() {
		if _, ok := allowedFieldNames[sf.Name]; ok {
			continue
		}
		names = append(names, jsonFieldName(sf))
	}
	sort.Strings(names)
	return names
}

// Diagnose reports what an upgrade to this build changes for the webhook
// configuration. It performs no I/O and reads the configuration only.
func Diagnose(webhooks config.Webhooks) []internalrpc.Finding {
	if !webhooks.BeforeMsgModify.Enable {
		return []internalrpc.Finding{{
			Severity: internalrpc.SeverityInfo,
			Code:     CodeBeforeMsgModifyDisabled,
			Detail:   "beforeMsgModify is disabled, so the DEC-39 field whitelist changes nothing for this deployment",
		}}
	}
	return []internalrpc.Finding{{
		Severity: internalrpc.SeverityWarning,
		Code:     CodeBeforeMsgModifyEnabled,
		Detail: "beforeMsgModify is enabled: since DEC-39 the callback may only rewrite " +
			strings.Join(AllowedResponseFieldNames(), ", ") +
			"; a response that also sets " + strings.Join(ProtectedFieldNames(), ", ") +
			" is discarded as a whole, the message keeps its original values and only a redacted audit entry (rejected field names, no values) is logged, so a deployment that relied on rewriting a message id no longer gets its value applied",
	}}
}

// DiagnoseDocument reports the findings of Diagnose for one webhooks
// document.
func DiagnoseDocument(data []byte) ([]internalrpc.Finding, error) {
	v := viper.New()
	v.SetConfigType(config.StructTagName)
	if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	var webhooks config.Webhooks
	if err := v.Unmarshal(&webhooks, config.ApplyDecoderConfig); err != nil {
		return nil, err
	}
	return Diagnose(webhooks), nil
}
