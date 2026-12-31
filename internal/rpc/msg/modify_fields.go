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
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"

	cbapi "github.com/openimsdk/open-im-server/v3/pkg/callbackstruct"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/utils/datautil"
)

// allowedMsgModifyFields is the explicit whitelist of fields a
// BeforeMsgModify webhook may rewrite (maintainer decision DEC-39, 2026-12-31).
//
// The whitelist is keyed by the Go field name of
// CallbackMsgModifyCommandResp and is the ONLY source of truth: every field
// not listed here is a protected field, including any field upstream adds in
// the future (fail closed). The webhook is never allowed to rewrite message
// identity, sender or recipient identity, conversation ownership, server
// acceptance time, sequence, auto-delete policy, crypto protocol or envelope,
// device authorization or security context.
//
// SendTime is on the policy whitelist as the sender-declared time. The
// current CallbackMsgModifyCommandResp has no SendTime field, so there is no
// code path that could apply it today; if upstream adds one, both the
// whitelist and applyAllowedMsgModify must be updated together. The
// authoritative server acceptance time is AcceptedTime, which is protected.
var allowedMsgModifyFields = map[string]struct{}{
	"Content":         {},
	"Ex":              {},
	"AttachedInfo":    {},
	"OfflinePushInfo": {},
	"AtUserIDList":    {},
	"SendTime":        {},
}

// msgModifyAuditRecord is the redacted audit record emitted when a
// BeforeMsgModify webhook response touches a protected field.
//
// It contains only the rejected field names (never their values), the
// operation identifier and the conversation type. It has no field able to
// carry a webhook-supplied value, message content, ciphertext envelope or
// push content.
//
// This is a log-level audit entry only. This repository has no persistent
// audit store and this slice does not add one: the record is written through
// the structured logger and is not a durable audit trail.
type msgModifyAuditRecord struct {
	RejectedFields []string `json:"rejectedFields"`
	OperationID    string   `json:"operationID"`
	SessionType    int32    `json:"sessionType"`
}

// logMsgModifyProtectedFieldAudit emits the redacted audit record through the
// project structured logger. It is a package variable so tests can observe the
// exact record that would be logged.
var logMsgModifyProtectedFieldAudit = func(ctx context.Context, record msgModifyAuditRecord) {
	log.ZWarn(ctx, "webhook beforeMsgModify rejected protected fields", nil, "audit", record)
}

// protectedMsgModifyFields returns the sorted names of every field a webhook
// response touched that is not on the explicit whitelist.
func protectedMsgModifyFields(resp *cbapi.CallbackMsgModifyCommandResp) []string {
	if resp == nil {
		return nil
	}
	return scanProtectedMsgModifyFields(reflect.ValueOf(resp).Elem())
}

// scanProtectedMsgModifyFields inspects every exported, directly declared
// field of a callback modification response. A non-zero field whose Go name
// is not on the whitelist is reported as rejected: unknown or newly added
// fields default to protected (fail closed). The embedded CommonCallbackResp
// is the protocol response envelope, not a message modification field, and is
// skipped.
func scanProtectedMsgModifyFields(v reflect.Value) []string {
	t := v.Type()
	var rejected []string
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if sf.Anonymous || sf.PkgPath != "" {
			continue
		}
		if v.Field(i).IsZero() {
			continue
		}
		if _, ok := allowedMsgModifyFields[sf.Name]; ok {
			continue
		}
		rejected = append(rejected, jsonFieldName(sf))
	}
	sort.Strings(rejected)
	return rejected
}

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

// applyAllowedMsgModify applies only whitelisted callback response fields.
// Callers must have rejected the whole response first when any protected
// field was present.
func applyAllowedMsgModify(msg *sdkws.MsgData, resp *cbapi.CallbackMsgModifyCommandResp) error {
	if resp.Content != nil {
		msg.Content = []byte(*resp.Content)
		if err := json.Unmarshal(msg.Content, &struct{}{}); err != nil {
			return errs.ErrArgs.WrapMsg("webhook msg modify content is not json", "content", string(msg.Content))
		}
	}
	datautil.NotNilReplace(msg.OfflinePushInfo, resp.OfflinePushInfo)
	datautil.NotNilReplace(&msg.AtUserIDList, resp.AtUserIDList)
	datautil.NotNilReplace(&msg.AttachedInfo, resp.AttachedInfo)
	datautil.NotNilReplace(&msg.Ex, resp.Ex)
	return nil
}
