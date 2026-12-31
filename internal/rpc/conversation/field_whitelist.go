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

package conversation

import (
	"context"
	"sync/atomic"

	dbModel "github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	pbconversation "github.com/openimsdk/protocol/conversation"
	"github.com/openimsdk/protocol/wrapperspb"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// updatableConversationFields is the explicit whitelist of conversation
// document fields a generic update entry may write (maintainer decision
// 2026-12-31, DEC-17 part two). Every other field is server authoritative and
// must be changed through a dedicated authorized business entry.
var updatableConversationFields = map[string]struct{}{
	"recv_msg_opt":             {},
	"is_pinned":                {},
	"is_private_chat":          {},
	"burn_duration":            {},
	"group_at_type":            {},
	"attached_info":            {},
	"ex":                       {},
	"is_msg_destruct":          {},
	"msg_destruct_time":        {},
	"latest_msg_destruct_time": {},
}

// protectedConversationFields are the fields a generic update entry must
// never write: the visibility watermarks, the deletion and history clear
// watermarks they carry, the conversation ownership and identity, and the
// server authoritative version and creation time.
//
// Tombstone and revocation state, member permissions, the encryption policy
// and device trust state are not stored in the conversation document today.
// A field of that kind must be added here before it is ever stored, so that
// no generic entry can write it by accident.
var protectedConversationFields = map[string]struct{}{
	"min_seq":           {},
	"max_seq":           {},
	"owner_user_id":     {},
	"conversation_id":   {},
	"conversation_type": {},
	"user_id":           {},
	"group_id":          {},
	"create_time":       {},
}

// onlyUpdatableFields refuses an update map that carries a field outside the
// whitelist. It is the last line of defence behind every field builder: a
// builder that starts mapping a protected field must fail here instead of
// reaching the storage layer.
func onlyUpdatableFields(m map[string]any) error {
	for field := range m {
		if _, ok := updatableConversationFields[field]; !ok {
			return errs.ErrArgs.WrapMsg("conversation field is not updatable", "field", field)
		}
	}
	return nil
}

// protectedFieldDecision is what a generic update entry must do with one
// protected field of a request.
type protectedFieldDecision int

const (
	// protectedFieldAbsent means the request does not carry the field.
	protectedFieldAbsent protectedFieldDecision = iota
	// protectedFieldUnchanged means the request carries the value the server
	// already stores, or the default value of a conversation that does not
	// exist yet: nothing would change, so it is ignored and counted.
	protectedFieldUnchanged
	// protectedFieldRefused means the request tries to change a server
	// authoritative field: the whole request must be refused.
	protectedFieldRefused
)

func decideProtectedField(supplied bool, requested, stored int64, found bool) protectedFieldDecision {
	if !supplied {
		return protectedFieldAbsent
	}
	if found {
		if requested == stored {
			return protectedFieldUnchanged
		}
		return protectedFieldRefused
	}
	// A conversation that does not exist yet has no watermark: only the
	// default value of a field an old client never set is harmless.
	if requested == 0 {
		return protectedFieldUnchanged
	}
	return protectedFieldRefused
}

// protectedFieldIgnoredCounter counts the protected fields a generic update
// entry ignored. The conversation service exposes no metrics endpoint, so
// the counter is in process and every ignored field is also written to the
// structured server log.
var protectedFieldIgnoredCounter int64

// ProtectedFieldIgnoredCount returns how many protected conversation fields
// were ignored because they carried no change.
func ProtectedFieldIgnoredCount() int64 {
	return atomic.LoadInt64(&protectedFieldIgnoredCounter)
}

func recordIgnoredProtectedField(ctx context.Context, entry, field string, decision protectedFieldDecision) {
	atomic.AddInt64(&protectedFieldIgnoredCounter, 1)
	log.ZInfo(ctx, "conversation protected field ignored",
		"entry", entry,
		"field", field,
		"decision", int(decision),
	)
}

// guardProtectedConversationFields decides what a generic update entry must
// do with the protected fields of a conversation request.
//
// A field the request does not carry is ignored silently. A field that
// carries the value the server already stores, or the default value of a
// conversation that does not exist yet, is ignored and counted: an old client
// that echoes a whole conversation must keep working. A field that would
// change a server authoritative value refuses the whole request, because a
// partially applied batch cannot be undone by the caller.
func guardProtectedConversationFields(ctx context.Context, entry string, req *pbconversation.ConversationReq, userIDs []string, existing map[string]*dbModel.Conversation) error {
	if req == nil {
		return nil
	}
	fields := []struct {
		name  string
		value *wrapperspb.Int64Value
		read  func(*dbModel.Conversation) int64
	}{
		{"min_seq", req.MinSeq, func(c *dbModel.Conversation) int64 { return c.MinSeq }},
		{"max_seq", req.MaxSeq, func(c *dbModel.Conversation) int64 { return c.MaxSeq }},
	}
	for _, field := range fields {
		if field.value == nil {
			continue
		}
		ignored := false
		for _, userID := range userIDs {
			var (
				stored int64
				found  bool
			)
			if conversation := existing[userID]; conversation != nil {
				stored, found = field.read(conversation), true
			}
			switch decideProtectedField(true, field.value.Value, stored, found) {
			case protectedFieldRefused:
				return errs.ErrArgs.WrapMsg("protected conversation field cannot be modified",
					"entry", entry, "field", field.name)
			case protectedFieldUnchanged:
				ignored = true
			}
		}
		if ignored {
			recordIgnoredProtectedField(ctx, entry, field.name, protectedFieldUnchanged)
		}
	}
	return nil
}
