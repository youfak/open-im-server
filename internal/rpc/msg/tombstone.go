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
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/utils/timeutil"
)

// newOperationID allocates a server side operation identifier for a client
// that does not carry one yet (compatibility stage, ADR 0021 section 3.6).
// It must come from a cryptographically secure source: a predictable or
// shared identifier would let two different deletions collide.
//
// An empty result means the identifier could not be allocated, and the
// caller must refuse the deletion instead of proceeding without evidence.
func newOperationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return "srv-" + hex.EncodeToString(b[:])
}

// appendOperation records one authorized deletion in the ledger.
//
// It must be called before anything is removed: a message without a
// tombstone can come back from an old snapshot, an old cache, an old push
// or a restored backup. A refusal therefore writes nothing at all.
func (m *msgServer) appendOperation(ctx context.Context, op lifecycle.Operation) (lifecycle.Result, error) {
	if m.tombstones == nil {
		return lifecycle.Result{}, servererrs.ErrInternalServer.WrapMsg("deletion evidence is not available")
	}
	if op.OperationID == "" {
		// An old client has no stable identifier. The server allocates one so
		// the deletion state stays idempotent, but a retry of such a request
		// is not guaranteed to be idempotent across requests.
		op.OperationID = newOperationID()
		if op.OperationID == "" {
			return lifecycle.Result{}, servererrs.ErrInternalServer.WrapMsg("deletion operation identifier could not be allocated")
		}
	}
	op.NowMs = timeutil.GetCurrentTimestampByMill()
	res, err := m.tombstones.Append(ctx, op)
	switch {
	case err == nil:
		return res, nil
	case errors.Is(err, lifecycle.ErrBatchTooLarge):
		return lifecycle.Result{}, servererrs.ErrArgs.WrapMsg("too many sequences in one deletion")
	case errors.Is(err, lifecycle.ErrOperationConflict):
		return lifecycle.Result{}, servererrs.ErrArgs.WrapMsg("deletion operation identifier reused with different parameters")
	case errors.Is(err, lifecycle.ErrInvalidArgument), errors.Is(err, lifecycle.ErrScopeNotAllowed):
		return lifecycle.Result{}, servererrs.ErrArgs.WrapMsg("deletion request is malformed")
	default:
		return lifecycle.Result{}, servererrs.ErrInternalServer.WrapMsg("deletion evidence could not be recorded")
	}
}

// recordDeletion appends the tombstones of one authorized deletion of
// enumerated sequences.
func (m *msgServer) recordDeletion(
	ctx context.Context,
	conversationID string,
	actorUserID string,
	scope lifecycle.Scope,
	reason lifecycle.Reason,
	seqs []int64,
	operationID string,
) (lifecycle.Result, error) {
	return m.appendOperation(ctx, lifecycle.Operation{
		OperationID:    operationID,
		ConversationID: conversationID,
		ActorUserID:    actorUserID,
		Seqs:           seqs,
		Scope:          scope,
		Reason:         reason,
	})
}

// recordRangeDeletion appends the evidence of one authorized history clear.
//
// A clear is recorded as a single range record, because enumerating it would
// write one tombstone per message: a conversation with a million messages
// would write a million records for one operation (maintainer decision
// 2026-12-31, ADR 0021).
//
// The through sequence must be the server's own maximum, never a client
// value, so a message sent while the clear is running stays visible.
func (m *msgServer) recordRangeDeletion(
	ctx context.Context,
	conversationID string,
	actorUserID string,
	scope lifecycle.Scope,
	reason lifecycle.Reason,
	from int64,
	through int64,
	operationID string,
) (lifecycle.Result, error) {
	return m.appendOperation(ctx, lifecycle.Operation{
		OperationID:    operationID,
		ConversationID: conversationID,
		ActorUserID:    actorUserID,
		Range:          &lifecycle.SeqRange{From: from, Through: through},
		Scope:          scope,
		Reason:         reason,
	})
}

// filterHidden removes the messages a tombstone hides from userID.
//
// The store contract states that on any error the caller must not treat a
// message as visible, so an error is returned instead of an unfiltered
// list. Returning the unfiltered list would resurrect deleted messages.
func (m *msgServer) filterHidden(ctx context.Context, conversationID string, userID string, msgs []*sdkws.MsgData) ([]*sdkws.MsgData, error) {
	if m.tombstones == nil {
		return nil, servererrs.ErrInternalServer.WrapMsg("deletion evidence is not available")
	}
	if len(msgs) == 0 {
		return msgs, nil
	}
	seqs := make([]int64, 0, len(msgs))
	for _, msg := range msgs {
		if msg != nil {
			seqs = append(seqs, msg.Seq)
		}
	}
	hidden, err := m.tombstones.Hidden(ctx, conversationID, userID, seqs)
	if err != nil {
		return nil, servererrs.ErrInternalServer.WrapMsg("deletion evidence could not be read")
	}
	out := make([]*sdkws.MsgData, 0, len(msgs))
	for _, msg := range msgs {
		if msg == nil || hidden[msg.Seq] {
			continue
		}
		out = append(out, msg)
	}
	return out, nil
}

// filterHiddenLast drops the conversation summaries a tombstone hides from
// userID. A conversation whose last message is deleted is reported without
// a summary; recomputing the previous visible message is not implemented
// yet, and showing the deleted one is never acceptable.
func (m *msgServer) filterHiddenLast(ctx context.Context, userID string, msgs map[string]*sdkws.MsgData) (map[string]*sdkws.MsgData, error) {
	if len(msgs) == 0 {
		return msgs, nil
	}
	out := make(map[string]*sdkws.MsgData, len(msgs))
	for conversationID, msg := range msgs {
		if msg == nil {
			continue
		}
		filtered, err := m.filterHidden(ctx, conversationID, userID, []*sdkws.MsgData{msg})
		if err != nil {
			return nil, err
		}
		if len(filtered) == 1 {
			out[conversationID] = msg
		}
	}
	return out, nil
}
