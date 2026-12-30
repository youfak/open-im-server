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
	"github.com/openimsdk/open-im-server/v3/pkg/msgprocessor"
	"github.com/openimsdk/protocol/constant"
	pbmsg "github.com/openimsdk/protocol/msg"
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

// lastMessageSource is the part of the message database the summary fallback
// reads from. It is kept narrow so the fallback can be tested without a
// database.
type lastMessageSource interface {
	GetMessageBySeqs(ctx context.Context, conversationID string, userID string, seqs []int64) ([]*sdkws.MsgData, error)
}

const (
	// lastMessageLookbackBatch is how many earlier sequences are read at once.
	lastMessageLookbackBatch = 100
	// lastMessageLookbackLimit bounds how far back a summary is recomputed.
	// Beyond it the summary is omitted: showing a deleted message is never
	// acceptable, and an unbounded scan is not.
	lastMessageLookbackLimit = 1000
)

// messageSource returns the source the summary fallback reads from, or nil
// when the server has no message database.
func (m *msgServer) messageSource() lastMessageSource {
	if m.MsgDatabase == nil {
		return nil
	}
	source, _ := m.MsgDatabase.(lastMessageSource)
	return source
}

// filterHiddenLast returns the conversation summaries userID may see.
//
// A conversation whose newest message is deleted falls back to the newest
// message that is still visible (AGENTS.md section 39: deletion must
// recompute the last visible message). When no visible message remains the
// conversation is reported without a summary, because showing the deleted
// one is never acceptable.
func (m *msgServer) filterHiddenLast(ctx context.Context, source lastMessageSource, userID string, msgs map[string]*sdkws.MsgData) (map[string]*sdkws.MsgData, error) {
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
			continue
		}
		previous, err := m.lastVisibleBefore(ctx, source, conversationID, userID, msg.Seq)
		if err != nil {
			return nil, err
		}
		if previous != nil {
			out[conversationID] = previous
		}
	}
	return out, nil
}

// lastVisibleBefore returns the newest message below beforeSeq that is still
// visible to userID, or nil when there is none within the bound.
func (m *msgServer) lastVisibleBefore(ctx context.Context, source lastMessageSource, conversationID string, userID string, beforeSeq int64) (*sdkws.MsgData, error) {
	if source == nil {
		// Without a source the previous message cannot be recomputed, so the
		// summary is dropped rather than guessed.
		return nil, nil
	}
	scanned := 0
	for next := beforeSeq - 1; next >= 1 && scanned < lastMessageLookbackLimit; {
		batch := make([]int64, 0, lastMessageLookbackBatch)
		for seq := next; seq >= 1 && len(batch) < lastMessageLookbackBatch; seq-- {
			batch = append(batch, seq)
		}
		if len(batch) == 0 {
			break
		}
		scanned += len(batch)
		next = batch[len(batch)-1] - 1
		msgs, err := source.GetMessageBySeqs(ctx, conversationID, userID, batch)
		if err != nil {
			return nil, err
		}
		candidates := make([]*sdkws.MsgData, 0, len(msgs))
		for _, candidate := range msgs {
			if candidate == nil || candidate.Status == constant.MsgStatusHasDeleted {
				// A placeholder means the message is not stored any more.
				continue
			}
			candidates = append(candidates, candidate)
		}
		visible, err := m.filterHidden(ctx, conversationID, userID, candidates)
		if err != nil {
			return nil, err
		}
		if len(visible) == 0 {
			continue
		}
		newest := visible[0]
		for _, candidate := range visible {
			if candidate.Seq > newest.Seq {
				newest = candidate
			}
		}
		return newest, nil
	}
	return nil, nil
}

// filterHiddenForEveryone removes what a tombstone hides from every account.
//
// It is used by a caller that has no user view of its own, so it never
// applies another account private deletion.
func (m *msgServer) filterHiddenForEveryone(ctx context.Context, conversationID string, msgs []*sdkws.MsgData) ([]*sdkws.MsgData, error) {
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
	hidden, err := m.tombstones.HiddenForEveryone(ctx, conversationID, seqs)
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

// filterSearchedForEveryone removes the search results a tombstone hides
// from every account.
//
// An administrative search has no user view of its own: it must not return
// a message that was deleted for everybody, and it must not decide another
// account private deletion. The conversation of a result is derived the same
// way the send path derives it, so the ledger is asked about the conversation
// the message was stored under.
//
// A result whose conversation cannot be resolved cannot be checked at all,
// so the whole request is refused instead of returning an unchecked result.
func (m *msgServer) filterSearchedForEveryone(ctx context.Context, logs []*pbmsg.SearchedMsgData) ([]*pbmsg.SearchedMsgData, error) {
	if len(logs) == 0 {
		return logs, nil
	}
	conversationIDs := make([]string, 0, len(logs))
	grouped := make(map[string][]*sdkws.MsgData)
	for _, log := range logs {
		if log == nil || log.MsgData == nil {
			return nil, servererrs.ErrInternalServer.WrapMsg("a search result cannot be interpreted")
		}
		conversationID := msgprocessor.GetConversationIDByMsg(log.MsgData)
		if conversationID == "" {
			return nil, servererrs.ErrInternalServer.WrapMsg("a search result has no resolvable conversation")
		}
		if _, seen := grouped[conversationID]; !seen {
			conversationIDs = append(conversationIDs, conversationID)
		}
		grouped[conversationID] = append(grouped[conversationID], log.MsgData)
	}
	hiddenByConversation := make(map[string]map[int64]bool, len(conversationIDs))
	for _, conversationID := range conversationIDs {
		msgs := grouped[conversationID]
		visible, err := m.filterHiddenForEveryone(ctx, conversationID, msgs)
		if err != nil {
			return nil, err
		}
		visibleSeqs := make(map[int64]bool, len(visible))
		for _, msg := range visible {
			visibleSeqs[msg.Seq] = true
		}
		hidden := make(map[int64]bool, len(msgs))
		for _, msg := range msgs {
			if !visibleSeqs[msg.Seq] {
				hidden[msg.Seq] = true
			}
		}
		hiddenByConversation[conversationID] = hidden
	}
	out := make([]*pbmsg.SearchedMsgData, 0, len(logs))
	for _, log := range logs {
		conversationID := msgprocessor.GetConversationIDByMsg(log.MsgData)
		if hiddenByConversation[conversationID][log.MsgData.Seq] {
			continue
		}
		out = append(out, log)
	}
	return out, nil
}
