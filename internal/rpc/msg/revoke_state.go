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

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
)

// loadRevokeMessage returns the authoritative state of the message a
// revocation targets.
//
// The read is the raw message state rather than the filtered view a client
// receives: an already revoked message must stay readable as state, so that
// a repeated revocation can be recognised as idempotent. That read blanks
// the content of a revoked message, and the content is never returned to a
// caller or written to a log here.
//
// A message that is not stored, that is deleted, or that the deletion ledger
// hides is reported as not found: a revocation must never resurrect a
// message. A database or a ledger that cannot answer refuses the revocation
// instead of proceeding without evidence.
func (m *msgServer) loadRevokeMessage(ctx context.Context, conversationID, userID string, seq int64) (*model.MsgInfoModel, error) {
	if m.MsgDatabase == nil {
		return nil, errs.ErrInternalServer.WrapMsg("message database is not available")
	}
	infos, err := m.MsgDatabase.GetMessageBySeqsDB(ctx, conversationID, userID, []int64{seq})
	if err != nil {
		return nil, err
	}
	var info *model.MsgInfoModel
	for _, candidate := range infos {
		if candidate == nil || candidate.Msg == nil || candidate.Msg.Seq != seq {
			continue
		}
		info = candidate
		break
	}
	if info == nil {
		return nil, errs.ErrRecordNotFound.WrapMsg("msg not found")
	}
	if info.Msg.Status == constant.MsgDeleted || info.Msg.Status == constant.MsgStatusHasDeleted {
		// A deleted message must never be revived by a revocation, and the
		// refusal must not disclose that it once existed.
		return nil, errs.ErrRecordNotFound.WrapMsg("msg not found")
	}
	if err := m.revokeHidden(ctx, conversationID, userID, seq); err != nil {
		return nil, err
	}
	return info, nil
}

// revokeHidden refuses a revocation of a message the deletion ledger hides.
//
// A message deleted for everybody must never reappear through a revocation
// notification, and a message the caller deleted must not be revived in the
// caller's own view. A private deletion of another account is not visible
// here and therefore does not block a revocation the other party is
// entitled to make.
func (m *msgServer) revokeHidden(ctx context.Context, conversationID, userID string, seq int64) error {
	probe := []*sdkws.MsgData{{Seq: seq}}
	visible, err := m.filterHiddenForEveryone(ctx, conversationID, probe)
	if err != nil {
		return err
	}
	if len(visible) == 0 {
		return errs.ErrRecordNotFound.WrapMsg("msg not found")
	}
	visible, err = m.filterHidden(ctx, conversationID, userID, probe)
	if err != nil {
		return err
	}
	if len(visible) == 0 {
		return errs.ErrRecordNotFound.WrapMsg("msg not found")
	}
	return nil
}

// revokeEffects are the side effects of a revocation that changes state.
//
// write reports whether the storage layer stored the revocation record: the
// storage layer, not the caller, decides whether a repeated or concurrent
// revocation changes anything.
type revokeEffects struct {
	write   func(ctx context.Context, revoke *model.RevokeModel) (bool, error)
	notify  func(ctx context.Context)
	webhook func(ctx context.Context)
}

// performRevoke applies one authorized revocation and reports whether it
// changed anything.
//
// A message that already carries a revocation record is left exactly as it
// is: the stored record stays authoritative, nothing is written and no
// second notification is sent. That is what makes a repeated revocation
// idempotent, whoever repeats it, and it is why the caller must decide
// authorization before it gets here: an unauthorized caller must never
// learn that a message was already revoked.
//
// The read above cannot decide a concurrent revocation on its own, so the
// storage layer decides: a write that stored nothing notifies nobody, whether
// it refused because a concurrent revocation won the race or because it
// failed. A write that stored the record notifies even when a follow-up step
// failed, and that failure is still reported, because the state did change.
func performRevoke(ctx context.Context, info *model.MsgInfoModel, revoke *model.RevokeModel, effects revokeEffects) (bool, error) {
	if info == nil || info.Msg == nil || revoke == nil {
		return false, errs.ErrInternalServer.WrapMsg("revocation state is unavailable")
	}
	if effects.write == nil || effects.notify == nil || effects.webhook == nil {
		return false, errs.ErrInternalServer.WrapMsg("revocation effects are not available")
	}
	if info.Revoke != nil {
		return false, nil
	}
	applied, err := effects.write(ctx, revoke)
	if !applied {
		// Nothing was stored, so nothing changed and nobody is notified.
		return false, err
	}
	effects.notify(ctx)
	effects.webhook(ctx)
	return true, err
}
