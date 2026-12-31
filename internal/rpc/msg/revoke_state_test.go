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
	"errors"
	"sort"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"github.com/openimsdk/protocol/constant"
)

// stubRevokeStateDatabase answers only the raw message read a revocation
// needs, so the test needs no database.
type stubRevokeStateDatabase struct {
	controller.CommonMsgDatabase
	infos map[int64]*model.MsgInfoModel
	err   error
}

// The stub answers with every stored entry instead of only the requested
// sequence: a message cache returns a whole block, so the caller must check
// that the entry it uses really is the sequence it asked for.
func (s stubRevokeStateDatabase) GetMessageBySeqsDB(_ context.Context, _ string, _ string, _ []int64) ([]*model.MsgInfoModel, error) {
	if s.err != nil {
		return nil, s.err
	}
	seqs := make([]int64, 0, len(s.infos))
	for seq := range s.infos {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	out := make([]*model.MsgInfoModel, 0, len(seqs))
	for _, seq := range seqs {
		out = append(out, s.infos[seq])
	}
	return out, nil
}

func revokeInfo(seq int64) *model.MsgInfoModel {
	return &model.MsgInfoModel{
		Msg: &model.MsgDataModel{
			Seq:         seq,
			SendID:      "u1",
			RecvID:      "u2",
			SessionType: constant.SingleChatType,
			ClientMsgID: "client-1",
			ContentType: constant.Text,
			Content:     "SECRET",
		},
	}
}

func revokeStateServer(store lifecycle.Store, db controller.CommonMsgDatabase) *msgServer {
	return &msgServer{tombstones: store, MsgDatabase: db}
}

func TestLoadRevokeMessageReturnsTheStoredMessage(t *testing.T) {
	ctx := context.Background()
	server := revokeStateServer(lifecycle.NewMemoryStore(), stubRevokeStateDatabase{
		infos: map[int64]*model.MsgInfoModel{9: revokeInfo(9)},
	})
	info, err := server.loadRevokeMessage(ctx, "c1", "u1", 9)
	if err != nil {
		t.Fatalf("a stored message was refused: %v", err)
	}
	if info == nil || info.Msg == nil || info.Msg.Seq != 9 {
		t.Fatalf("unexpected message: %+v", info)
	}
	if info.Revoke != nil {
		t.Fatal("a message that was never revoked must carry no revocation record")
	}
}

// The stored revocation record is what makes a repeated revocation
// idempotent, so it must survive the read.
func TestLoadRevokeMessageKeepsTheExistingRevocation(t *testing.T) {
	ctx := context.Background()
	info := revokeInfo(9)
	info.Revoke = &model.RevokeModel{UserID: "u1", Nickname: "n", Time: 1700000000000}
	server := revokeStateServer(lifecycle.NewMemoryStore(), stubRevokeStateDatabase{
		infos: map[int64]*model.MsgInfoModel{9: info},
	})
	loaded, err := server.loadRevokeMessage(ctx, "c1", "u1", 9)
	if err != nil {
		t.Fatalf("an already revoked message must still be readable as state: %v", err)
	}
	if loaded.Revoke == nil || loaded.Revoke.Time != 1700000000000 {
		t.Fatalf("the existing revocation record was lost: %+v", loaded.Revoke)
	}
}

func TestLoadRevokeMessageRefusesAMissingMessage(t *testing.T) {
	ctx := context.Background()
	cases := map[string]map[int64]*model.MsgInfoModel{
		"no message at all":           {},
		"nil entry":                   {9: nil},
		"placeholder without content": {9: {Msg: nil}},
		"another sequence":            {8: revokeInfo(8)},
	}
	for name, infos := range cases {
		t.Run(name, func(t *testing.T) {
			server := revokeStateServer(lifecycle.NewMemoryStore(), stubRevokeStateDatabase{infos: infos})
			if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
				t.Fatal("a message that is not stored must not be revocable")
			}
		})
	}
}

// A deleted message must never be resurrected by a revocation.
func TestLoadRevokeMessageRefusesADeletedMessage(t *testing.T) {
	ctx := context.Background()
	for name, status := range map[string]int32{
		"deleted for the reader": constant.MsgDeleted,
		"deleted placeholder":    constant.MsgStatusHasDeleted,
	} {
		t.Run(name, func(t *testing.T) {
			info := revokeInfo(9)
			info.Msg.Status = status
			server := revokeStateServer(lifecycle.NewMemoryStore(), stubRevokeStateDatabase{
				infos: map[int64]*model.MsgInfoModel{9: info},
			})
			if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
				t.Fatal("a deleted message must not be revoked")
			}
		})
	}
}

func TestLoadRevokeMessageRefusesAMessageHiddenForEveryone(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recorder := serverWithLedger(store)
	if _, err := recorder.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonUserDeleted, []int64{9}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	server := revokeStateServer(store, stubRevokeStateDatabase{
		infos: map[int64]*model.MsgInfoModel{9: revokeInfo(9)},
	})
	if _, err := server.loadRevokeMessage(ctx, "c1", "u2", 9); err == nil {
		t.Fatal("a message deleted for everybody must not be revoked")
	}
}

func TestLoadRevokeMessageRefusesAMessageHiddenFromTheCaller(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recorder := serverWithLedger(store)
	if _, err := recorder.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{9}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	server := revokeStateServer(store, stubRevokeStateDatabase{
		infos: map[int64]*model.MsgInfoModel{9: revokeInfo(9)},
	})
	if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
		t.Fatal("a message the caller deleted must not be revoked")
	}
	// A private deletion is isolated to its actor.
	if _, err := server.loadRevokeMessage(ctx, "c1", "u2", 9); err != nil {
		t.Fatalf("a private deletion must not block the other party: %v", err)
	}
}

func TestLoadRevokeMessageRefusesWhenTheEvidenceCannotBeRead(t *testing.T) {
	ctx := context.Background()
	db := stubRevokeStateDatabase{infos: map[int64]*model.MsgInfoModel{9: revokeInfo(9)}}
	t.Run("ledger failure", func(t *testing.T) {
		server := revokeStateServer(failingStore{err: errors.New("ledger is unavailable")}, db)
		if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
			t.Fatal("an unreadable ledger must refuse the revocation")
		}
	})
	t.Run("no ledger", func(t *testing.T) {
		server := &msgServer{MsgDatabase: db}
		if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
			t.Fatal("without deletion evidence nothing may be revoked")
		}
	})
	t.Run("database failure", func(t *testing.T) {
		server := revokeStateServer(lifecycle.NewMemoryStore(), stubRevokeStateDatabase{err: errors.New("database is unavailable")})
		if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
			t.Fatal("a database failure must refuse the revocation")
		}
	})
	t.Run("no database", func(t *testing.T) {
		server := &msgServer{tombstones: lifecycle.NewMemoryStore()}
		if _, err := server.loadRevokeMessage(ctx, "c1", "u1", 9); err == nil {
			t.Fatal("without a message database nothing may be revoked")
		}
	})
}

// recordingRevokeEffects records every side effect of a revocation. The
// storage layer decides whether the revocation record was written, so the
// recorder answers with that decision and with an optional failure.
type recordingRevokeEffects struct {
	writes   []*model.RevokeModel
	notified int
	webhooks int
	applied  bool
	err      error
}

func (r *recordingRevokeEffects) effects() revokeEffects {
	return revokeEffects{
		write: func(_ context.Context, revoke *model.RevokeModel) (bool, error) {
			if r.err != nil {
				return r.applied, r.err
			}
			r.writes = append(r.writes, revoke)
			return r.applied, nil
		},
		notify:  func(context.Context) { r.notified++ },
		webhook: func(context.Context) { r.webhooks++ },
	}
}

func TestPerformRevokeWritesAndNotifiesOnce(t *testing.T) {
	ctx := context.Background()
	recorder := &recordingRevokeEffects{applied: true}
	applied, err := performRevoke(ctx, revokeInfo(9), &model.RevokeModel{UserID: "u1", Time: 1}, recorder.effects())
	if err != nil {
		t.Fatalf("a first revocation must apply: %v", err)
	}
	if !applied {
		t.Fatal("a first revocation must report that it changed the state")
	}
	if len(recorder.writes) != 1 || recorder.notified != 1 || recorder.webhooks != 1 {
		t.Fatalf("write=%d notify=%d webhook=%d, want 1/1/1", len(recorder.writes), recorder.notified, recorder.webhooks)
	}
}

// A repeated revocation changes nothing: the stored record stays
// authoritative, and no second notification may be sent.
func TestPerformRevokeIsIdempotentForAnAlreadyRevokedMessage(t *testing.T) {
	ctx := context.Background()
	info := revokeInfo(9)
	info.Revoke = &model.RevokeModel{UserID: "u1", Time: 1700000000000}
	recorder := &recordingRevokeEffects{}
	applied, err := performRevoke(ctx, info, &model.RevokeModel{UserID: "u2", Time: 2}, recorder.effects())
	if err != nil {
		t.Fatalf("a repeated revocation must succeed: %v", err)
	}
	if applied {
		t.Fatal("a repeated revocation must not report a state change")
	}
	if len(recorder.writes) != 0 || recorder.notified != 0 || recorder.webhooks != 0 {
		t.Fatalf("a repeated revocation must have no side effect, got write=%d notify=%d webhook=%d",
			len(recorder.writes), recorder.notified, recorder.webhooks)
	}
	if info.Revoke.UserID != "u1" || info.Revoke.Time != 1700000000000 {
		t.Fatalf("the original revocation record must stay authoritative, got %+v", info.Revoke)
	}
}

func TestPerformRevokeDoesNotNotifyWhenTheWriteFails(t *testing.T) {
	ctx := context.Background()
	recorder := &recordingRevokeEffects{err: errors.New("write failed")}
	applied, err := performRevoke(ctx, revokeInfo(9), &model.RevokeModel{UserID: "u1", Time: 1}, recorder.effects())
	if err == nil {
		t.Fatal("a failed write must be reported")
	}
	if applied {
		t.Fatal("a failed write must not report a state change")
	}
	if recorder.notified != 0 || recorder.webhooks != 0 {
		t.Fatalf("a failed write must not notify, got notify=%d webhook=%d", recorder.notified, recorder.webhooks)
	}
}

func TestPerformRevokeRefusesAnUnusableState(t *testing.T) {
	ctx := context.Background()
	recorder := &recordingRevokeEffects{}
	cases := map[string]struct {
		info   *model.MsgInfoModel
		revoke *model.RevokeModel
	}{
		"no message":       {nil, &model.RevokeModel{UserID: "u1"}},
		"no content":       {&model.MsgInfoModel{Msg: nil}, &model.RevokeModel{UserID: "u1"}},
		"no revoke record": {revokeInfo(9), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := performRevoke(ctx, c.info, c.revoke, recorder.effects()); err == nil {
				t.Fatal("an unusable revocation state must be refused")
			}
			if len(recorder.writes) != 0 || recorder.notified != 0 || recorder.webhooks != 0 {
				t.Fatal("a refused revocation must have no side effect")
			}
		})
	}
}

// A revocation whose side effects are not wired must be refused instead of
// silently skipping the write or the notification.
func TestPerformRevokeRefusesMissingEffects(t *testing.T) {
	ctx := context.Background()
	if _, err := performRevoke(ctx, revokeInfo(9), &model.RevokeModel{UserID: "u1"}, revokeEffects{}); err == nil {
		t.Fatal("a revocation without its side effects must be refused")
	}
}

// The storage layer refuses to write a second record when a concurrent
// revocation won the race. Nothing changed, so nobody is notified.
func TestPerformRevokeDoesNotNotifyWhenTheStorageAlreadyRevokedTheMessage(t *testing.T) {
	ctx := context.Background()
	recorder := &recordingRevokeEffects{applied: false}
	applied, err := performRevoke(ctx, revokeInfo(9), &model.RevokeModel{UserID: "u2", Time: 2}, recorder.effects())
	if err != nil {
		t.Fatalf("a repeated revocation must succeed: %v", err)
	}
	if applied {
		t.Fatal("a revocation the storage layer refused to write must not report a state change")
	}
	if len(recorder.writes) != 1 {
		t.Fatalf("the storage layer must be asked once, got %d", len(recorder.writes))
	}
	if recorder.notified != 0 || recorder.webhooks != 0 {
		t.Fatalf("a repeated revocation must not notify, got notify=%d webhook=%d", recorder.notified, recorder.webhooks)
	}
}

// The record is stored when a follow-up step fails. The state changed, so the
// notification is sent, and the failure is still reported.
func TestPerformRevokeNotifiesWhenTheRecordWasWrittenDespiteAFollowUpFailure(t *testing.T) {
	ctx := context.Background()
	recorder := &recordingRevokeEffects{applied: true, err: errors.New("cache is unavailable")}
	applied, err := performRevoke(ctx, revokeInfo(9), &model.RevokeModel{UserID: "u1", Time: 1}, recorder.effects())
	if err == nil {
		t.Fatal("a follow-up failure must be reported")
	}
	if !applied {
		t.Fatal("a stored revocation record must be reported as written")
	}
	if recorder.notified != 1 || recorder.webhooks != 1 {
		t.Fatalf("a stored revocation must notify, got notify=%d webhook=%d", recorder.notified, recorder.webhooks)
	}
}
