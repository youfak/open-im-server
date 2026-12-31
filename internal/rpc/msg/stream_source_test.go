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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// stubStreamSourceDatabase answers only the two message database calls the
// stream source check performs, so the test needs no database.
type stubStreamSourceDatabase struct {
	controller.CommonMsgDatabase
	seqByClientMsgID map[string]int64
	seqErr           error
	msgs             map[int64]*sdkws.MsgData
	err              error
}

func (s stubStreamSourceDatabase) GetMessageSeq(_ context.Context, _ string, clientMsgID string) (int64, error) {
	if s.seqErr != nil {
		return 0, s.seqErr
	}
	seq, ok := s.seqByClientMsgID[clientMsgID]
	if !ok {
		return 0, errors.New("client message id is unknown")
	}
	return seq, nil
}

func (s stubStreamSourceDatabase) GetMessageBySeqs(_ context.Context, _ string, _ string, seqs []int64) ([]*sdkws.MsgData, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*sdkws.MsgData, 0, len(seqs))
	for _, seq := range seqs {
		if msg, ok := s.msgs[seq]; ok {
			out = append(out, msg)
		}
	}
	return out, nil
}

const streamClientMsgID = "client-1"

func streamSourceMessage(seq int64) *sdkws.MsgData {
	return &sdkws.MsgData{
		Seq:         seq,
		ClientMsgID: streamClientMsgID,
		ContentType: constant.Stream,
		Content:     []byte(`{"packets":["SECRET-PACKET"]}`),
	}
}

func streamSourceServer(store lifecycle.Store, db stubStreamSourceDatabase) *msgServer {
	return &msgServer{tombstones: store, MsgDatabase: db}
}

func TestVisibleStreamSourceReturnsAVisibleMessage(t *testing.T) {
	ctx := context.Background()
	server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{
		msgs: map[int64]*sdkws.MsgData{9: streamSourceMessage(9)},
	})
	source, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1")
	if err != nil {
		t.Fatalf("a visible stream source was refused: %v", err)
	}
	if source == nil || source.Seq != 9 {
		t.Fatalf("unexpected source: %+v", source)
	}
}

func TestVisibleStreamSourceRefusesARevokedMessage(t *testing.T) {
	ctx := context.Background()
	revoked := streamSourceMessage(9)
	revoked.ContentType = constant.MsgRevokeNotification
	revoked.Content = []byte(`{"detail":"revoked"}`)
	server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{
		msgs: map[int64]*sdkws.MsgData{9: revoked},
	})
	if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
		t.Fatal("a revoked stream source must never be served from the stream cache")
	}
}

func TestVisibleStreamSourceRefusesADeletedMessage(t *testing.T) {
	ctx := context.Background()
	for name, status := range map[string]int32{
		"deleted for the reader": constant.MsgDeleted,
		"deleted placeholder":    constant.MsgStatusHasDeleted,
	} {
		t.Run(name, func(t *testing.T) {
			deleted := streamSourceMessage(9)
			deleted.Status = status
			deleted.Content = nil
			server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{
				msgs: map[int64]*sdkws.MsgData{9: deleted},
			})
			if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
				t.Fatal("a deleted stream source must never be served from the stream cache")
			}
		})
	}
}

func TestVisibleStreamSourceRefusesAMissingMessage(t *testing.T) {
	ctx := context.Background()
	cases := map[string]map[int64]*sdkws.MsgData{
		"no message at all": {},
		"nil entry":         {9: nil},
	}
	for name, msgs := range cases {
		t.Run(name, func(t *testing.T) {
			server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{msgs: msgs})
			if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
				t.Fatal("a missing stream source must not be served")
			}
		})
	}
}

func TestVisibleStreamSourceRefusesAForeignMessage(t *testing.T) {
	ctx := context.Background()
	foreign := streamSourceMessage(9)
	foreign.ClientMsgID = "another-client-msg-id"
	server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{
		msgs: map[int64]*sdkws.MsgData{9: foreign},
	})
	if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
		t.Fatal("a sequence that belongs to another message must not be served")
	}
}

func TestVisibleStreamSourceRefusesATombstonedMessage(t *testing.T) {
	ctx := context.Background()
	store := lifecycle.NewMemoryStore()
	recorder := serverWithLedger(store)
	if _, err := recorder.recordDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{9}, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	db := stubStreamSourceDatabase{msgs: map[int64]*sdkws.MsgData{9: streamSourceMessage(9)}}
	if _, err := streamSourceServer(store, db).visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
		t.Fatal("a message hidden by a tombstone must never be served from the stream cache")
	}
	// A private deletion is isolated to its actor.
	if _, err := streamSourceServer(store, db).visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u2"); err != nil {
		t.Fatalf("a private deletion must not hide the stream source from the other party: %v", err)
	}
}

func TestVisibleStreamSourceResolvesTheSequence(t *testing.T) {
	ctx := context.Background()
	db := stubStreamSourceDatabase{
		seqByClientMsgID: map[string]int64{streamClientMsgID: 9},
		msgs:             map[int64]*sdkws.MsgData{9: streamSourceMessage(9)},
	}
	source, err := streamSourceServer(lifecycle.NewMemoryStore(), db).visibleStreamSource(ctx, "c1", streamClientMsgID, 0, "u1")
	if err != nil {
		t.Fatalf("the sequence was not resolved: %v", err)
	}
	if source == nil || source.Seq != 9 {
		t.Fatalf("unexpected source: %+v", source)
	}
	// An unresolvable sequence must refuse instead of serving cached content.
	unknown := stubStreamSourceDatabase{msgs: db.msgs}
	if _, err := streamSourceServer(lifecycle.NewMemoryStore(), unknown).visibleStreamSource(ctx, "c1", streamClientMsgID, 0, "u1"); err == nil {
		t.Fatal("an unresolvable sequence must not fall back to the cached packets")
	}
}

func TestVisibleStreamSourceRefusesWithoutALedger(t *testing.T) {
	ctx := context.Background()
	server := streamSourceServer(nil, stubStreamSourceDatabase{
		msgs: map[int64]*sdkws.MsgData{9: streamSourceMessage(9)},
	})
	if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
		t.Fatal("without deletion evidence nothing may be served")
	}
}

func TestVisibleStreamSourceRefusesWhenTheDatabaseFails(t *testing.T) {
	ctx := context.Background()
	server := streamSourceServer(lifecycle.NewMemoryStore(), stubStreamSourceDatabase{
		msgs: map[int64]*sdkws.MsgData{9: streamSourceMessage(9)},
		err:  errors.New("database is unavailable"),
	})
	if _, err := server.visibleStreamSource(ctx, "c1", streamClientMsgID, 9, "u1"); err == nil {
		t.Fatal("a database failure must not fall back to the cached packets")
	}
}
