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

package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"go.mongodb.org/mongo-driver/mongo"
)

// recordingRevokeDocDatabase answers only the conditional revocation write.
// A revocation must never reach the unconditional write paths, so every call
// to them is counted.
type recordingRevokeDocDatabase struct {
	database.Msg
	applied bool
	err     error

	setCalls    []revokeWriteCall
	updateCalls int
	createCalls int
}

type revokeWriteCall struct {
	docID  string
	index  int64
	revoke *model.RevokeModel
}

func (r *recordingRevokeDocDatabase) SetRevokeIfAbsent(_ context.Context, docID string, index int64, revoke *model.RevokeModel) (bool, error) {
	r.setCalls = append(r.setCalls, revokeWriteCall{docID: docID, index: index, revoke: revoke})
	if r.err != nil {
		return false, r.err
	}
	return r.applied, nil
}

func (r *recordingRevokeDocDatabase) UpdateMsg(context.Context, string, int64, string, any) (*mongo.UpdateResult, error) {
	r.updateCalls++
	return &mongo.UpdateResult{MatchedCount: 1}, nil
}

func (r *recordingRevokeDocDatabase) Create(context.Context, *model.MsgDocModel) error {
	r.createCalls++
	return nil
}

// recordingMsgCache records the cache invalidations a revocation triggers.
type recordingMsgCache struct {
	cache.MsgCache
	deleted []int64
	err     error
}

func (c *recordingMsgCache) DelMessageBySeqs(_ context.Context, _ string, seqs []int64) error {
	c.deleted = append(c.deleted, seqs...)
	return c.err
}

func revokeWriteDatabase(doc *recordingRevokeDocDatabase, msgCache *recordingMsgCache) *commonMsgDatabase {
	return &commonMsgDatabase{msgDocDatabase: doc, msgCache: msgCache}
}

// The revocation record is written by the storage layer, which decides
// whether it applied. The controller must not write it a second way.
func TestRevokeMsgWritesOnlyThroughTheConditionalPath(t *testing.T) {
	ctx := context.Background()
	doc := &recordingRevokeDocDatabase{applied: true}
	msgCache := &recordingMsgCache{}
	db := revokeWriteDatabase(doc, msgCache)
	revoke := &model.RevokeModel{UserID: "u1", Nickname: "n", Time: 1700000000000}

	applied, err := db.RevokeMsg(ctx, "c1", 9, revoke)
	if err != nil {
		t.Fatalf("a first revocation must apply: %v", err)
	}
	if !applied {
		t.Fatal("a first revocation must report that it changed the state")
	}
	if len(doc.setCalls) != 1 {
		t.Fatalf("the storage layer must be asked exactly once, got %d", len(doc.setCalls))
	}
	call := doc.setCalls[0]
	if call.docID != db.msgTable.GetDocID("c1", 9) || call.index != db.msgTable.GetMsgIndex(9) {
		t.Fatalf("the write targets doc %q index %d, want doc %q index %d",
			call.docID, call.index, db.msgTable.GetDocID("c1", 9), db.msgTable.GetMsgIndex(9))
	}
	if call.revoke != revoke {
		t.Fatal("the stored record must be the revocation the caller built")
	}
	if doc.updateCalls != 0 || doc.createCalls != 0 {
		t.Fatalf("a revocation must never use the unconditional write paths, got update=%d create=%d",
			doc.updateCalls, doc.createCalls)
	}
	if len(msgCache.deleted) != 1 || msgCache.deleted[0] != 9 {
		t.Fatalf("the cached copy of the message must be invalidated, got %v", msgCache.deleted)
	}
}

// A concurrent revocation that lost the race wrote the record first: nothing
// is written, nothing is created, and the caller is told that nothing changed.
func TestRevokeMsgReportsARepeatedRevocationAsNotApplied(t *testing.T) {
	ctx := context.Background()
	doc := &recordingRevokeDocDatabase{applied: false}
	msgCache := &recordingMsgCache{}
	db := revokeWriteDatabase(doc, msgCache)

	applied, err := db.RevokeMsg(ctx, "c1", 9, &model.RevokeModel{UserID: "u2", Time: 2})
	if err != nil {
		t.Fatalf("a repeated revocation must succeed: %v", err)
	}
	if applied {
		t.Fatal("a repeated revocation must not report a state change")
	}
	if doc.updateCalls != 0 || doc.createCalls != 0 {
		t.Fatalf("a repeated revocation must not write again, got update=%d create=%d",
			doc.updateCalls, doc.createCalls)
	}
	if len(msgCache.deleted) != 1 || msgCache.deleted[0] != 9 {
		t.Fatalf("the cached copy of the message must still be invalidated, got %v", msgCache.deleted)
	}
}

// A message that is no longer stored must be refused. A revocation annotates
// an existing message and must never create a document or a record for a
// message that is gone.
func TestRevokeMsgRefusesAMessageThatIsNotStored(t *testing.T) {
	ctx := context.Background()
	doc := &recordingRevokeDocDatabase{err: database.ErrMessageNotStored}
	msgCache := &recordingMsgCache{}
	db := revokeWriteDatabase(doc, msgCache)

	applied, err := db.RevokeMsg(ctx, "c1", 9, &model.RevokeModel{UserID: "u1", Time: 1})
	if !errors.Is(err, database.ErrMessageNotStored) {
		t.Fatalf("a message that is not stored must be refused, got %v", err)
	}
	if applied {
		t.Fatal("a refused revocation must not report a state change")
	}
	if doc.updateCalls != 0 || doc.createCalls != 0 {
		t.Fatalf("a refused revocation must not write, got update=%d create=%d",
			doc.updateCalls, doc.createCalls)
	}
	if len(msgCache.deleted) != 0 {
		t.Fatalf("a refused revocation must not touch the cache, got %v", msgCache.deleted)
	}
}

// The record is stored when the cache cannot be invalidated. The caller must
// learn both facts: the state changed, and the follow-up step failed.
func TestRevokeMsgReportsACacheFailureAfterTheWriteApplied(t *testing.T) {
	ctx := context.Background()
	doc := &recordingRevokeDocDatabase{applied: true}
	msgCache := &recordingMsgCache{err: errors.New("cache is unavailable")}
	db := revokeWriteDatabase(doc, msgCache)

	applied, err := db.RevokeMsg(ctx, "c1", 9, &model.RevokeModel{UserID: "u1", Time: 1})
	if err == nil {
		t.Fatal("a cache failure must be reported")
	}
	if !applied {
		t.Fatal("the stored revocation record must still be reported as written")
	}
}

// The batch insert path writes unconditionally and creates documents, so a
// revocation must never reach it: it would overwrite a stored revocation
// record and would create a record for a message that is not stored.
func TestBatchInsertBlockRefusesARevocation(t *testing.T) {
	ctx := context.Background()
	doc := &recordingRevokeDocDatabase{}
	db := &msgTransferDatabase{msgDocDatabase: doc}

	err := db.BatchInsertBlock(ctx, "c1", []any{&model.RevokeModel{UserID: "u1", Time: 1}}, updateKeyRevoke, 9)
	if err == nil {
		t.Fatal("the batch insert path must refuse a revocation")
	}
	if doc.updateCalls != 0 || doc.createCalls != 0 || len(doc.setCalls) != 0 {
		t.Fatalf("a refused revocation must not write, got update=%d create=%d set=%d",
			doc.updateCalls, doc.createCalls, len(doc.setCalls))
	}
}
