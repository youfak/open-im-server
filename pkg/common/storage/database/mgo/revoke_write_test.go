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

package mgo

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	"go.mongodb.org/mongo-driver/bson"
)

// A stored message always carries an explicit empty revocation record: the
// model field has no omitempty, so the driver writes a null. A condition that
// only matches a missing field would therefore never match a stored message.
func TestStoredMessageEncodesAnEmptyRevocationRecord(t *testing.T) {
	raw, err := bson.Marshal(&model.MsgInfoModel{Msg: &model.MsgDataModel{Seq: 8}, DelList: []string{}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var doc bson.M
	if err := bson.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	v, ok := doc["revoke"]
	if !ok {
		t.Fatal("a stored message must encode the revocation field")
	}
	if v != nil {
		t.Fatalf("an unrevoked message must encode an empty revocation record, got %#v", v)
	}
}

// The conditional write is what makes a repeated or concurrent revocation
// write once: the statement may only match a message that is still stored and
// that carries no revocation record yet. An empty record is stored as null,
// so the condition has to match null as well as a missing field.
func TestRevokeIfAbsentFilterRequiresAStoredUnrevokedMessage(t *testing.T) {
	filter := revokeIfAbsentFilter("c1:0", 7)
	if got := filter["doc_id"]; got != "c1:0" {
		t.Fatalf("the filter must target the message document, got %v", got)
	}
	msgCond, ok := filter["msgs.7.msg"].(bson.M)
	if !ok {
		t.Fatalf("the filter must constrain the stored message, got %#v", filter["msgs.7.msg"])
	}
	if v, ok := msgCond["$ne"]; !ok || v != nil {
		t.Fatalf("the filter must require a message that is still stored, got %#v", msgCond)
	}
	revokeCond, ok := filter["msgs.7.revoke"]
	if !ok {
		t.Fatalf("the filter must constrain the revocation record, got %#v", filter)
	}
	if revokeCond != nil {
		t.Fatalf("the filter must require that no revocation record exists yet, got %#v", revokeCond)
	}
}

// The statement writes the revocation record and nothing else: the message
// itself stays exactly as it is.
func TestRevokeIfAbsentUpdateSetsOnlyTheRevocationRecord(t *testing.T) {
	revoke := &model.RevokeModel{UserID: "u1", Time: 1}
	update := revokeIfAbsentUpdate(7, revoke)
	set, ok := update["$set"].(bson.M)
	if !ok {
		t.Fatalf("the update must set the revocation record, got %#v", update)
	}
	if len(set) != 1 {
		t.Fatalf("the update must touch one field only, got %#v", set)
	}
	if got := set["msgs.7.revoke"]; got != revoke {
		t.Fatalf("the update must write the record at msgs.7.revoke, got %#v", got)
	}
}

func TestSetRevokeIfAbsentRefusesUnusableArguments(t *testing.T) {
	ctx := context.Background()
	store := &MsgMgo{}
	if _, err := store.SetRevokeIfAbsent(ctx, "c1:0", 7, nil); err == nil {
		t.Fatal("a revocation without a record must be refused")
	}
	if _, err := store.SetRevokeIfAbsent(ctx, "c1:0", -1, &model.RevokeModel{UserID: "u1"}); !errors.Is(err, database.ErrMessageNotStored) {
		t.Fatalf("a negative index must be refused as not stored, got %v", err)
	}
}

// The real storage behaviour is verified against an isolated MongoDB. The
// test is skipped unless OPENIM_STORAGE_MONGO_URI is set, so the unit suite
// stays offline.
func TestSetRevokeIfAbsentOnMongo(t *testing.T) {
	ctx := context.Background()
	db := watermarkMongoForTest(t)
	store, err := NewMsgMongo(db)
	if err != nil {
		t.Fatalf("new msg store: %v", err)
	}

	doc := &model.MsgDocModel{DocID: "c1:0", Msg: make([]*model.MsgInfoModel, 100)}
	for i := range doc.Msg {
		doc.Msg[i] = &model.MsgInfoModel{DelList: []string{}}
	}
	doc.Msg[7] = &model.MsgInfoModel{Msg: &model.MsgDataModel{Seq: 8, Content: "SECRET"}, DelList: []string{}}
	doc.Msg[8] = &model.MsgInfoModel{Msg: &model.MsgDataModel{Seq: 9, Content: "SECRET"}, DelList: []string{}}
	doc.Msg[9] = &model.MsgInfoModel{Msg: &model.MsgDataModel{Seq: 10, Content: "SECRET"}, DelList: []string{}}
	if err := store.Create(ctx, doc); err != nil {
		t.Fatalf("create document: %v", err)
	}

	first := &model.RevokeModel{UserID: "u1", Nickname: "first", Time: 1}
	applied, err := store.SetRevokeIfAbsent(ctx, "c1:0", 7, first)
	if err != nil || !applied {
		t.Fatalf("a first revocation must apply, applied=%v err=%v", applied, err)
	}

	// A second revocation of the same message changes nothing and must not
	// replace the stored record.
	applied, err = store.SetRevokeIfAbsent(ctx, "c1:0", 7, &model.RevokeModel{UserID: "u2", Nickname: "second", Time: 2})
	if err != nil {
		t.Fatalf("a repeated revocation must succeed: %v", err)
	}
	if applied {
		t.Fatal("a repeated revocation must not report a state change")
	}
	stored, err := store.FindOneByDocID(ctx, "c1:0")
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if stored.Msg[7].Revoke == nil || stored.Msg[7].Revoke.UserID != "u1" || stored.Msg[7].Revoke.Time != 1 {
		t.Fatalf("the first revocation record must stay authoritative, got %+v", stored.Msg[7].Revoke)
	}
	if stored.Msg[7].Msg == nil || stored.Msg[7].Msg.Content != "SECRET" {
		t.Fatal("the revocation write must not touch the message itself")
	}

	// Concurrent revocations of one message write exactly once.
	const writers = 8
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		appliedCount int
		errs         []error
	)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			wrote, err := store.SetRevokeIfAbsent(ctx, "c1:0", 8, &model.RevokeModel{UserID: "u", Time: int64(i)})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if wrote {
				appliedCount++
			}
		}(i)
	}
	wg.Wait()
	if len(errs) != 0 {
		t.Fatalf("concurrent revocations must not fail: %v", errs)
	}
	if appliedCount != 1 {
		t.Fatalf("exactly one concurrent revocation may write, got %d", appliedCount)
	}

	// A physically deleted message must never receive a revocation record.
	if err := store.DeleteMsgsInOneDocByIndex(ctx, "c1:0", []int{9}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.SetRevokeIfAbsent(ctx, "c1:0", 9, &model.RevokeModel{UserID: "u1", Time: 3}); !errors.Is(err, database.ErrMessageNotStored) {
		t.Fatalf("a physically deleted message must be refused, got %v", err)
	}

	// A slot that was never written and a document that does not exist must
	// be refused as well: a revocation never creates a message.
	if _, err := store.SetRevokeIfAbsent(ctx, "c1:0", 50, &model.RevokeModel{UserID: "u1", Time: 4}); !errors.Is(err, database.ErrMessageNotStored) {
		t.Fatalf("an empty slot must be refused, got %v", err)
	}
	if _, err := store.SetRevokeIfAbsent(ctx, "c1:1", 7, &model.RevokeModel{UserID: "u1", Time: 5}); !errors.Is(err, database.ErrMessageNotStored) {
		t.Fatalf("a missing document must be refused, got %v", err)
	}
	stored, err = store.FindOneByDocID(ctx, "c1:1")
	if err == nil && stored != nil {
		t.Fatal("a refused revocation must not create a document")
	}
}
