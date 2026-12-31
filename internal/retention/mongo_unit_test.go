// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package retention

import (
	"context"
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/bson"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
)

// The tests in this file need no database: they cover the argument and rule
// branches that run before any query, and the document mapping, which is
// verified through a real BSON round trip so a swapped field cannot pass.

func TestMongoConstructorsRefuseANilDatabase(t *testing.T) {
	if _, err := NewMongoStore(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewMongoStore(nil) = %v, want ErrInvalidArgument", err)
	}
	if _, err := NewMongoRecordStore(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewMongoRecordStore(nil) = %v, want ErrInvalidArgument", err)
	}
	if _, err := NewMongoTaskIndex(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewMongoTaskIndex(nil) = %v, want ErrInvalidArgument", err)
	}
}

func TestPolicyDocumentRoundTrip(t *testing.T) {
	p := governingPolicy("c1", 3, 12, 3600)
	raw, err := bson.Marshal(toPolicyDoc(p))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var fields bson.M
	if err := bson.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal fields: %v", err)
	}
	for _, key := range []string{
		"conversation_id", "conversation_kind", "enabled", "mode",
		"ttl_seconds", "policy_version", "effective_from_seq", "actor_user_id", "updated_at_ms",
	} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("the stored document has no field %q", key)
		}
	}
	var d policyDoc
	if err := bson.Unmarshal(raw, &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := fromPolicyDoc(d); got != p {
		t.Fatalf("round trip = %+v, want %+v", got, p)
	}
}

func TestExpiryDocumentRoundTrip(t *testing.T) {
	e := mustExpiry(t, "c1", 2, 5, 1000, 60)
	raw, err := bson.Marshal(toExpiryDoc(e))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var fields bson.M
	if err := bson.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal fields: %v", err)
	}
	for _, key := range []string{"conversation_id", "seq", "expires_at_ms", "policy_id", "policy_version", "mode"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("the stored document has no field %q", key)
		}
	}
	var d expiryDoc
	if err := bson.Unmarshal(raw, &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got, err := fromExpiryDoc(d)
	if err != nil {
		t.Fatalf("fromExpiryDoc: %v", err)
	}
	if got != e {
		t.Fatalf("round trip = %+v, want %+v", got, e)
	}
}

func TestTaskDocumentRoundTrip(t *testing.T) {
	task := mustTask(t, mustExpiry(t, "c1", 2, 5, 1000, 60))
	raw, err := bson.Marshal(toTaskDoc(task))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var fields bson.M
	if err := bson.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal fields: %v", err)
	}
	for _, key := range []string{"task_id", "conversation_id", "seq", "due_at_ms", "policy_version"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("the stored document has no field %q", key)
		}
	}
	var d taskDoc
	if err := bson.Unmarshal(raw, &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := fromTaskDoc(d); got != task {
		t.Fatalf("round trip = %+v, want %+v", got, task)
	}
}

func TestMongoStoreRejectsMalformedArgumentsWithoutADatabase(t *testing.T) {
	ctx := context.Background()
	s := &MongoStore{}
	if _, err := s.Get(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Get(\"\") = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Version(ctx, ""); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Version(\"\") = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Governing(ctx, "", 1); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Governing(\"\", 1) = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Governing(ctx, "c1", 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Governing(\"c1\", 0) = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.Apply(ctx, Change{}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Apply(empty change) = %v, want ErrInvalidArgument", err)
	}
	// A change whose authoritative maximum sequence is malformed is refused
	// before the current policy is read, so no database is needed here. A
	// reserved mode is refused later, after the current policy was read, and
	// is asserted against the in-memory store instead.
	if _, err := s.Apply(ctx, Change{
		ConversationID:      "c1",
		ConversationKind:    lifecycle.ConversationSingle,
		Enabled:             true,
		Mode:                ModeAfterSend,
		TTLSeconds:          60,
		ActorUserID:         "u1",
		ExpectedVersion:     0,
		AuthoritativeMaxSeq: -1,
		NowMs:               1000,
	}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Apply(negative maximum sequence) = %v, want ErrInvalidArgument", err)
	}
}

func TestMongoRecordStoreRejectsUninterpretableWorkWithoutADatabase(t *testing.T) {
	ctx := context.Background()
	s := &MongoRecordStore{}

	if _, err := s.GetBySeqs(ctx, "", []int64{1}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("GetBySeqs(empty conversation) = %v, want ErrInvalidArgument", err)
	}
	if _, err := s.GetBySeqs(ctx, "c1", []int64{0}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("GetBySeqs(sequence 0) = %v, want ErrInvalidArgument", err)
	}
	if got, err := s.GetBySeqs(ctx, "c1", nil); err != nil || len(got) != 0 {
		t.Fatalf("GetBySeqs(no sequence) = (%d, %v), want (0, nil)", len(got), err)
	}
	if _, _, err := s.ScanExpiries(ctx, "", 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ScanExpiries(limit 0) = %v, want ErrInvalidArgument", err)
	}
	if _, _, err := s.ScanExpiries(ctx, "no-sequence", 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ScanExpiries(malformed cursor) = %v, want ErrInvalidArgument", err)
	}

	var zero Expiry
	if err := s.Put(ctx, []Expiry{zero}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Put(zero record) = %v, want ErrInvalidArgument", err)
	}
	reserved := Expiry{
		conversationID: "c1",
		seq:            1,
		expiresAtMs:    100,
		policyID:       policyIDFor("c1", 1),
		policyVersion:  1,
		mode:           ModeAfterRead,
	}
	if err := s.Put(ctx, []Expiry{reserved}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Put(reserved mode) = %v, want ErrInvalidArgument", err)
	}
	inconsistent := Expiry{
		conversationID: "c1",
		seq:            1,
		expiresAtMs:    100,
		policyID:       policyIDFor("other", 1),
		policyVersion:  1,
		mode:           ModeAfterSend,
	}
	if err := s.Put(ctx, []Expiry{inconsistent}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Put(identifier of another conversation) = %v, want ErrInvalidArgument", err)
	}
	if err := s.Put(ctx, []Expiry{mustExpiry(t, "c1", 1, 1, 1000, 60), mustExpiry(t, "c1", 1, 1, 2000, 60)}); !errors.Is(err, ErrRecordConflict) {
		t.Fatalf("Put(a batch that contradicts itself) = %v, want ErrRecordConflict", err)
	}
	if err := s.Put(ctx, nil); err != nil {
		t.Fatalf("Put(nothing) = %v, want nil", err)
	}
}

func TestMongoTaskIndexRejectsMalformedWorkWithoutADatabase(t *testing.T) {
	ctx := context.Background()
	i := &MongoTaskIndex{}

	if _, err := i.Due(ctx, 0, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Due(clock 0) = %v, want ErrInvalidArgument", err)
	}
	if _, err := i.Due(ctx, 1000, 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Due(limit 0) = %v, want ErrInvalidArgument", err)
	}
	if err := i.Complete(ctx, []string{""}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Complete(empty identifier) = %v, want ErrInvalidArgument", err)
	}
	if err := i.Complete(ctx, nil); err != nil {
		t.Fatalf("Complete(nothing) = %v, want nil", err)
	}
	if err := i.Add(ctx, []Task{{}}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Add(empty task) = %v, want ErrInvalidArgument", err)
	}
	mismatched := mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60))
	mismatched.TaskID = "expire:other:1:1"
	if err := i.Add(ctx, []Task{mismatched}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Add(identifier that does not match its fields) = %v, want ErrInvalidArgument", err)
	}
	if err := i.Add(ctx, []Task{
		mustTask(t, mustExpiry(t, "c1", 1, 1, 1000, 60)),
		mustTask(t, mustExpiry(t, "c1", 1, 1, 2000, 60)),
	}); !errors.Is(err, ErrTaskConflict) {
		t.Fatalf("Add(a batch that contradicts itself) = %v, want ErrTaskConflict", err)
	}
	if err := i.Add(ctx, nil); err != nil {
		t.Fatalf("Add(nothing) = %v, want nil", err)
	}
	if _, err := i.Rebuild(ctx, nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Rebuild(without a source) = %v, want ErrInvalidArgument", err)
	}
}

func TestReadableRefusesAnUninterpretableStoredPolicy(t *testing.T) {
	if _, err := readable("c1", governingPolicy("other", 1, 1, 60)); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("a policy of another conversation = %v, want ErrUnreadableRecord", err)
	}
	reserved := governingPolicy("c1", 1, 1, 60)
	reserved.Mode = ModeAfterRead
	if _, err := readable("c1", reserved); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("a reserved mode = %v, want ErrUnreadableRecord", err)
	}
	if _, err := readable("c1", Policy{}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an empty record = %v, want ErrUnreadableRecord", err)
	}
	p := governingPolicy("c1", 1, 1, 60)
	if got, err := readable("c1", p); err != nil || got != p {
		t.Fatalf("readable = (%+v, %v), want the same policy", got, err)
	}
}
