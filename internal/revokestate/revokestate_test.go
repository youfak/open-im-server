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

package revokestate

import (
	"context"
	"fmt"
	"testing"
)

var _ Store = (*MemoryStore)(nil)

const testNowMs = int64(1700000000000)

func newOp(operationID string, seq int64) Operation {
	return Operation{
		OperationID:    operationID,
		ConversationID: "c1",
		Seq:            seq,
		ActorID:        "u1",
		ActorKind:      ActorSender,
		NowMs:          testNowMs,
	}
}

func adminOp(operationID string, seq int64, kind ActorKind, permission string) Operation {
	op := newOp(operationID, seq)
	op.ActorKind = kind
	op.Permission = permission
	return op
}

func TestAppendAssignsMonotonicVersions(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("first append: %v", err)
	}
	second, err := s.Append(ctx, newOp("op-2", 2))
	if err != nil {
		t.Fatalf("second append: %v", err)
	}
	if first.Version != 1 || second.Version != 2 {
		t.Fatalf("versions must be 1 and 2, got %d and %d", first.Version, second.Version)
	}
	if second.Version <= first.Version {
		t.Fatal("a version must never decrease")
	}
	if first.Duplicate {
		t.Fatal("a first append must not be reported as a duplicate")
	}
	want := Record{
		ConversationID: "c1",
		Seq:            1,
		OperationID:    "op-1",
		ActorID:        "u1",
		ActorKind:      ActorSender,
		Version:        1,
		RevokedAt:      testNowMs,
	}
	if first.Record != want {
		t.Fatalf("unexpected record %+v", first.Record)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil || version != 2 {
		t.Fatalf("current version = %d, err = %v", version, err)
	}
}

func TestAppendReplayIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("first append: %v", err)
	}
	replay, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate {
		t.Fatal("a replayed operation must be reported as a duplicate")
	}
	if replay.Version != first.Version || replay.Record != first.Record {
		t.Fatalf("a replay must return the original result, got %+v", replay)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil || version != first.Version {
		t.Fatalf("a replay must not allocate a version, current version = %d, err = %v", version, err)
	}
	page, err := s.List(ctx, "c1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("a replay must not write a second record, got %d", len(page.Records))
	}
}

func TestAppendRefusesReusedOperationIDWithDifferentParameters(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, newOp("op-1", 1)); err != nil {
		t.Fatalf("first append: %v", err)
	}
	if _, err := s.Append(ctx, newOp("op-1", 2)); err != ErrOperationConflict {
		t.Fatalf("want ErrOperationConflict, got %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil || version != 1 {
		t.Fatalf("a refused operation must not allocate a version, current version = %d, err = %v", version, err)
	}
	page, err := s.List(ctx, "c1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("a refused operation must not write a record, got %d", len(page.Records))
	}
}

func TestAppendRefusesSecondRevocationOfSameMessage(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, newOp("op-1", 5))
	if err != nil {
		t.Fatalf("first append: %v", err)
	}
	other := adminOp("op-2", 5, ActorSystemAdmin, "im.message.revoke")
	other.ActorID = "admin-1"
	if _, err := s.Append(ctx, other); err != ErrAlreadyRevoked {
		t.Fatalf("want ErrAlreadyRevoked, got %v", err)
	}
	version, err := s.CurrentVersion(ctx)
	if err != nil || version != first.Version {
		t.Fatalf("a refused revocation must not allocate a version, current version = %d, err = %v", version, err)
	}
	found, err := s.Revoked(ctx, "c1", []int64{5})
	if err != nil {
		t.Fatalf("revoked: %v", err)
	}
	if got := found[5]; got.ActorID != "u1" || got.OperationID != "op-1" || got.ActorKind != ActorSender {
		t.Fatalf("the first record must stay authoritative, got %+v", got)
	}
}

func TestAppendRefusesMalformedOperations(t *testing.T) {
	ctx := context.Background()
	emptyConversation := newOp("op-1", 1)
	emptyConversation.ConversationID = ""
	emptyActor := newOp("op-1", 1)
	emptyActor.ActorID = ""
	zeroNow := newOp("op-1", 1)
	zeroNow.NowMs = 0
	unknownKind := newOp("op-1", 1)
	unknownKind.ActorKind = ActorKind(9)
	cases := map[string]Operation{
		"empty operation id":              newOp("", 1),
		"empty conversation":              emptyConversation,
		"empty actor":                     emptyActor,
		"zero sequence":                   newOp("op-1", 0),
		"negative sequence":               newOp("op-1", -1),
		"zero server time":                zeroNow,
		"unknown actor kind":              unknownKind,
		"group admin without permission":  adminOp("op-1", 1, ActorGroupAdmin, ""),
		"system admin without permission": adminOp("op-1", 1, ActorSystemAdmin, ""),
	}
	for name, op := range cases {
		s := NewMemoryStore()
		if _, err := s.Append(ctx, op); err != ErrInvalidArgument {
			t.Errorf("%s: want ErrInvalidArgument, got %v", name, err)
		}
		if version, err := s.CurrentVersion(ctx); err != nil || version != 0 {
			t.Errorf("%s: nothing may be written, version = %d, err = %v", name, version, err)
		}
		if page, err := s.List(ctx, "c1", 0, 10); err != nil || len(page.Records) != 0 {
			t.Errorf("%s: nothing may be written, records = %d, err = %v", name, len(page.Records), err)
		}
	}
}

func TestAppendAcceptsAdministrativeRevocationWithPermission(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	op := adminOp("op-1", 1, ActorSystemAdmin, "im.message.revoke")
	op.ActorID = "admin-1"
	op.Reason = "policy violation"
	result, err := s.Append(ctx, op)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if result.Record.ActorKind != ActorSystemAdmin || result.Record.Permission != "im.message.revoke" || result.Record.Reason != "policy violation" {
		t.Fatalf("an administrative revocation must record who revoked it, on what basis and why, got %+v", result.Record)
	}
}

func TestRevokedReportsOnlyRevokedSequences(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, newOp("op-1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, newOp("op-2", 3)); err != nil {
		t.Fatalf("append: %v", err)
	}
	other := newOp("op-3", 1)
	other.ConversationID = "c2"
	if _, err := s.Append(ctx, other); err != nil {
		t.Fatalf("append: %v", err)
	}
	found, err := s.Revoked(ctx, "c1", []int64{1, 2, 3})
	if err != nil {
		t.Fatalf("revoked: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("want 2 revoked sequences, got %d", len(found))
	}
	if _, ok := found[2]; ok {
		t.Fatal("an unrevoked sequence must not be reported")
	}
	if found[1].Seq != 1 || found[3].Seq != 3 {
		t.Fatalf("unexpected records %+v", found)
	}
	isolated, err := s.Revoked(ctx, "c2", []int64{1, 3})
	if err != nil {
		t.Fatalf("revoked: %v", err)
	}
	if len(isolated) != 1 || isolated[1].ConversationID != "c2" {
		t.Fatalf("a record of another conversation must never be disclosed, got %+v", isolated)
	}
	empty, err := s.Revoked(ctx, "c1", nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("an empty sequence list must return an empty map, got %+v, err = %v", empty, err)
	}
}

func TestRevokedRejectsMalformedArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Revoked(ctx, "", []int64{1}); err != ErrInvalidArgument {
		t.Fatalf("empty conversation: want ErrInvalidArgument, got %v", err)
	}
	if _, err := s.Revoked(ctx, "c1", []int64{0}); err != ErrInvalidArgument {
		t.Fatalf("zero sequence: want ErrInvalidArgument, got %v", err)
	}
	if _, err := s.Revoked(ctx, "c1", []int64{-1}); err != ErrInvalidArgument {
		t.Fatalf("negative sequence: want ErrInvalidArgument, got %v", err)
	}
}

func TestRevokedFailsClosedOnUnreadableRecord(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	// A stored record that cannot be interpreted: no operation, no actor and
	// no server time.
	s.records = append(s.records, Record{ConversationID: "c1", Seq: 7})
	if _, err := s.Revoked(ctx, "c1", []int64{7}); err != ErrUnreadableRecord {
		t.Fatalf("want ErrUnreadableRecord, got %v", err)
	}
	if _, err := s.Revoked(ctx, "c1", []int64{8}); err != ErrUnreadableRecord {
		t.Fatalf("an unreadable record of the conversation must refuse the whole answer, got %v", err)
	}
	if _, err := s.Revoked(ctx, "c2", []int64{7}); err != nil {
		t.Fatalf("another conversation must not be affected, got %v", err)
	}
}

func TestRevokedFailsClosedWhenRecordIsNoLongerRetained(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	result, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Compact(ctx, result.Version+1); err != nil {
		t.Fatalf("compact: %v", err)
	}
	if _, err := s.Revoked(ctx, "c1", []int64{1}); err != ErrUnreadableRecord {
		t.Fatalf("a message known to be revoked must never be reported as not revoked, got %v", err)
	}
}

func TestListPaginatesByVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	for i := int64(1); i <= 5; i++ {
		if _, err := s.Append(ctx, newOp(fmt.Sprintf("op-%d", i), i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	other := newOp("op-other", 1)
	other.ConversationID = "c2"
	if _, err := s.Append(ctx, other); err != nil {
		t.Fatalf("append other: %v", err)
	}

	first, err := s.List(ctx, "c1", 0, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(first.Records) != 2 || !first.HasMore || first.NextSince != 2 {
		t.Fatalf("unexpected first page %+v", first)
	}
	if first.Records[0].Version != 1 || first.Records[1].Version != 2 {
		t.Fatalf("a page must be ordered by version, got %+v", first.Records)
	}
	for _, r := range first.Records {
		if r.ConversationID != "c1" {
			t.Fatalf("a record of another conversation must never be returned, got %+v", r)
		}
	}
	second, err := s.List(ctx, "c1", first.NextSince, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(second.Records) != 2 || !second.HasMore || second.NextSince != 4 {
		t.Fatalf("unexpected second page %+v", second)
	}
	last, err := s.List(ctx, "c1", second.NextSince, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(last.Records) != 1 || last.HasMore || last.NextSince != 5 || last.Records[0].Version != 5 {
		t.Fatalf("unexpected last page %+v", last)
	}
	empty, err := s.List(ctx, "c1", last.NextSince, 2)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(empty.Records) != 0 || empty.HasMore || empty.NextSince != last.NextSince {
		t.Fatalf("an exhausted cursor must return an empty page, got %+v", empty)
	}
}

func TestListRejectsMalformedArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	cases := []struct {
		name         string
		conversation string
		sinceVersion int64
		limit        int
	}{
		{"empty conversation", "", 0, 10},
		{"negative cursor", "c1", -1, 10},
		{"zero limit", "c1", 0, 0},
		{"negative limit", "c1", 0, -1},
		{"limit above the bound", "c1", 0, MaxPageLimit + 1},
	}
	for _, c := range cases {
		if _, err := s.List(ctx, c.conversation, c.sinceVersion, c.limit); err != ErrInvalidArgument {
			t.Errorf("%s: want ErrInvalidArgument, got %v", c.name, err)
		}
	}
}

func TestListFailsClosedOnUnreadableRecord(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	s.records = append(s.records, Record{ConversationID: "c1", Seq: 7})
	if _, err := s.List(ctx, "c1", 0, 10); err != ErrUnreadableRecord {
		t.Fatalf("want ErrUnreadableRecord, got %v", err)
	}
	if _, err := s.List(ctx, "c1", 100, 10); err != ErrUnreadableRecord {
		t.Fatalf("a record the cursor already passed must still refuse, got %v", err)
	}
	if _, err := s.List(ctx, "c2", 0, 10); err != nil {
		t.Fatalf("another conversation must not be affected, got %v", err)
	}
}

func TestListNeedsFullSnapshotAfterCompact(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, newOp("op-1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	second, err := s.Append(ctx, newOp("op-2", 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Compact(ctx, second.Version); err != nil {
		t.Fatalf("compact: %v", err)
	}
	behind, err := s.List(ctx, "c1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !behind.NeedsFullSnapshot {
		t.Fatal("a cursor behind the retention window must require a full snapshot")
	}
	if len(behind.Records) != 1 || behind.Records[0].Version != second.Version {
		t.Fatalf("unexpected page %+v", behind)
	}
	inside, err := s.List(ctx, "c1", second.Version-1, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if inside.NeedsFullSnapshot {
		t.Fatal("a cursor inside the retention window must not require a full snapshot")
	}
}

func TestCompactKeepsIdempotencyAndTargetMarkers(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	first, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Compact(ctx, -1); err != ErrInvalidArgument {
		t.Fatalf("negative window: want ErrInvalidArgument, got %v", err)
	}
	if _, err := s.Compact(ctx, first.Version+2); err != ErrInvalidArgument {
		t.Fatalf("window beyond the newest version: want ErrInvalidArgument, got %v", err)
	}
	removed, err := s.Compact(ctx, first.Version+1)
	if err != nil {
		t.Fatalf("compact: %v", err)
	}
	if removed != 1 {
		t.Fatalf("want 1 removed record, got %d", removed)
	}
	if n, err := s.Compact(ctx, first.Version); err != nil || n != 0 {
		t.Fatalf("the window must never move backwards, removed = %d, err = %v", n, err)
	}
	replay, err := s.Append(ctx, newOp("op-1", 1))
	if err != nil {
		t.Fatalf("replay after compact: %v", err)
	}
	if !replay.Duplicate || replay.Version != first.Version {
		t.Fatalf("an operation record must survive compaction, got %+v", replay)
	}
	if _, err := s.Append(ctx, newOp("op-2", 1)); err != ErrAlreadyRevoked {
		t.Fatalf("a target marker must survive compaction, want ErrAlreadyRevoked, got %v", err)
	}
}
