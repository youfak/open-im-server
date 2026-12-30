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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/protocol/sdkws"
)

// A cleared history must be one range record, not one record per message.
func TestRecordRangeDeletionRecordsOneRange(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	res, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 1000000, "op1")
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(res.Tombstones) != 0 {
		t.Fatalf("a clear must not enumerate tombstones, got %d", len(res.Tombstones))
	}
	if len(res.Ranges) != 1 || res.Ranges[0].From != 1 || res.Ranges[0].Through != 1000000 {
		t.Fatalf("a clear must be exactly one range record, got %+v", res.Ranges)
	}
}

func TestClearedHistoryIsHiddenFromTheActorOnly(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 50, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	msgs := []*sdkws.MsgData{msgData(1), msgData(25), msgData(50)}

	mine, err := m.filterHidden(ctx, "c1", "u1", msgs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(mine) != 0 {
		t.Fatalf("the cleared history must be hidden from the actor, got %d messages", len(mine))
	}
	theirs, err := m.filterHidden(ctx, "c1", "u2", msgs)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(theirs) != 3 {
		t.Fatalf("a private clear must never remove the other party view, got %d messages", len(theirs))
	}
}

// A message sent while the clear runs must survive it.
func TestClearKeepsMessagesSentAfterTheThroughSequence(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForEveryone, lifecycle.ReasonCleared, 1, 50, "op1"); err != nil {
		t.Fatalf("record: %v", err)
	}
	kept, err := m.filterHidden(ctx, "c1", "u2", []*sdkws.MsgData{msgData(50), msgData(51), msgData(90)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(kept) != 2 || kept[0].Seq != 51 || kept[1].Seq != 90 {
		t.Fatalf("only the messages after the through sequence may stay, got %d messages", len(kept))
	}
}

func TestRecordRangeDeletionRefusesWithoutALedger(t *testing.T) {
	if _, err := (&msgServer{}).recordRangeDeletion(context.Background(), "c1", "u1",
		lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 10, "op1"); err == nil {
		t.Fatal("a clear without deletion evidence must be refused")
	}
}

func TestRecordRangeDeletionRefusesAnUnusableRange(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 0, 10, "op1"); err == nil {
		t.Fatal("a range that does not start at a real sequence must be refused")
	}
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 10, 3, "op2"); err == nil {
		t.Fatal("a range whose end is below its start must be refused")
	}
	// A refused clear must leave nothing behind that a later read could trust.
	visible, err := m.filterHidden(ctx, "c1", "u1", []*sdkws.MsgData{msgData(5)})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	if len(visible) != 1 {
		t.Fatalf("a refused clear must record nothing, got %d hidden messages", 1-len(visible))
	}
}

func TestRecordRangeDeletionReplaysAndRefusesConflicts(t *testing.T) {
	ctx := context.Background()
	m := serverWithLedger(lifecycle.NewMemoryStore())
	first, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 50, "op1")
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	replay, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 50, "op1")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replay.Duplicate || replay.DeleteVersion != first.DeleteVersion {
		t.Fatalf("an identical replay must return the original result, got %+v", replay)
	}
	if _, err := m.recordRangeDeletion(ctx, "c1", "u1", lifecycle.ScopeForMe, lifecycle.ReasonCleared, 1, 80, "op1"); err == nil {
		t.Fatal("a reused identifier with a different range must be refused")
	}
}
