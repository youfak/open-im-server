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

package lifecycle

import (
	"errors"
	"testing"
)

func dueItems(from int64, count int, deadline int64, version int64) []ExpiryItem {
	out := make([]ExpiryItem, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, ExpiryItem{Seq: from + int64(i), ExpiresAtMs: deadline, PolicyVersion: version})
	}
	return out
}

func evidenceFor(items []ExpiryItem, version int64, maxSeq int64) ExpiryRangeEvidence {
	return ExpiryRangeEvidence{
		ConversationID:      "c1",
		PolicyVersion:       version,
		AuthoritativeMaxSeq: maxSeq,
		From:                items[0].Seq,
		Through:             items[len(items)-1].Seq,
		Items:               items,
	}
}

func TestValidateExpiryRangeAcceptsAContiguousDueRange(t *testing.T) {
	items := dueItems(5, 4, 1000, 2)
	ev := evidenceFor(items, 2, 20)
	if err := ValidateExpiryRange(ev, 1000); err != nil {
		t.Fatalf("ValidateExpiryRange = %v, want nil", err)
	}
	// One millisecond before the deadline the range is not due yet.
	if err := ValidateExpiryRange(ev, 999); !errors.Is(err, ErrExpiryRangeNotDue) {
		t.Fatalf("ValidateExpiryRange before the deadline = %v, want ErrExpiryRangeNotDue", err)
	}
}

func TestValidateExpiryRangeRefusals(t *testing.T) {
	base := func() ExpiryRangeEvidence { return evidenceFor(dueItems(5, 4, 1000, 2), 2, 20) }
	cases := []struct {
		name   string
		mutate func(ev *ExpiryRangeEvidence, nowMs *int64)
		want   error
	}{
		{"empty conversation", func(ev *ExpiryRangeEvidence, _ *int64) { ev.ConversationID = "" }, ErrExpiryRangeInvalid},
		{"zero policy version", func(ev *ExpiryRangeEvidence, _ *int64) { ev.PolicyVersion = 0 }, ErrExpiryRangeInvalid},
		{"zero max seq", func(ev *ExpiryRangeEvidence, _ *int64) { ev.AuthoritativeMaxSeq = 0 }, ErrExpiryRangeInvalid},
		{"zero clock", func(_ *ExpiryRangeEvidence, nowMs *int64) { *nowMs = 0 }, ErrExpiryRangeInvalid},
		{"zero from", func(ev *ExpiryRangeEvidence, _ *int64) { ev.From = 0 }, ErrExpiryRangeInvalid},
		{"through below from", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Through = ev.From - 1 }, ErrExpiryRangeInvalid},
		{"beyond authority", func(ev *ExpiryRangeEvidence, _ *int64) { ev.AuthoritativeMaxSeq = 7 }, ErrExpiryRangeBeyondAuthority},
		{"missing item", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items = ev.Items[:3] }, ErrExpiryRangeIncomplete},
		{"item out of order", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[2].Seq = 99 }, ErrExpiryRangeIncomplete},
		{"item without deadline", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[1].ExpiresAtMs = 0 }, ErrExpiryRangeInvalid},
		{"item without version", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[1].PolicyVersion = 0 }, ErrExpiryRangeInvalid},
		{"mixed policy version", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[3].PolicyVersion = 3 }, ErrExpiryRangePolicyMismatch},
		{"not due", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[2].ExpiresAtMs = 5000 }, ErrExpiryRangeNotDue},
		{"mixed deadline", func(ev *ExpiryRangeEvidence, _ *int64) { ev.Items[1].ExpiresAtMs = 900 }, ErrExpiryRangeMixedDeadlines},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := base()
			nowMs := int64(1000)
			tc.mutate(&ev, &nowMs)
			if err := ValidateExpiryRange(ev, nowMs); !errors.Is(err, tc.want) {
				t.Fatalf("ValidateExpiryRange = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSegmentExpiryGroupsAContiguousIdenticalRun(t *testing.T) {
	items := dueItems(1, 5, 1000, 2)
	ranges, precise, err := SegmentExpiry(items, 10, 1000)
	if err != nil {
		t.Fatalf("SegmentExpiry: %v", err)
	}
	if len(ranges) != 1 || ranges[0].From != 1 || ranges[0].Through != 5 {
		t.Fatalf("ranges = %+v, want one range 1-5", ranges)
	}
	if len(precise) != 0 {
		t.Fatalf("precise = %v, want none", precise)
	}
}

func TestSegmentExpirySplitsOnGapDeadlineVersionAndNotDue(t *testing.T) {
	items := []ExpiryItem{
		{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 2},
		{Seq: 2, ExpiresAtMs: 1000, PolicyVersion: 2},
		// A gap: sequence 3 is missing, so the run must end.
		{Seq: 4, ExpiresAtMs: 1000, PolicyVersion: 2},
		// A different deadline splits the run as well.
		{Seq: 5, ExpiresAtMs: 900, PolicyVersion: 2},
		{Seq: 6, ExpiresAtMs: 900, PolicyVersion: 2},
		// A policy switch splits the run.
		{Seq: 7, ExpiresAtMs: 900, PolicyVersion: 3},
		{Seq: 8, ExpiresAtMs: 900, PolicyVersion: 3},
		// Not due: it must never appear in any output.
		{Seq: 9, ExpiresAtMs: 5000, PolicyVersion: 3},
		// A single due sequence becomes a precise tombstone.
		{Seq: 10, ExpiresAtMs: 800, PolicyVersion: 3},
	}
	ranges, precise, err := SegmentExpiry(items, 20, 1000)
	if err != nil {
		t.Fatalf("SegmentExpiry: %v", err)
	}
	wantRanges := []SeqRange{{From: 1, Through: 2}, {From: 5, Through: 6}, {From: 7, Through: 8}}
	if len(ranges) != len(wantRanges) {
		t.Fatalf("ranges = %+v, want %+v", ranges, wantRanges)
	}
	for i := range wantRanges {
		if ranges[i] != wantRanges[i] {
			t.Fatalf("range %d = %+v, want %+v", i, ranges[i], wantRanges[i])
		}
	}
	wantPrecise := []int64{4, 10}
	if len(precise) != len(wantPrecise) {
		t.Fatalf("precise = %v, want %v", precise, wantPrecise)
	}
	for i := range wantPrecise {
		if precise[i] != wantPrecise[i] {
			t.Fatalf("precise %d = %d, want %d", i, precise[i], wantPrecise[i])
		}
	}
}

func TestSegmentExpiryNeverExtendsBeyondTheGivenItems(t *testing.T) {
	// The highest expired sequence is 4 while the authoritative maximum is 50.
	// A range must never be widened to the maximum sequence.
	items := dueItems(1, 4, 1000, 2)
	ranges, precise, err := SegmentExpiry(items, 50, 1000)
	if err != nil {
		t.Fatalf("SegmentExpiry: %v", err)
	}
	if len(ranges) != 1 || ranges[0].Through != 4 || len(precise) != 0 {
		t.Fatalf("ranges = %+v, precise = %v, want one range ending at 4", ranges, precise)
	}
}

func TestSegmentExpiryRefusesUninterpretableEvidence(t *testing.T) {
	cases := []struct {
		name  string
		items []ExpiryItem
		max   int64
		now   int64
		want  error
	}{
		{"zero sequence", []ExpiryItem{{Seq: 0, ExpiresAtMs: 1000, PolicyVersion: 1}}, 10, 1000, ErrExpiryRangeInvalid},
		{"zero deadline", []ExpiryItem{{Seq: 1, ExpiresAtMs: 0, PolicyVersion: 1}}, 10, 1000, ErrExpiryRangeInvalid},
		{"zero version", []ExpiryItem{{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 0}}, 10, 1000, ErrExpiryRangeInvalid},
		{"duplicate sequence", []ExpiryItem{{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 1}, {Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 1}}, 10, 1000, ErrExpiryRangeInvalid},
		{"unsorted", []ExpiryItem{{Seq: 2, ExpiresAtMs: 1000, PolicyVersion: 1}, {Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 1}}, 10, 1000, ErrExpiryRangeInvalid},
		{"beyond authority", []ExpiryItem{{Seq: 11, ExpiresAtMs: 1000, PolicyVersion: 1}}, 10, 1000, ErrExpiryRangeBeyondAuthority},
		{"zero max seq", []ExpiryItem{{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 1}}, 0, 1000, ErrExpiryRangeInvalid},
		{"zero clock", []ExpiryItem{{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 1}}, 10, 0, ErrExpiryRangeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := SegmentExpiry(tc.items, tc.max, tc.now); !errors.Is(err, tc.want) {
				t.Fatalf("SegmentExpiry = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSegmentExpiryOnEmptyInput(t *testing.T) {
	ranges, precise, err := SegmentExpiry(nil, 10, 1000)
	if err != nil {
		t.Fatalf("SegmentExpiry = %v, want nil", err)
	}
	if len(ranges) != 0 || len(precise) != 0 {
		t.Fatalf("ranges = %+v, precise = %v, want none", ranges, precise)
	}
}

func TestSegmentedRangesPassValidation(t *testing.T) {
	items := []ExpiryItem{
		{Seq: 1, ExpiresAtMs: 1000, PolicyVersion: 2},
		{Seq: 2, ExpiresAtMs: 1000, PolicyVersion: 2},
		{Seq: 3, ExpiresAtMs: 900, PolicyVersion: 2},
		{Seq: 4, ExpiresAtMs: 900, PolicyVersion: 2},
		{Seq: 5, ExpiresAtMs: 900, PolicyVersion: 2},
	}
	ranges, precise, err := SegmentExpiry(items, 10, 1000)
	if err != nil {
		t.Fatalf("SegmentExpiry: %v", err)
	}
	if len(precise) != 0 {
		t.Fatalf("precise = %v, want none", precise)
	}
	bySeq := make(map[int64]ExpiryItem, len(items))
	for _, item := range items {
		bySeq[item.Seq] = item
	}
	for _, r := range ranges {
		segment := make([]ExpiryItem, 0, r.Through-r.From+1)
		for seq := r.From; seq <= r.Through; seq++ {
			item, ok := bySeq[seq]
			if !ok {
				t.Fatalf("range %+v covers a sequence without evidence", r)
			}
			segment = append(segment, item)
		}
		ev := ExpiryRangeEvidence{
			ConversationID:      "c1",
			PolicyVersion:       segment[0].PolicyVersion,
			AuthoritativeMaxSeq: 10,
			From:                r.From,
			Through:             r.Through,
			Items:               segment,
		}
		if err := ValidateExpiryRange(ev, 1000); err != nil {
			t.Fatalf("a produced range %+v failed validation: %v", r, err)
		}
	}
}
