package model

import "testing"

// TestGetLimitForSingleDocIncludesTheTargetSlot pins the scan-count semantics
// approved by DEC-81 B14: the value is the number of array slots to scan and
// must include the target slot itself, so a sequence that is a multiple of the
// per-document slot count no longer yields 0 and no longer skips the document.
func TestGetLimitForSingleDocIncludesTheTargetSlot(t *testing.T) {
	if singleGocMsgNum != 100 {
		t.Fatalf("this test pins a per-document slot count of 100, got %d", singleGocMsgNum)
	}
	m := &MsgDocModel{}
	for _, seq := range []int64{1, 2, 99, 100, 101, 199, 200, 201, 1000, 1001} {
		want := (seq-1)%100 + 1
		if got := m.GetLimitForSingleDoc(seq); got != want {
			t.Errorf("GetLimitForSingleDoc(%d) = %d, want %d", seq, got, want)
		}
	}
}

// TestGetLimitForSingleDocCoversTheTargetSlotIndex pins that the scan count is
// exactly one more than the target slot index, so the aggregation limit can
// never stop before the target slot.
func TestGetLimitForSingleDocCoversTheTargetSlotIndex(t *testing.T) {
	m := &MsgDocModel{}
	for _, seq := range []int64{1, 99, 100, 101, 199, 200, 201} {
		if got, want := m.GetLimitForSingleDoc(seq), m.GetMsgIndex(seq)+1; got != want {
			t.Errorf("seq %d: limit = %d, want target index + 1 = %d", seq, got, want)
		}
	}
}

// TestGetLimitForSingleDocKeepsInvalidSequencesUnchanged pins that an invalid
// sequence keeps the previous return value, so this change does not alter the
// behaviour of invalid input.
func TestGetLimitForSingleDocKeepsInvalidSequencesUnchanged(t *testing.T) {
	m := &MsgDocModel{}
	for _, seq := range []int64{0, -1, -99, -100} {
		if got, want := m.GetLimitForSingleDoc(seq), seq%singleGocMsgNum; got != want {
			t.Errorf("seq %d: limit = %d, want the unchanged %d", seq, got, want)
		}
	}
}
