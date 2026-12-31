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

import "errors"

// Errors of the expiry range judgement. A caller must refuse the whole batch
// on any of them: a range tombstone that hides a message which is not due
// cannot be undone.
var (
	// ErrExpiryRangeInvalid means the evidence is missing or malformed.
	ErrExpiryRangeInvalid = errors.New("lifecycle: expiry range evidence is invalid")
	// ErrExpiryRangeIncomplete means the evidence does not cover every sequence
	// of the range, so a gap could hide a message nobody proved to be due.
	ErrExpiryRangeIncomplete = errors.New("lifecycle: expiry range does not cover every sequence")
	// ErrExpiryRangePolicyMismatch means the range mixes policy versions.
	ErrExpiryRangePolicyMismatch = errors.New("lifecycle: expiry range mixes policy versions")
	// ErrExpiryRangeNotDue means at least one message of the range is not due.
	ErrExpiryRangeNotDue = errors.New("lifecycle: expiry range contains a message that is not due")
	// ErrExpiryRangeBeyondAuthority means the range exceeds the authoritative
	// maximum sequence of the conversation.
	ErrExpiryRangeBeyondAuthority = errors.New("lifecycle: expiry range exceeds the authoritative maximum sequence")
	// ErrExpiryRangeMixedDeadlines means the range mixes expiry deadlines, so it
	// must be split or written as precise tombstones.
	ErrExpiryRangeMixedDeadlines = errors.New("lifecycle: expiry range mixes expiry deadlines")
)

// ExpiryItem is the authoritative expiry evidence of one message.
type ExpiryItem struct {
	Seq           int64
	ExpiresAtMs   int64
	PolicyVersion int64
}

// ExpiryRangeEvidence is the server resolved evidence of one candidate range
// tombstone for scheduled expiry. Every field comes from server state: the
// items from the stored message expiry records, the maximum sequence from the
// server sequence counter and the clock from the server.
type ExpiryRangeEvidence struct {
	ConversationID      string
	PolicyVersion       int64
	AuthoritativeMaxSeq int64
	From                int64
	Through             int64
	Items               []ExpiryItem
}

// ValidateExpiryRange decides whether one range tombstone may be written for a
// scheduled expiry.
//
// A range tombstone is only allowed when the range is contiguous, covers
// exactly the sequences it claims, stays inside the authoritative maximum
// sequence, carries one single policy version, carries one single deadline,
// and every message of it is already due. Anything else must be refused, or
// split into precise tombstones by the caller: a range record hides everything
// inside it, including a message that is not due or a message kept on purpose.
//
// The judgement is pure and fail closed. It never widens a range and never
// extends it to the maximum expired sequence.
func ValidateExpiryRange(ev ExpiryRangeEvidence, nowMs int64) error {
	if ev.ConversationID == "" || ev.PolicyVersion <= 0 || ev.AuthoritativeMaxSeq <= 0 || nowMs <= 0 {
		return ErrExpiryRangeInvalid
	}
	if ev.From <= 0 || ev.Through < ev.From {
		return ErrExpiryRangeInvalid
	}
	if ev.Through > ev.AuthoritativeMaxSeq {
		return ErrExpiryRangeBeyondAuthority
	}
	if int64(len(ev.Items)) != ev.Through-ev.From+1 {
		return ErrExpiryRangeIncomplete
	}
	for idx, item := range ev.Items {
		if item.Seq != ev.From+int64(idx) {
			return ErrExpiryRangeIncomplete
		}
		if item.ExpiresAtMs <= 0 || item.PolicyVersion <= 0 {
			return ErrExpiryRangeInvalid
		}
		if item.PolicyVersion != ev.PolicyVersion {
			return ErrExpiryRangePolicyMismatch
		}
		if item.ExpiresAtMs > nowMs {
			return ErrExpiryRangeNotDue
		}
		if item.ExpiresAtMs != ev.Items[0].ExpiresAtMs {
			return ErrExpiryRangeMixedDeadlines
		}
	}
	return nil
}

// SegmentExpiry splits a scanned set of authoritative expiry records into the
// range tombstones and the precise tombstones a scheduler may write.
//
// A range is only produced for a run of consecutive sequences that are all
// due, all produced by one policy version and all carry one single deadline.
// Everything else that is due becomes a precise tombstone, and anything that
// is not due is never included. A gap in the sequence numbers, a policy
// switch and a different deadline all end the current run.
//
// The function never extends a range beyond the sequences it was given and
// never beyond the authoritative maximum sequence: clearing everything up to
// the highest expired sequence is exactly what it must not do.
//
// It fails closed on evidence it cannot interpret: an item without a sequence,
// without a deadline or without a policy version, an unsorted or duplicated
// sequence, and a sequence beyond the authoritative maximum all abort the
// whole segmentation.
func SegmentExpiry(items []ExpiryItem, authoritativeMaxSeq int64, nowMs int64) ([]SeqRange, []int64, error) {
	if authoritativeMaxSeq <= 0 || nowMs <= 0 {
		return nil, nil, ErrExpiryRangeInvalid
	}
	if len(items) == 0 {
		return nil, nil, nil
	}
	prev := int64(0)
	for idx, item := range items {
		if item.Seq <= 0 || item.ExpiresAtMs <= 0 || item.PolicyVersion <= 0 {
			return nil, nil, ErrExpiryRangeInvalid
		}
		if idx > 0 && item.Seq <= prev {
			return nil, nil, ErrExpiryRangeInvalid
		}
		if item.Seq > authoritativeMaxSeq {
			return nil, nil, ErrExpiryRangeBeyondAuthority
		}
		prev = item.Seq
	}

	ranges := make([]SeqRange, 0)
	precise := make([]int64, 0)
	runStart, runEnd, runVersion, runDeadline, runLen := int64(0), int64(0), int64(0), int64(0), 0
	flush := func() {
		if runLen == 0 {
			return
		}
		if runLen >= 2 {
			ranges = append(ranges, SeqRange{From: runStart, Through: runEnd})
		} else {
			precise = append(precise, runStart)
		}
		runLen = 0
	}
	for _, item := range items {
		if item.ExpiresAtMs > nowMs {
			// Not due: it is never part of a range and never a precise target.
			flush()
			continue
		}
		if runLen > 0 && item.Seq == runEnd+1 && item.PolicyVersion == runVersion && item.ExpiresAtMs == runDeadline {
			runEnd = item.Seq
			runLen++
			continue
		}
		flush()
		runStart, runEnd = item.Seq, item.Seq
		runVersion, runDeadline = item.PolicyVersion, item.ExpiresAtMs
		runLen = 1
	}
	flush()
	return ranges, precise, nil
}
