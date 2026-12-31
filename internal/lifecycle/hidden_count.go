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
	"math"
	"sort"
)

// seqInterval is one inclusive sequence interval.
type seqInterval struct {
	from    int64
	through int64
}

// mergeIntervals sorts and merges overlapping or adjacent intervals.
func mergeIntervals(intervals []seqInterval) []seqInterval {
	if len(intervals) == 0 {
		return nil
	}
	sorted := make([]seqInterval, len(intervals))
	copy(sorted, intervals)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].from != sorted[j].from {
			return sorted[i].from < sorted[j].from
		}
		return sorted[i].through < sorted[j].through
	})
	merged := make([]seqInterval, 0, len(sorted))
	for _, iv := range sorted {
		if len(merged) == 0 {
			merged = append(merged, iv)
			continue
		}
		last := &merged[len(merged)-1]
		if last.through == math.MaxInt64 || iv.from <= last.through+1 {
			if iv.through > last.through {
				last.through = iv.through
			}
			continue
		}
		merged = append(merged, iv)
	}
	return merged
}

// countHiddenUnion counts the distinct sequences covered by the range
// intervals or the hidden single sequences. A sequence covered by both is
// counted once.
func countHiddenUnion(intervals []seqInterval, singles []int64) int64 {
	merged := mergeIntervals(intervals)
	var total int64
	for _, iv := range merged {
		total += iv.through - iv.from + 1
	}
	if len(singles) == 0 {
		return total
	}
	sorted := make([]int64, len(singles))
	copy(sorted, singles)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for i, seq := range sorted {
		if i > 0 && seq == sorted[i-1] {
			continue
		}
		if coveredByIntervals(merged, seq) {
			continue
		}
		total++
	}
	return total
}

func coveredByIntervals(merged []seqInterval, seq int64) bool {
	lo, hi := 0, len(merged)-1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		switch {
		case seq < merged[mid].from:
			hi = mid - 1
		case seq > merged[mid].through:
			lo = mid + 1
		default:
			return true
		}
	}
	return false
}
