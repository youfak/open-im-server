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
	"errors"
	"math"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"go.mongodb.org/mongo-driver/bson"
)

func TestWatermarkNonNegative(t *testing.T) {
	for _, seq := range []int64{0, 1, 42} {
		if err := validateWatermarkNonNegative(seq); err != nil {
			t.Fatalf("seq %d must be accepted, got %v", seq, err)
		}
	}
	err := validateWatermarkNonNegative(-1)
	if !errors.Is(err, database.ErrWatermarkInvalid) {
		t.Fatalf("a negative watermark must return ErrWatermarkInvalid, got %v", err)
	}
	if errors.Is(err, database.ErrWatermarkOutOfRange) {
		t.Fatalf("a negative watermark must not be reported as out of range, got %v", err)
	}
}

func TestWatermarkMinSeqBound(t *testing.T) {
	cases := []struct {
		name      string
		seq       int64
		maxSeq    int64
		wantError bool
	}{
		{name: "empty range max+1 is legal", seq: 11, maxSeq: 10},
		{name: "below max is legal", seq: 5, maxSeq: 10},
		{name: "zero is legal", seq: 0, maxSeq: 10},
		{name: "max+1 on empty conversation is legal", seq: 1, maxSeq: 0},
		{name: "max+2 hides future messages", seq: 12, maxSeq: 10, wantError: true},
		{name: "beyond empty conversation", seq: 2, maxSeq: 0, wantError: true},
		{name: "maxint conversation max cannot overflow", seq: math.MaxInt64, maxSeq: math.MaxInt64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMinSeqBound(tc.seq, tc.maxSeq)
			if tc.wantError {
				if !errors.Is(err, database.ErrWatermarkOutOfRange) {
					t.Fatalf("seq %d max %d: want ErrWatermarkOutOfRange, got %v", tc.seq, tc.maxSeq, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("seq %d max %d: unexpected error %v", tc.seq, tc.maxSeq, err)
			}
		})
	}
}

func TestWatermarkUserMaxSeqBound(t *testing.T) {
	cases := []struct {
		name      string
		seq       int64
		maxSeq    int64
		wantError bool
	}{
		{name: "zero means no upper limit", seq: 0, maxSeq: 10},
		{name: "reset to zero without conversation messages", seq: 0, maxSeq: 0},
		{name: "equal to conversation max is legal", seq: 10, maxSeq: 10},
		{name: "below conversation max is legal", seq: 4, maxSeq: 10},
		{name: "above conversation max is out of range", seq: 11, maxSeq: 10, wantError: true},
		{name: "positive value without conversation messages", seq: 1, maxSeq: 0, wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateUserMaxSeqBound(tc.seq, tc.maxSeq)
			if tc.wantError {
				if !errors.Is(err, database.ErrWatermarkOutOfRange) {
					t.Fatalf("seq %d max %d: want ErrWatermarkOutOfRange, got %v", tc.seq, tc.maxSeq, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("seq %d max %d: unexpected error %v", tc.seq, tc.maxSeq, err)
			}
		})
	}
}

func TestWatermarkMonotonicUpdate(t *testing.T) {
	insert := bson.M{"conversation_id": "c1", "max_seq": int64(0)}
	update := monotonicMinSeqUpdate(10, insert)
	raise, ok := update["$max"].(bson.M)
	if !ok {
		t.Fatalf("the update must raise min_seq with $max, got %+v", update)
	}
	if v, ok := raise["min_seq"].(int64); !ok || v != 10 {
		t.Fatalf("expected $max min_seq 10, got %+v", raise)
	}
	if _, ok := update["$set"]; ok {
		t.Fatalf("$max must be the only writer of min_seq, got %+v", update)
	}
	onInsert, ok := update["$setOnInsert"].(bson.M)
	if !ok {
		t.Fatalf("a missing document must be created with $setOnInsert, got %+v", update)
	}
	if _, ok := onInsert["min_seq"]; ok {
		t.Fatalf("$setOnInsert must not write min_seq: MongoDB rejects the conflicting path, got %+v", onInsert)
	}
}
