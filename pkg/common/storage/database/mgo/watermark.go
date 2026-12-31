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
	"math"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
	"go.mongodb.org/mongo-driver/bson"
)

// validateWatermarkNonNegative rejects values that can never be a stored
// watermark. Zero stays legal because it is a semantic sentinel (unset / no
// upper limit). The -1 sentinel the removed ClearUserConversationMsg path
// used no longer reaches the storage layer: that entry is refused and writes
// no watermark at all.
func validateWatermarkNonNegative(seq int64) error {
	if seq < 0 {
		return database.ErrWatermarkInvalid.WrapMsg("watermark must not be negative", "seq", seq)
	}
	return nil
}

// validateMinSeqBound rejects a min_seq that would hide messages the
// conversation has already allocated. The visible range is the closed interval
// [min_seq, max_seq], so min_seq = max_seq + 1 is the legal empty range.
func validateMinSeqBound(seq, conversationMaxSeq int64) error {
	if conversationMaxSeq == math.MaxInt64 {
		return nil
	}
	if seq > conversationMaxSeq+1 {
		return database.ErrWatermarkOutOfRange.WrapMsg("min_seq exceeds conversation max_seq + 1", "seq", seq, "maxSeq", conversationMaxSeq)
	}
	return nil
}

// validateUserMaxSeqBound rejects a per-user max_seq above the conversation
// high watermark. Zero means "no upper limit" and is always legal; lowering or
// resetting the value is legal because kick / leave / join rewrites it.
func validateUserMaxSeqBound(seq, conversationMaxSeq int64) error {
	if seq == 0 {
		return nil
	}
	if seq > conversationMaxSeq {
		return database.ErrWatermarkOutOfRange.WrapMsg("user max_seq exceeds conversation max_seq", "seq", seq, "maxSeq", conversationMaxSeq)
	}
	return nil
}

func seqUserIdentityFilter(conversationID, userID string) bson.M {
	return bson.M{
		"user_id":         userID,
		"conversation_id": conversationID,
	}
}

func seqConversationIdentityFilter(conversationID string) bson.M {
	return bson.M{
		"conversation_id": conversationID,
	}
}

// monotonicMinSeqUpdate builds the single atomic statement that advances a
// min_seq watermark. The database decides monotonicity: $max only raises the
// stored value, so a stale or concurrent writer can never move the watermark
// backwards, and a document that does not exist yet is created by the same
// statement. A request equal to or lower than the stored value matches the
// document and changes nothing, which is an idempotent no-op rather than an
// error.
//
// insert must not contain min_seq: MongoDB rejects an update that writes the
// same path through two operators.
func monotonicMinSeqUpdate(seq int64, insert bson.M) bson.M {
	return bson.M{
		"$max":         bson.M{"min_seq": seq},
		"$setOnInsert": insert,
	}
}
