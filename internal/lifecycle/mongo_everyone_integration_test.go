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
	"context"
	"errors"
	"testing"
)

func TestMongoHiddenForEveryoneIgnoresAPrivateDeletion(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.Append(ctx, forMe("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 2)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, clearForEveryone("op3", 10, 20)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, clearForMe("op4", 30, 40)); err != nil {
		t.Fatalf("append: %v", err)
	}
	hidden, err := s.HiddenForEveryone(ctx, "c1", []int64{1, 2, 3, 15, 20, 21, 35})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if hidden[1] {
		t.Fatalf("a private deletion must not be decided for a caller without a user view")
	}
	if !hidden[2] || !hidden[15] || !hidden[20] {
		t.Fatalf("everything deleted for everybody must be hidden, got %v", hidden)
	}
	if hidden[3] || hidden[21] || hidden[35] {
		t.Fatalf("an untouched message and a private range must stay visible, got %v", hidden)
	}
}

func TestMongoHiddenForEveryoneRefusesAnUnreadableRange(t *testing.T) {
	ctx := context.Background()
	s := mongoStoreForTest(t)
	if _, err := s.ranges.InsertOne(ctx, rangeDoc{
		ConversationID: "c1",
		FromSeq:        0,
		ThroughSeq:     0,
		Scope:          int32(ScopeForEveryone),
		Reason:         int32(ReasonCleared),
		DeleteVersion:  1,
		DeletedAt:      1700000000000,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := s.HiddenForEveryone(ctx, "c1", []int64{7}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make the ledger refuse, got %v", err)
	}
}
