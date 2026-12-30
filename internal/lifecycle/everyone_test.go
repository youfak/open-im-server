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

// A caller without a user view must never receive a message deleted for
// everybody, and must never decide another account private deletion.
func TestHiddenForEveryoneIgnoresAPrivateDeletion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forMe("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, forEveryone("op2", 2)); err != nil {
		t.Fatalf("append: %v", err)
	}
	hidden, err := s.HiddenForEveryone(ctx, "c1", []int64{1, 2, 3})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if hidden[1] {
		t.Fatalf("a private deletion must not be decided for a caller without a user view")
	}
	if !hidden[2] {
		t.Fatalf("a message deleted for everybody must never be returned")
	}
	if hidden[3] {
		t.Fatalf("an untouched message must stay visible")
	}
}

func TestHiddenForEveryoneCoversARangeDeletedForEverybody(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForEveryone("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := s.Append(ctx, clearForMe("op2", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	hidden, err := s.HiddenForEveryone(ctx, "c1", []int64{1, 50, 100, 101})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	for _, seq := range []int64{1, 50, 100} {
		if !hidden[seq] {
			t.Fatalf("seq %d of a history cleared for everybody must be hidden", seq)
		}
	}
	if hidden[101] {
		t.Fatalf("a message after the range must stay visible")
	}
}

func TestHiddenForEveryoneIgnoresAPrivateRange(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, clearForMe("op1", 1, 100)); err != nil {
		t.Fatalf("append: %v", err)
	}
	hidden, err := s.HiddenForEveryone(ctx, "c1", []int64{1, 50, 100})
	if err != nil {
		t.Fatalf("hidden: %v", err)
	}
	if len(hidden) != 0 {
		t.Fatalf("a private clear must not be decided for a caller without a user view, got %v", hidden)
	}
}

func TestHiddenForEveryoneRefusesAnUnreadableRange(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	s.ranges = append(s.ranges, RangeTombstone{ConversationID: "c1", From: 0, Through: 0, Scope: ScopeForEveryone})
	if _, err := s.HiddenForEveryone(ctx, "c1", []int64{7}); !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("an unreadable range must make the ledger refuse, got %v", err)
	}
}

func TestHiddenForEveryoneRejectsInvalidArguments(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.HiddenForEveryone(ctx, "", []int64{1}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a missing conversation must be refused, got %v", err)
	}
	if _, err := s.HiddenForEveryone(ctx, "c1", []int64{0}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("a non positive sequence must be refused, got %v", err)
	}
	empty, err := s.HiddenForEveryone(ctx, "c1", nil)
	if err != nil {
		t.Fatalf("an empty sequence list must not fail: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("an empty sequence list must return an empty map")
	}
}
