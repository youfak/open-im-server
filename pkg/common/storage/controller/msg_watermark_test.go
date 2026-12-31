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

package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database"
)

// fakeSeqConversationCache satisfies cache.SeqConversationCache. GetMinSeq
// reports a stale high value to prove SetMinSeq no longer trusts the cache to
// decide monotonicity.
type fakeSeqConversationCache struct {
	setCalls []int64
	setErr   error
	getCalls int
}

func (f *fakeSeqConversationCache) Malloc(context.Context, string, int64) (int64, error) {
	return 0, nil
}

func (f *fakeSeqConversationCache) GetMaxSeq(context.Context, string) (int64, error) {
	return 0, nil
}

func (f *fakeSeqConversationCache) SetMinSeq(_ context.Context, _ string, seq int64) error {
	f.setCalls = append(f.setCalls, seq)
	return f.setErr
}

func (f *fakeSeqConversationCache) GetMinSeq(context.Context, string) (int64, error) {
	f.getCalls++
	return 9999, nil
}

func (f *fakeSeqConversationCache) GetMaxSeqs(context.Context, []string) (map[string]int64, error) {
	return nil, nil
}

func (f *fakeSeqConversationCache) SetMinSeqs(context.Context, map[string]int64) error {
	return nil
}

func (f *fakeSeqConversationCache) GetCacheMaxSeqWithTime(context.Context, []string) (map[string]database.SeqTime, error) {
	return nil, nil
}

func (f *fakeSeqConversationCache) GetMaxSeqsWithTime(context.Context, []string) (map[string]database.SeqTime, error) {
	return nil, nil
}

func (f *fakeSeqConversationCache) GetMaxSeqWithTime(context.Context, string) (database.SeqTime, error) {
	return database.SeqTime{}, nil
}

func TestSetMinSeqDelegatesToStorage(t *testing.T) {
	ctx := context.Background()
	fake := &fakeSeqConversationCache{}
	db := &commonMsgDatabase{seqConversation: fake}

	if err := db.SetMinSeq(ctx, "c1", 11); err != nil {
		t.Fatalf("SetMinSeq: %v", err)
	}
	if len(fake.setCalls) != 1 || fake.setCalls[0] != 11 {
		t.Fatalf("SetMinSeq must reach the storage layer with 11, got calls %v", fake.setCalls)
	}
	if fake.getCalls != 0 {
		t.Fatalf("SetMinSeq must not consult the Redis cache for monotonicity, got %d reads", fake.getCalls)
	}

	boom := errors.New("storage refused watermark")
	fake.setErr = boom
	if err := db.SetMinSeq(ctx, "c1", 12); !errors.Is(err, boom) {
		t.Fatalf("SetMinSeq must propagate the storage error, got %v", err)
	}
}
