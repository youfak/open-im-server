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

package e2ee

// This file pins the invariant the lazy creation of the per-device key
// package limiters must keep. Both limiters are created on first use, so
// concurrent first calls must still end up sharing one limiter: two callers
// that each create a limiter would both race on the field and multiply the
// effective rate limit of the process.
//
// A single round of concurrent first calls does not reliably expose a lost
// limiter, so every test below repeats the race over many fresh servers.
// The reliable detector for the unsynchronised field access itself stays the
// race detector; these tests assert the observable consequence.

import (
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

const (
	limiterRounds   = 300
	limiterCallers  = 32
	limiterPerMinut = 5
)

func newLimiterTestServer(uploads, fetches int) *deviceServer {
	return &deviceServer{config: &Config{RpcConfig: config.E2EE{
		KeyPackageUploadsPerMinute: uploads,
		KeyPackageFetchesPerMinute: fetches,
	}}}
}

// TestConcurrentFirstLimiterAccessSharesOneInstance asserts that every
// caller of one server receives the same upload limiter and the same fetch
// limiter, and that the two limiters stay separate from each other.
func TestConcurrentFirstLimiterAccessSharesOneInstance(t *testing.T) {
	for round := 0; round < limiterRounds; round++ {
		s := newLimiterTestServer(limiterPerMinut, limiterPerMinut)

		upload := make([]*keyPackageLimiter, limiterCallers)
		fetch := make([]*keyPackageLimiter, limiterCallers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < limiterCallers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				upload[i] = s.uploadLimiter(int64(1000 + i))
				fetch[i] = s.fetchLimiter(int64(1000 + i))
			}(i)
		}
		close(start)
		wg.Wait()

		for i := 1; i < limiterCallers; i++ {
			if upload[i] != upload[0] {
				t.Fatalf("round %d: caller %d received a different upload limiter: %p vs %p", round, i, upload[i], upload[0])
			}
			if fetch[i] != fetch[0] {
				t.Fatalf("round %d: caller %d received a different fetch limiter: %p vs %p", round, i, fetch[i], fetch[0])
			}
		}
		if upload[0] == nil || fetch[0] == nil {
			t.Fatalf("round %d: both limiters must exist after the first call", round)
		}
		if upload[0] == fetch[0] {
			t.Fatalf("round %d: the upload and the fetch limiter must stay separate", round)
		}
	}
}

// TestSharedLimiterAdmitsExactlyTheConfiguredLimitUnderConcurrency asserts
// that a shared limiter still enforces its configured budget when every
// caller arrives at once: a lost limiter would admit more than the limit.
func TestSharedLimiterAdmitsExactlyTheConfiguredLimitUnderConcurrency(t *testing.T) {
	for round := 0; round < limiterRounds; round++ {
		s := newLimiterTestServer(limiterPerMinut, limiterPerMinut)

		admitted := make([]bool, limiterCallers)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < limiterCallers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				admitted[i] = s.uploadLimiter(1000).allow("user-1/device-1", 1000)
			}(i)
		}
		close(start)
		wg.Wait()

		allowed := 0
		for _, ok := range admitted {
			if ok {
				allowed++
			}
		}
		if allowed != limiterPerMinut {
			t.Fatalf("round %d: one shared limiter must admit exactly %d requests in one window, got %d", round, limiterPerMinut, allowed)
		}
	}
}
