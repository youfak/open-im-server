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

package startrpc

import (
	"strings"
	"sync"
)

// The process-wide rate limiter and circuit breaker are applied to every method
// of the gRPC server a process builds. A process that serves more than one
// domain therefore gives every domain the SAME budget, and a domain whose
// calls are slow or failing can exhaust the budget of the domain next to it.
//
// A domain that enforces a budget of its own declares itself here, and the
// shared budget no longer counts its calls. The declaration is only safe
// because such a domain always enforces a ceiling of its own: the process entry
// declares it after the domain reported that it was registered, and the domain
// itself never runs without its own in-flight ceiling.
var (
	selfBudgetedMu       sync.RWMutex
	selfBudgetedPrefixes []string
)

// ExcludeFromSharedBudget declares that the domains behind these full-method
// prefixes enforce a rate limit and a failure budget of their own, so their
// calls must not consume the budget of the other domains of this process.
//
// A prefix is the full method name up to and including the last slash, for
// example "/openim.attachment.AttachmentService/". An empty prefix, or one that
// does not start with a slash, is refused: a malformed declaration must never
// silently exempt everything.
//
// It must be called during start-up, before the process serves requests.
func ExcludeFromSharedBudget(fullMethodPrefixes ...string) {
	clean := make([]string, 0, len(fullMethodPrefixes))
	for _, p := range fullMethodPrefixes {
		if p == "" || !strings.HasPrefix(p, "/") {
			continue
		}
		clean = append(clean, p)
	}
	selfBudgetedMu.Lock()
	defer selfBudgetedMu.Unlock()
	selfBudgetedPrefixes = append(selfBudgetedPrefixes, clean...)
}

// sharedBudgetExempt reports whether fullMethod belongs to a domain that
// enforces a budget of its own.
func sharedBudgetExempt(fullMethod string) bool {
	selfBudgetedMu.RLock()
	defer selfBudgetedMu.RUnlock()
	for _, p := range selfBudgetedPrefixes {
		if strings.HasPrefix(fullMethod, p) {
			return true
		}
	}
	return false
}
