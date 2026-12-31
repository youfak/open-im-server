// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package retention

import (
	"context"
	"errors"
	"testing"
)

// TestResolveRefusesAnUninterpretableAuthoritativeRecord guards the branch of
// Cache.Resolve that runs after the authoritative body read: the store
// answered with a record whose conversation and version both agree with the
// probe, but the record cannot be interpreted.
//
// The result must be UNKNOWN (data corruption), never a confirmed policy and
// never DISABLED, and nothing may be cached: a later authoritative answer must
// be read again and must be able to succeed.
func TestResolveRefusesAnUninterpretableAuthoritativeRecord(t *testing.T) {
	ctx := context.Background()
	f := newFakeReader()
	broken := validPolicy()
	// An enabled policy without a usable window cannot be interpreted.
	broken.TTLSeconds = 0
	f.policy = broken
	f.version = broken.PolicyVersion
	c := NewCache(f)

	p, err := c.Resolve(ctx, "c1")
	if err == nil {
		t.Fatalf("Resolve with an uninterpretable authoritative record returned %+v, want an error", p)
	}
	if !errors.Is(err, ErrUnreadableRecord) {
		t.Fatalf("Resolve error = %v, want ErrUnreadableRecord", err)
	}
	if p.ConversationID != "" || p.PolicyVersion != 0 {
		t.Fatalf("Resolve returned a policy alongside the error: %+v", p)
	}
	state, failure := ClassifyPolicy(p, err)
	if state != PolicyStateUnknown {
		t.Fatalf("state = %v, want UNKNOWN", state)
	}
	if failure != PolicyFailureCorruption {
		t.Fatalf("failure = %v, want corruption", failure)
	}

	// Nothing may have been cached: once the store answers with a record that
	// can be interpreted, the authoritative body must be read again.
	f.policy = validPolicy()
	fixed, err := c.Resolve(ctx, "c1")
	if err != nil {
		t.Fatalf("Resolve after the store answered with an interpretable record: %v", err)
	}
	if fixed.PolicyVersion != f.policy.PolicyVersion || fixed.TTLSeconds != f.policy.TTLSeconds {
		t.Fatalf("Resolve returned %+v, want the authoritative record %+v", fixed, f.policy)
	}
	if f.getCalls != 2 {
		t.Fatalf("authoritative body reads = %d, want 2: the uninterpretable record must not be cached", f.getCalls)
	}
}
