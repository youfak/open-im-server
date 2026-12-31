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

package retention

import (
	"context"
	"errors"
	"sync"
)

// Cache is a version aware policy cache.
//
// It exists to keep the message service from reading the authoritative store
// for every message, and it is deliberately unable to answer on its own:
//
//   - Resolve ALWAYS probes the authoritative version first, so a stale entry
//     can never be the only basis of a decision;
//   - an entry is only returned when its version still equals the
//     authoritative version, and because the content of one version never
//     changes, such an entry carries the authoritative content;
//   - a probe error, a store inconsistency or an uninterpretable record fails
//     closed: nothing is returned and nothing is deleted, and the caller sees
//     UNKNOWN rather than a disabled policy;
//   - Authoritative bypasses the cache entirely and is what a deletion path
//     must use.
//
// This reference cache is unbounded and keeps no wall clock of its own: it
// never decides anything on age, only on the authoritative version. A
// production cache must bound its entries, and it must keep the version probe
// and the fail closed behaviour unchanged.
type Cache struct {
	inner   Reader
	mu      sync.Mutex
	entries map[string]Policy
}

// NewCache returns a cache over an authoritative reader. A nil reader makes
// every call fail closed.
func NewCache(inner Reader) *Cache {
	return &Cache{inner: inner, entries: make(map[string]Policy)}
}

// Authoritative reads the policy from the authoritative store, bypassing the
// cache. A deletion path must use this, never a cached entry.
func (c *Cache) Authoritative(ctx context.Context, conversationID string) (Policy, error) {
	if c == nil || c.inner == nil {
		return Policy{}, ErrNotConfigured
	}
	if conversationID == "" {
		return Policy{}, ErrInvalidArgument
	}
	p, err := c.inner.Get(ctx, conversationID)
	if err != nil {
		return Policy{}, err
	}
	// A record that belongs to another conversation, or one that cannot be
	// interpreted, is not this conversation's policy: it is UNKNOWN (data
	// corruption), never a confirmed policy.
	return readable(conversationID, p)
}

// Resolve returns the policy of one conversation after verifying the cached
// version against the authoritative version.
func (c *Cache) Resolve(ctx context.Context, conversationID string) (Policy, error) {
	if c == nil || c.inner == nil {
		return Policy{}, ErrNotConfigured
	}
	if conversationID == "" {
		return Policy{}, ErrInvalidArgument
	}
	// The authoritative version is always probed. A probe failure must never
	// fall back to a cached entry: that is exactly the "delete on a possibly
	// stale cache" case the maintainer forbade.
	version, err := c.inner.Version(ctx, conversationID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// The policy is gone: the result is UNKNOWN (missing), never
			// DISABLED, and no stale entry may stay behind.
			c.Invalidate(conversationID)
		}
		return Policy{}, err
	}
	if version < 0 {
		// A negative version is a damaged record, not an absent policy.
		c.Invalidate(conversationID)
		return Policy{}, ErrUnreadableRecord
	}
	if version == 0 {
		// Zero is not a stored version. A reader that answers zero instead of
		// ErrNotFound cannot confirm a policy: UNKNOWN (missing), never
		// DISABLED.
		c.Invalidate(conversationID)
		return Policy{}, ErrNotFound
	}

	c.mu.Lock()
	cached, ok := c.entries[conversationID]
	c.mu.Unlock()
	if ok && cached.PolicyVersion == version && cached.ConversationID == conversationID {
		if err := cached.Validate(); err == nil {
			return cached, nil
		}
		// A cached record that cannot be interpreted is evicted and re-read.
		c.Invalidate(conversationID)
	}

	p, err := c.inner.Get(ctx, conversationID)
	if err != nil {
		return Policy{}, err
	}
	if p.ConversationID != conversationID {
		// The store answered with another conversation's policy. Refuse and
		// cache nothing: this is exactly the case where guessing would delete
		// messages under the wrong authority.
		return Policy{}, ErrUnreadableRecord
	}
	if p.PolicyVersion != version {
		// Two authoritative answers disagree. Refuse instead of guessing.
		return Policy{}, ErrUnreadableRecord
	}
	if err := p.Validate(); err != nil {
		// The store answered with a record that cannot be interpreted: data
		// corruption, UNKNOWN, never DISABLED.
		return Policy{}, wrapUnreadableRecord(err)
	}
	c.mu.Lock()
	c.entries[conversationID] = p
	c.mu.Unlock()
	return p, nil
}

// Invalidate drops the cached entry of one conversation.
func (c *Cache) Invalidate(conversationID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, conversationID)
	c.mu.Unlock()
}

// InvalidateAll drops every cached entry.
func (c *Cache) InvalidateAll() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.entries = make(map[string]Policy)
	c.mu.Unlock()
}
