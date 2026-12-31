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
	"sync"
)

// MemoryStore is the in-memory authoritative store. It exists so the rules can
// be asserted without a database; it is not a production store, because it
// loses every policy when the process exits.
type MemoryStore struct {
	mu      sync.Mutex
	current map[string]Policy
	history map[string][]Policy
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		current: make(map[string]Policy),
		history: make(map[string][]Policy),
	}
}

// Get implements Reader.
func (s *MemoryStore) Get(_ context.Context, conversationID string) (Policy, error) {
	if conversationID == "" {
		return Policy{}, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.current[conversationID]
	if !ok {
		return Policy{}, ErrNotFound
	}
	return readable(conversationID, p)
}

// Version implements Reader. It returns ErrNotFound when the conversation
// has no policy; under DEC-23 a missing record is UNKNOWN, never DISABLED, so
// a zero version is never returned as a successful answer.
func (s *MemoryStore) Version(_ context.Context, conversationID string) (int64, error) {
	if conversationID == "" {
		return 0, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.current[conversationID]
	if !ok {
		return 0, ErrNotFound
	}
	if _, err := readable(conversationID, p); err != nil {
		return 0, err
	}
	return p.PolicyVersion, nil
}

// Apply implements Store. The version comparison and the write happen under
// one lock, so two concurrent changes can never both win.
func (s *MemoryStore) Apply(_ context.Context, c Change) (Policy, error) {
	if err := c.validate(); err != nil {
		return Policy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current, exists := s.current[c.ConversationID]
	nextVersion := int64(1)
	previousBoundary := int64(0)
	if exists {
		if c.ExpectedVersion != current.PolicyVersion {
			return Policy{}, ErrVersionConflict
		}
		nextVersion = current.PolicyVersion + 1
		previousBoundary = current.EffectiveFromSeq
	} else if c.ExpectedVersion != 0 {
		return Policy{}, ErrVersionConflict
	}

	// An equal boundary is allowed: no message was accepted since the previous
	// version, so the new version governs nothing new and nothing already
	// recorded is rewritten. This relies on the caller passing the real
	// authoritative maximum sequence; a store that can read it itself must
	// resolve it instead of trusting the caller.
	boundary := c.AuthoritativeMaxSeq + 1
	if boundary < previousBoundary {
		return Policy{}, ErrBoundaryMovedBackwards
	}

	p := Policy{
		ConversationID:   c.ConversationID,
		ConversationKind: c.ConversationKind,
		Enabled:          c.Enabled,
		Mode:             c.Mode,
		TTLSeconds:       c.TTLSeconds,
		PolicyVersion:    nextVersion,
		EffectiveFromSeq: boundary,
		ActorUserID:      c.ActorUserID,
		UpdatedAtMs:      c.NowMs,
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}

	s.current[c.ConversationID] = p
	s.history[c.ConversationID] = append(s.history[c.ConversationID], p)
	return p, nil
}

// History returns a copy of every stored version of one conversation, oldest
// first. It exists so a test can assert that the content of an already stored
// version never changes.
func (s *MemoryStore) History(conversationID string) []Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := s.history[conversationID]
	out := make([]Policy, len(stored))
	copy(out, stored)
	return out
}

// readOnly is the restricted view handed to the message service. It has no
// write method, so holding it cannot modify a conversation policy.
type readOnly struct {
	inner *MemoryStore
}

// ReadOnly returns the restricted read-only view of this store.
func (s *MemoryStore) ReadOnly() Reader { return readOnly{inner: s} }

// Get implements Reader.
func (r readOnly) Get(ctx context.Context, conversationID string) (Policy, error) {
	return r.inner.Get(ctx, conversationID)
}

// Version implements Reader.
func (r readOnly) Version(ctx context.Context, conversationID string) (int64, error) {
	return r.inner.Version(ctx, conversationID)
}

// Governing implements GoverningReader: it resolves the version that
// governs one sequence from the stored version history.
func (s *MemoryStore) Governing(_ context.Context, conversationID string, seq int64) (Policy, error) {
	if conversationID == "" || seq <= 0 {
		return Policy{}, ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, found := governingVersion(s.history[conversationID], seq)
	return resolveGoverning(conversationID, seq, p, found)
}

// governingReadOnly is the restricted view handed to the message service
// when it must resolve the governing version of a sequence. It has no write
// method, so holding it cannot modify a conversation policy.
type governingReadOnly struct {
	inner *MemoryStore
}

// GoverningReadOnly returns the restricted read-only view that can also
// resolve the governing version of a sequence.
func (s *MemoryStore) GoverningReadOnly() GoverningReader {
	return governingReadOnly{inner: s}
}

// Get implements Reader.
func (r governingReadOnly) Get(ctx context.Context, conversationID string) (Policy, error) {
	return r.inner.Get(ctx, conversationID)
}

// Version implements Reader.
func (r governingReadOnly) Version(ctx context.Context, conversationID string) (int64, error) {
	return r.inner.Version(ctx, conversationID)
}

// Governing implements GoverningReader.
func (r governingReadOnly) Governing(ctx context.Context, conversationID string, seq int64) (Policy, error) {
	return r.inner.Governing(ctx, conversationID, seq)
}
