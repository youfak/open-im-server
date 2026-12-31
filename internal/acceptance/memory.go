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

package acceptance

import (
	"context"
	"sort"
	"sync"
)

// Memory is an in-memory implementation of Ledger.
//
// It exists so the rules of the interface can be exercised by tests without a
// database, and it must enforce exactly the same rules as the Mongo
// implementation. It is not a production ledger: nothing survives a restart,
// and a single process cannot be a deployment.
type Memory struct {
	mu sync.Mutex

	ring KeyRing

	// records is keyed by the marker of the record, so a lookup can find a
	// record written under any recorded key version.
	records map[markerRef]*Record
	// versions is every marker key version this ledger has ever written with.
	versions map[int]int64
}

// NewMemory returns an empty in-memory ledger.
func NewMemory(ring KeyRing) (*Memory, error) {
	if ring == nil {
		return nil, ErrInvalidMarkerKey
	}
	return &Memory{
		ring:     ring,
		records:  make(map[markerRef]*Record),
		versions: make(map[int]int64),
	}, nil
}

func (m *Memory) Accept(ctx context.Context, req AcceptRequest) (*AcceptResult, error) {
	digest, err := normalizeRequest(req)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Every recorded version must resolve before anything is written: a record
	// this process cannot recompute a marker for must never be missed.
	refs, err := m.markersForLocked(req.Key)
	if err != nil {
		return nil, err
	}
	current, err := m.ring.Current()
	if err != nil {
		return nil, err
	}
	if err := validateMarkerKey(current); err != nil {
		return nil, err
	}
	// The version a record is written with must be recorded before the write,
	// so a later lookup can always recompute its marker.
	if _, ok := m.versions[current.Version]; !ok {
		m.versions[current.Version] = req.NowMs
		refs, err = m.markersForLocked(req.Key)
		if err != nil {
			return nil, err
		}
	}
	currentMarker, err := Marker(current, req.Key)
	if err != nil {
		return nil, err
	}

	if existing := m.findLocked(refs); existing != nil {
		return classifyRecord(existing, digest)
	}

	serverMsgID, err := newServerMsgID()
	if err != nil {
		return nil, err
	}
	record := &Record{
		Key:              req.Key,
		AcceptedTime:     req.NowMs,
		ServerMsgID:      serverMsgID,
		EnvelopeDigest:   digest,
		State:            StateAccepted,
		Marker:           currentMarker,
		MarkerKeyVersion: current.Version,
		MarkerEncoding:   MarkerEncodingV1,
		CreatedAt:        req.NowMs,
	}
	m.records[markerRef{version: record.MarkerKeyVersion, marker: record.Marker}] = record
	return &AcceptResult{Record: cloneRecord(record), Created: true}, nil
}

func (m *Memory) Get(ctx context.Context, key Key) (*Record, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	refs, err := m.markersForLocked(key)
	if err != nil {
		return nil, err
	}
	record := m.findLocked(refs)
	if record == nil {
		return nil, ErrNotFound
	}
	return cloneRecord(record), nil
}

func (m *Memory) MarkTerminal(ctx context.Context, key Key, nowMs int64) error {
	if err := validateKey(key); err != nil {
		return err
	}
	if nowMs <= 0 {
		return ErrInvalidRequest
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	refs, err := m.markersForLocked(key)
	if err != nil {
		return err
	}
	record := m.findLocked(refs)
	if record == nil {
		return ErrNotFound
	}
	// A terminal record keeps its first terminal time, and a compacted record
	// is already terminal: neither may change.
	if record.State != StateAccepted {
		return nil
	}
	record.State = StateTerminal
	record.TerminalAt = nowMs
	return nil
}

func (m *Memory) CompactEligible(ctx context.Context, nowMs, minAgeMs int64, limit int) (int, error) {
	if nowMs <= 0 || minAgeMs < 0 || limit <= 0 {
		return 0, ErrInvalidRequest
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cutoff := nowMs - minAgeMs
	candidates := make([]*Record, 0, len(m.records))
	for _, record := range m.records {
		if record.State == StateTerminal && record.TerminalAt <= cutoff {
			candidates = append(candidates, record)
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].TerminalAt != candidates[j].TerminalAt {
			return candidates[i].TerminalAt < candidates[j].TerminalAt
		}
		return candidates[i].Marker < candidates[j].Marker
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	for _, record := range candidates {
		record.Key = Key{}
		record.AcceptedTime = 0
		record.ServerMsgID = ""
		record.EnvelopeDigest = ""
		record.State = StateCompacted
		record.TerminalAt = 0
		record.CompactedAt = nowMs
		record.CreatedAt = 0
	}
	return len(candidates), nil
}

func (m *Memory) KeyVersions(ctx context.Context) ([]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recordedVersionsLocked(), nil
}

func (m *Memory) Close(ctx context.Context) error { return nil }

func (m *Memory) recordedVersionsLocked() []int {
	out := make([]int, 0, len(m.versions))
	for version := range m.versions {
		out = append(out, version)
	}
	sort.Ints(out)
	return out
}

// markersForLocked resolves the marker of a business key under every recorded
// key version. It fails closed when one of them cannot be resolved.
func (m *Memory) markersForLocked(key Key) ([]markerRef, error) {
	versions := m.recordedVersionsLocked()
	refs := make([]markerRef, 0, len(versions))
	for _, version := range versions {
		mk, ok := m.ring.Key(version)
		if !ok {
			return nil, ErrKeyUnavailable
		}
		marker, err := Marker(mk, key)
		if err != nil {
			return nil, err
		}
		refs = append(refs, markerRef{version: version, marker: marker})
	}
	return refs, nil
}

func (m *Memory) findLocked(refs []markerRef) *Record {
	for _, ref := range refs {
		if record, ok := m.records[ref]; ok {
			return record
		}
	}
	return nil
}
