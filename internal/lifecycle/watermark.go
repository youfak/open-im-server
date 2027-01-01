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

	"go.mongodb.org/mongo-driver/bson"
)

// The committed watermark (ADR 0133 sections 4.1 to 4.5, approved by DEC-90
// section 2).
//
// Three version quantities are kept apart on purpose:
//
//   - the allocated version is the newest version a caller was given;
//   - the committed version is the continuous watermark up to which every
//     version is either committed or authoritatively void;
//   - the oldest retained version is where the retention window starts.
//
// The allocated version is never used as the watermark, and the retention
// window may never move past the committed version plus one.

// Errors of the committed watermark. Callers must refuse the operation when
// they see any of them.
var (
	// ErrVersionUndecided means a version was allocated and never committed,
	// so nothing may be added above it until it is authoritatively voided.
	ErrVersionUndecided = errors.New("lifecycle: an allocated delete version is not committed yet")
	// ErrOperationPending means the operation is recorded but not committed.
	// It must enter verification instead of being reported as a completed
	// deletion, and it must never be dropped silently.
	ErrOperationPending = errors.New("lifecycle: the operation is recorded but not committed")
	// ErrWatermarkUnknown means the ledger was written before the committed
	// watermark existed, so continuity cannot be proven and the write paths
	// must freeze.
	ErrWatermarkUnknown = errors.New("lifecycle: the committed watermark is unknown")
	// ErrVoidRefused means a version cannot be voided, because the storage
	// does not prove that nothing was written for it or because the retention
	// window already passed it.
	ErrVoidRefused = errors.New("lifecycle: the version cannot be voided")
	// ErrWindowChanged means the ledger changed between the check and the
	// window update. The caller must retry against the new state.
	ErrWindowChanged = errors.New("lifecycle: the retention window changed concurrently")
)

func sameVisibleTo(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// containsTombstone reports whether list holds a record equal to want.
func containsTombstone(list []Tombstone, want Tombstone) bool {
	for _, have := range list {
		if have.DeleteVersion == want.DeleteVersion &&
			have.ConversationID == want.ConversationID &&
			have.Seq == want.Seq &&
			have.Scope == want.Scope &&
			have.Reason == want.Reason &&
			sameVisibleTo(have.VisibleTo, want.VisibleTo) {
			return true
		}
	}
	return false
}

// containsRange reports whether list holds a range record equal to want.
func containsRange(list []RangeTombstone, want RangeTombstone) bool {
	for _, have := range list {
		if have.DeleteVersion == want.DeleteVersion &&
			have.ConversationID == want.ConversationID &&
			have.From == want.From &&
			have.Through == want.Through &&
			have.Scope == want.Scope &&
			have.Reason == want.Reason &&
			sameVisibleTo(have.VisibleTo, want.VisibleTo) {
			return true
		}
	}
	return false
}

func containsVersion(list []int64, want int64) bool {
	for _, have := range list {
		if have == want {
			return true
		}
	}
	return false
}

// CommittedVersion returns the committed watermark of the in-memory store.
func (s *MemoryStore) CommittedVersion(_ context.Context) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.committed, nil
}

// VoidUndecidedVersion marks the undecided version as permanently void and
// advances the committed watermark over it.
//
// It refuses unless the storage itself proves that nothing was ever written
// for that version: voiding a version whose records still exist would declare
// a deletion void while its evidence is still hiding messages, and voiding a
// version below the retention window would let a late write become effective.
//
// Nothing calls it on this store, so here it is a recovery entry only: a
// version stays undecided until an operator runs it with that evidence. The
// Mongo store's own copy is also called by its Append duplicate-key branch.
func (s *MemoryStore) VoidUndecidedVersion(_ context.Context, version int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version <= 0 || s.version != version || s.committed != version-1 {
		return ErrVoidRefused
	}
	if s.oldestRetained > version {
		return ErrVoidRefused
	}
	for _, t := range s.tombstones {
		if t.DeleteVersion == version {
			return ErrVoidRefused
		}
	}
	for _, r := range s.ranges {
		if r.DeleteVersion == version {
			return ErrVoidRefused
		}
	}
	s.voided[version] = true
	s.committed = version
	return nil
}

// CommittedVersion returns the committed watermark of the ledger. A ledger
// that was never written reports zero.
func (s *MongoStore) CommittedVersion(ctx context.Context) (int64, error) {
	meta, err := s.readMeta(ctx)
	if err != nil {
		return 0, err
	}
	if meta.CommittedVersion == nil {
		return 0, ErrWatermarkUnknown
	}
	return *meta.CommittedVersion, nil
}

// VoidUndecidedVersion marks the undecided version as permanently void and
// advances the committed watermark over it, under the same evidence rule as
// the in-memory store. The void mark and the watermark move in one
// conditional update of the ledger document, so a late commit of that version
// can never succeed afterwards.
//
// The Append duplicate-key branch calls it, so it is also a routine
// concurrency path: a concurrent request that already recorded the same
// operation identifier leaves the version this call allocated empty, and that
// call voids it instead of freezing the ledger. An operator may also call it
// with evidence for a version that no request left empty.
func (s *MongoStore) VoidUndecidedVersion(ctx context.Context, version int64) error {
	if version <= 0 {
		return ErrVoidRefused
	}
	meta, err := s.readMeta(ctx)
	if err != nil {
		return err
	}
	if meta.CommittedVersion == nil {
		return ErrWatermarkUnknown
	}
	if meta.Version != version || *meta.CommittedVersion != version-1 {
		return ErrVoidRefused
	}
	if meta.OldestRetained > version {
		return ErrVoidRefused
	}
	tombstones, err := s.tombstones.CountDocuments(ctx, bson.M{"delete_version": version})
	if err != nil {
		return err
	}
	ranges, err := s.ranges.CountDocuments(ctx, bson.M{"delete_version": version})
	if err != nil {
		return err
	}
	if tombstones != 0 || ranges != 0 {
		return ErrVoidRefused
	}
	res, err := s.meta.UpdateOne(ctx,
		bson.M{
			"_id":               metaLedgerID,
			"version":           version,
			"committed_version": version - 1,
			"oldest_retained":   bson.M{"$lte": version},
		},
		bson.M{
			"$set":  bson.M{"committed_version": version},
			"$push": bson.M{"void_versions": version},
		},
	)
	if err != nil {
		return err
	}
	if res.ModifiedCount != 1 {
		return ErrVoidRefused
	}
	return nil
}
