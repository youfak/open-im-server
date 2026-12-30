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

package attachment

import (
	"context"
	"errors"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

const (
	// defaultScanLimit is how many objects one sweep examines per state.
	defaultScanLimit = 128
	// maxScanLimit bounds one sweep.
	maxScanLimit = 1024
	// defaultOrphanIdleMs is how long an uploaded object must be idle before
	// the orphan scan considers it.
	defaultOrphanIdleMs = int64(24 * 60 * 60 * 1000)
	// maxDriftDetails bounds the drift list of one reconciliation, so a
	// pathological backlog cannot grow the report without limit.
	maxDriftDetails = 32
)

// reconcileStates are the states whose reference counter is reconciled. An
// unspecified state is never touched.
var reconcileStates = []e2eestore.AttachmentState{
	e2eestore.AttachmentStatePendingUpload,
	e2eestore.AttachmentStateUploading,
	e2eestore.AttachmentStateUploaded,
	e2eestore.AttachmentStateBound,
	e2eestore.AttachmentStateActive,
	e2eestore.AttachmentStateExpired,
	e2eestore.AttachmentStateDeletePending,
	e2eestore.AttachmentStateDeleting,
	e2eestore.AttachmentStateDeleted,
	e2eestore.AttachmentStateDeleteFailed,
	e2eestore.AttachmentStateOrphaned,
	e2eestore.AttachmentStateRetentionBlocked,
}

// ScanReport is the outcome of one sweep.
type ScanReport struct {
	Examined int
	// Announced counts objects whose all-device destruction this sweep
	// announced. An announcement revokes access and publishes
	// DESTROY_REQUESTED; it does not by itself mean a physical deletion was
	// planned.
	Announced int
	// Planned counts objects for which delete tasks exist after the sweep.
	Planned int
	// Blocked counts objects the authoritative review refused to reclaim.
	Blocked int
	Skipped int
	Errors  int
	// Tasks counts the persisted tasks the plans created or returned.
	Tasks int
	// Notes carries operator-visible facts, such as a missing capability.
	Notes []string
}

// UploadScanReport is the outcome of one unfinished-upload sweep.
type UploadScanReport struct {
	Examined int
	Planned  int
	Blocked  int
	// Live counts uploads whose session has not expired yet.
	Live int
	// Untracked counts uploads that cannot be tied to a session or to the
	// object record. They are reported and never aborted: without ownership
	// evidence there is nothing that may be deleted.
	Untracked int
	Errors    int
	Notes     []string
}

// Drift is one reference-counter discrepancy.
type Drift struct {
	ObjectID      string
	Advisory      int64
	Authoritative int64
}

// ReconcileReport is the outcome of one reference reconciliation.
type ReconcileReport struct {
	Examined int
	Drifted  int
	Repaired int
	Errors   int
	Drifts   []Drift
}

// Scanner turns periodic sweeps into planned delete tasks.
//
// It never deletes anything itself: it revokes access, asks the authoritative
// reviewer and persists tasks. The worker performs the physical deletion.
type Scanner struct {
	store     e2eestore.AttachmentStore
	manager   *Manager
	providers Providers
	logger    Logger
	now       func() int64
}

// NewScanner returns a scanner. A nil logger discards and a nil now uses the
// wall clock.
func NewScanner(
	store e2eestore.AttachmentStore,
	manager *Manager,
	providers Providers,
	logger Logger,
	now func() int64,
) *Scanner {
	if logger == nil {
		logger = NopLogger{}
	}
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Scanner{store: store, manager: manager, providers: providers, logger: logger, now: now}
}

func clampScanLimit(limit int) int {
	if limit <= 0 {
		return defaultScanLimit
	}
	if limit > maxScanLimit {
		return maxScanLimit
	}
	return limit
}

func (s *Scanner) fail(ctx context.Context, report *ScanReport, what, objectID string, err error) {
	report.Errors++
	s.logger.Error(ctx, "attachment scan: "+what+" failed", err, "objectID", objectID)
}

// planObject asks the authoritative reviewer and persists the tasks.
func (s *Scanner) planObject(ctx context.Context, objectID string, reason ReclaimReason, report *ScanReport) {
	plan, err := s.manager.PlanDeletion(ctx, objectID, reason,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		s.fail(ctx, report, "planning", objectID, err)
		return
	}
	if plan.Blocked {
		report.Blocked++
		return
	}
	report.Planned++
	report.Tasks += len(plan.Tasks)
}

// ScanExpired reclaims what the storage and unreferenced lifetimes ended.
//
// It is the periodic half of the collector: it does not rely on a database TTL
// or on an object-storage lifecycle rule, it reads the stored deadlines itself.
func (s *Scanner) ScanExpired(ctx context.Context, limit int) (ScanReport, error) {
	limit = clampScanLimit(limit)
	now := s.now()
	objects, err := s.store.ListExpiredObjects(ctx, now, limit)
	if err != nil {
		return ScanReport{}, err
	}
	report := ScanReport{Examined: len(objects)}
	for _, o := range objects {
		// A destruction that is already due must never be masked by a
		// storage-only reclaim: reclaiming the remote copy here would record a
		// storage-expiry origin and publish STORAGE_EXPIRED for an attachment
		// whose every controlled copy has to be destroyed. ScanDestructionDue
		// announces it.
		if d, fired := FiredDeadline(o, now); fired && d.Kind == DeadlineAttachmentDestruction {
			report.Skipped++
			continue
		}
		switch o.State {
		case e2eestore.AttachmentStateBound, e2eestore.AttachmentStateActive:
			if !StorageLifetimeEnded(o, now) {
				report.Skipped++
				continue
			}
			s.reclaimStorage(ctx, o, &report)
		case e2eestore.AttachmentStateUploaded, e2eestore.AttachmentStateOrphaned:
			if o.UnreferencedExpiresAt <= 0 || o.UnreferencedExpiresAt > now {
				report.Skipped++
				continue
			}
			s.reclaimUnreferenced(ctx, o, &report)
		default:
			// An upload that is still in flight must not be expired from
			// under the client. The orphan scan handles an abandoned one.
			report.Skipped++
		}
	}
	return report, nil
}

// reclaimStorage reclaims only the REMOTE copy after the storage lifetime.
func (s *Scanner) reclaimStorage(ctx context.Context, o *e2eestore.AttachmentObject, report *ScanReport) {
	if _, err := s.manager.ExpireStorage(ctx, o.ObjectID); err != nil {
		s.fail(ctx, report, "storage expiry", o.ObjectID, err)
		return
	}
	if _, err := s.manager.RequestStorageReclaim(ctx, o.ObjectID); err != nil {
		s.fail(ctx, report, "revoking access", o.ObjectID, err)
		return
	}
	s.planObject(ctx, o.ObjectID, ReclaimReasonStorageExpiry, report)
}

// reclaimUnreferenced reclaims an upload no message ever referenced.
//
// An upload that never became a message has no client-visible projection, so
// the least destructive origin is used: no client is ever told to destroy
// anything.
func (s *Scanner) reclaimUnreferenced(ctx context.Context, o *e2eestore.AttachmentObject, report *ScanReport) {
	if _, err := s.manager.RequestStorageReclaim(ctx, o.ObjectID); err != nil {
		s.fail(ctx, report, "revoking access", o.ObjectID, err)
		return
	}
	s.planObject(ctx, o.ObjectID, ReclaimReasonUnreferenced, report)
}

// ScanInterrupted picks up a reclamation that was revoked but never planned.
//
// A crash between revoking access and persisting the task, or between the
// storage expiry and the revoke, would otherwise leave an object that can
// never be downloaded and never be reclaimed. Planning is idempotent on a
// deterministic key, so re-planning an object that already has a task returns
// the task that exists.
func (s *Scanner) ScanInterrupted(ctx context.Context, limit int) (ScanReport, error) {
	limit = clampScanLimit(limit)
	now := s.now()
	report := ScanReport{}
	for _, state := range []e2eestore.AttachmentState{
		e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
	} {
		objects, err := s.store.ListObjectsByState(ctx, state, limit)
		if err != nil {
			return report, err
		}
		report.Examined += len(objects)
		for _, o := range objects {
			switch o.ReclaimOrigin {
			case e2eestore.AttachmentReclaimOriginStorageExpiry:
			case e2eestore.AttachmentReclaimOriginDestruction:
			default:
				// An unknown origin is never guessed: the reason decides whether
				// references block the reclamation.
				report.Skipped++
				s.logger.Error(ctx, "attachment scan: object in a reclaim state without an origin",
					nil, "objectID", o.ObjectID, "state", StateName(o.State))
				continue
			}
			reason := ReclaimReasonStorageExpiry
			if o.ReclaimOrigin == e2eestore.AttachmentReclaimOriginDestruction {
				reason = ReclaimReasonDestruction
			}
			if state == e2eestore.AttachmentStateExpired {
				if !StorageLifetimeEnded(o, now) {
					report.Skipped++
					continue
				}
				if _, err := s.manager.RequestStorageReclaim(ctx, o.ObjectID); err != nil {
					s.fail(ctx, &report, "revoking access", o.ObjectID, err)
					continue
				}
			}
			s.planObject(ctx, o.ObjectID, reason, &report)
		}
	}
	return report, nil
}

// ScanOrphans reclaims an uploaded object no message ever referenced.
//
// An object that still holds an authoritative reference is left alone, and so
// is one that is not idle long enough: a forward may still bind it.
func (s *Scanner) ScanOrphans(ctx context.Context, limit int, minIdleMs int64) (ScanReport, error) {
	limit = clampScanLimit(limit)
	if minIdleMs <= 0 {
		minIdleMs = defaultOrphanIdleMs
	}
	now := s.now()
	report := ScanReport{}
	for _, state := range []e2eestore.AttachmentState{
		e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateOrphaned,
	} {
		objects, err := s.store.ListObjectsByState(ctx, state, limit)
		if err != nil {
			return report, err
		}
		report.Examined += len(objects)
		for _, o := range objects {
			if o.UpdatedAt > 0 && now-o.UpdatedAt < minIdleMs {
				report.Skipped++
				continue
			}
			refs, err := s.store.ListReferences(ctx, o.ObjectID)
			if err != nil {
				s.fail(ctx, &report, "reading references", o.ObjectID, err)
				continue
			}
			// Only a reference that still holds the object keeps an upload
			// alive. A revoked, destroyed or expired reference is a record of
			// what happened and must not keep an object that nothing points at
			// any more.
			if holdsObject(refs, now) {
				report.Skipped++
				continue
			}
			if o.State == e2eestore.AttachmentStateUploaded {
				if _, err := s.manager.Machine().Transition(ctx, o.ObjectID,
					e2eestore.AttachmentStateOrphaned); err != nil {
					s.fail(ctx, &report, "marking orphan", o.ObjectID, err)
					continue
				}
			}
			if _, err := s.manager.RequestStorageReclaim(ctx, o.ObjectID); err != nil {
				s.fail(ctx, &report, "revoking access", o.ObjectID, err)
				continue
			}
			s.planObject(ctx, o.ObjectID, ReclaimReasonOrphan, &report)
		}
	}
	return report, nil
}

// ScanAbandonedUploads plans the abort of an unfinished multipart upload whose
// session is over.
//
// It refuses to touch an upload it cannot tie to a session and to the object
// record: without ownership evidence nothing may be deleted. Such an upload is
// reported for an operator instead.
func (s *Scanner) ScanAbandonedUploads(ctx context.Context, prefix string, limit int) (UploadScanReport, error) {
	limit = clampScanLimit(limit)
	report := UploadScanReport{}
	if s.providers == nil {
		return report, nil
	}
	now := s.now()
	for _, engine := range s.providers.Engines() {
		lc, ok := s.providers.For(engine)
		if !ok || lc == nil {
			continue
		}
		if !lc.Supports(objstore.CapabilityListMultipartUploads) {
			report.Notes = append(report.Notes,
				engine+": cannot list unfinished uploads, so none can be reclaimed")
			continue
		}
		uploads, err := lc.ListMultipartUploads(ctx, prefix)
		if err != nil {
			report.Errors++
			s.logger.Error(ctx, "attachment scan: listing unfinished uploads failed", err,
				"engine", engine)
			continue
		}
		for _, u := range uploads {
			if report.Examined >= limit {
				return report, nil
			}
			report.Examined++
			session, err := s.store.GetUploadSession(ctx, u.UploadID)
			if err != nil {
				if errors.Is(err, e2eestore.ErrNotFound) {
					report.Untracked++
					continue
				}
				report.Errors++
				s.logger.Error(ctx, "attachment scan: reading upload session failed", err,
					"engine", engine, "uploadID", u.UploadID)
				continue
			}
			if session.State == e2eestore.AttachmentUploadStatePending && session.ExpiresAt > now {
				report.Live++
				continue
			}
			o, err := s.store.GetObject(ctx, session.ObjectID)
			if err != nil {
				if errors.Is(err, e2eestore.ErrNotFound) {
					report.Untracked++
					continue
				}
				report.Errors++
				continue
			}
			// The key must be the one the record names, and the record must
			// belong to this provider. Anything else is not ours to abort.
			if o.ObjectKey != u.Key || o.Provider != engine {
				report.Untracked++
				report.Notes = append(report.Notes,
					engine+": unfinished upload does not match its object record: "+u.UploadID)
				continue
			}
			if err := s.store.AbortUploadSession(ctx, u.UploadID, now); err != nil {
				report.Errors++
				s.logger.Error(ctx, "attachment scan: aborting upload session failed", err,
					"uploadID", u.UploadID)
				continue
			}
			if _, err := s.manager.RequestStorageReclaim(ctx, o.ObjectID); err != nil {
				report.Errors++
				s.logger.Error(ctx, "attachment scan: revoking access failed", err,
					"objectID", o.ObjectID)
				continue
			}
			plan, err := s.manager.PlanDeletion(ctx, o.ObjectID, ReclaimReasonCompensation,
				e2eestore.AttachmentDeleteTargetMultipart, "", u.UploadID)
			if err != nil {
				report.Errors++
				s.logger.Error(ctx, "attachment scan: planning upload abort failed", err,
					"objectID", o.ObjectID)
				continue
			}
			if plan.Blocked {
				report.Blocked++
				continue
			}
			report.Planned++
		}
	}
	return report, nil
}

// ReconcileReferences compares the advisory counter with the authoritative
// reference set and repairs a drifted counter.
//
// The repair never takes a number from the caller: the store recounts its own
// authoritative set.
func (s *Scanner) ReconcileReferences(ctx context.Context, limit int) (ReconcileReport, error) {
	limit = clampScanLimit(limit)
	report := ReconcileReport{}
	for _, state := range reconcileStates {
		objects, err := s.store.ListObjectsByState(ctx, state, limit)
		if err != nil {
			return report, err
		}
		for _, o := range objects {
			report.Examined++
			refs, err := s.store.ListReferences(ctx, o.ObjectID)
			if err != nil {
				report.Errors++
				continue
			}
			advisory, err := s.store.CountReferences(ctx, o.ObjectID)
			if err != nil {
				report.Errors++
				continue
			}
			if advisory == int64(len(refs)) {
				continue
			}
			report.Drifted++
			if len(report.Drifts) < maxDriftDetails {
				report.Drifts = append(report.Drifts, Drift{
					ObjectID:      o.ObjectID,
					Advisory:      advisory,
					Authoritative: int64(len(refs)),
				})
			}
			if _, err := s.store.RecountReferences(ctx, o.ObjectID); err != nil {
				report.Errors++
				continue
			}
			report.Repaired++
		}
	}
	return report, nil
}

// ScanDestructionDue announces an all-device destruction whose deadline ended.
//
// It is the sweep that makes AttachmentDestroyAt real: without it the deadline
// is stored and never read, so an attachment that has to be destroyed
// everywhere keeps its remote copy and every client keeps the copy it already
// downloaded.
//
// Access is revoked and DESTROY_REQUESTED is published before anything else,
// because a destruction must take effect immediately and must not wait for
// references, for a pending upload or for the physical deletion (AGENTS.md
// section 16.7). The authoritative review then decides whether the physical
// deletion may be planned, and a record whose remote copy was already reclaimed
// and verified gets no second physical deletion.
func (s *Scanner) ScanDestructionDue(ctx context.Context, limit int) (ScanReport, error) {
	limit = clampScanLimit(limit)
	now := s.now()
	objects, err := s.store.ListDestructionDueObjects(ctx, now, limit)
	if err != nil {
		return ScanReport{}, err
	}
	report := ScanReport{Examined: len(objects)}
	for _, o := range objects {
		if !DestructionDue(o, now) {
			report.Skipped++
			continue
		}
		s.destroyDue(ctx, o, &report)
	}
	return report, nil
}

// destroyDue revokes access for an all-device destruction and plans the
// physical deletion when one is still needed.
func (s *Scanner) destroyDue(ctx context.Context, o *e2eestore.AttachmentObject, report *ScanReport) {
	conversationID, seq := s.destructionTarget(ctx, o.ObjectID)
	if _, err := s.manager.RequestDestruction(ctx, o.ObjectID, conversationID, seq); err != nil {
		s.fail(ctx, report, "requesting destruction", o.ObjectID, err)
		return
	}
	report.Announced++
	// A record whose remote copy was already reclaimed and verified is
	// terminal: the announcement above is all that is left to do, and planning
	// a second physical deletion would ask the worker to delete something that
	// is already gone.
	if IsTerminal(o.State) {
		return
	}
	s.planObject(ctx, o.ObjectID, ReclaimReasonDestruction, report)
}

// destructionTarget returns the conversation and the sequence a destruction
// event is routed to.
//
// A deadline has no caller, so the authoritative reference set is the only
// place a conversation comes from. A derived link is skipped: it names an
// object, not a message. An object no message references publishes the event
// without one, exactly like the other lifecycle events do.
func (s *Scanner) destructionTarget(ctx context.Context, objectID string) (string, int64) {
	refs, err := s.store.ListReferences(ctx, objectID)
	if err != nil {
		s.logger.Error(ctx, "attachment scan: reading references for a destruction event failed", err,
			"objectID", objectID)
		return "", 0
	}
	now := s.now()
	for _, ref := range refs {
		if ref.Kind == e2eestore.AttachmentReferenceDerived {
			continue
		}
		// A reference that no longer holds the object is not the message a
		// destruction event is routed to.
		if !ref.BlocksReclaim(now) {
			continue
		}
		return ref.ConversationID, ref.Seq
	}
	return "", 0
}

// holdsObject reports whether any reference still holds the object.
func holdsObject(refs []*e2eestore.AttachmentReference, nowMs int64) bool {
	for _, ref := range refs {
		if ref.BlocksReclaim(nowMs) {
			return true
		}
	}
	return false
}
