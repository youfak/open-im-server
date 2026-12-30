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

package capacity

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

// Scanner produces one read-only capacity report for one prefix.
//
// The store is used only by the read-only storage-to-records reconciliation;
// the scanner never writes a record or a counter. The provider supplies the
// listing and is expected to report its real capabilities.
type Scanner struct {
	store    e2eestore.AttachmentStore
	provider objstore.Lifecycle
	prefix   string
}

// NewScanner returns a scanner for one prefix of one store and provider.
//
// The prefix is mandatory: Scan refuses an empty one with ErrEmptyPrefix, so a
// shared bucket can never be scanned as a whole.
func NewScanner(store e2eestore.AttachmentStore, provider objstore.Lifecycle, prefix string) *Scanner {
	return &Scanner{store: store, provider: provider, prefix: prefix}
}

// Scan runs one accounting pass and returns its report.
//
// Any dimension that is not VerdictComplete makes Scan return
// ErrIncompleteStatistics together with the report. Until all twelve
// dimensions are implemented this is the only possible outcome, which is the
// intended guarantee: an incomplete statistic can never be mistaken for a
// complete one. The report is still returned so the caller can diagnose which
// dimension is missing and why.
//
// LastSuccessAt is set only when every dimension is complete. This slice has
// no persistence and no RPC or event exposure, so the value is local to this
// report and is not available across processes.
func (s *Scanner) Scan(ctx context.Context) (Report, error) {
	if s == nil {
		return Report{}, errors.New("capacity: a scan needs a scanner")
	}
	if s.prefix == "" {
		return Report{}, ErrEmptyPrefix
	}
	if ctx == nil {
		ctx = context.Background()
	}

	report := Report{StartedAt: time.Now().UTC(), Prefix: s.prefix}
	report.Dimensions = []Dimension{
		s.currentObjectsDimension(ctx, &report),
		unsupportedDimension(DimensionHistoricalVersions,
			"requires a bucket-wide streaming listing of all object versions; the capability set only offers per-key list_object_versions, which cannot enumerate a bucket. Need a bucket-wide list_all_versions capability"),
		unsupportedDimension(DimensionDeleteMarkers,
			"requires a bucket-wide streaming version listing that includes delete markers; list_object_versions is per key and cannot enumerate a bucket. Need a bucket-wide list_all_versions capability"),
		unsupportedDimension(DimensionIncompleteMultipartUploads,
			"requires a bucket-wide multipart listing that reports part sizes; list_multipart_uploads omits part sizes, so unfinished upload bytes cannot be accounted. Need a part-level multipart listing capability"),
		s.orphanedObjectsDimension(ctx, &report),
		notImplementedDimension(DimensionPendingDeletion,
			"requires enumerating deletion tasks or delete-pending records together with the bytes they still hold; no record-enumeration interface for pending deletion exists yet"),
		notImplementedDimension(DimensionHistoricalBackends,
			"requires enumerating authoritative records per historical provider and bucket; the store exposes no such enumeration interface"),
		unsupportedDimension(DimensionMigrationTempCopies,
			"requires a migration temporary-copy marker and bucket-wide listing; no capability in the current set exposes migration copies. Need a migration-copy listing capability"),
		unsupportedDimension(DimensionRetentionLocked,
			"requires a bucket-wide object-lock enumeration; object_lock_detection only answers ObjectLockBlocksDelete per key and cannot enumerate a bucket. Need a bucket-wide object-lock listing capability"),
		notImplementedDimension(DimensionIncrementalCounters,
			"reading the incremental usage counters is outside this read-only slice; the existing counter is a metric, not an authority, and is neither read nor written here"),
		notImplementedDimension(DimensionRecordToStorage,
			"requires enumerating every authoritative attachment record to detect a record whose object is missing; only the storage-to-records reconciliation exists. Need a record-enumeration interface"),
		notImplementedDimension(DimensionReconciliationCorrection,
			"requires an auditable, idempotent and gated correction path independent of StorageReconciler; deliberately absent from this read-only slice (ADR 0019 sections 4.4 and 4.5)"),
	}
	report.FinishedAt = time.Now().UTC()
	if !report.Complete() {
		// LastSuccessAt stays zero: a scan with any incomplete dimension was
		// not a successful full measurement.
		incomplete := 0
		for _, d := range report.Dimensions {
			if d.Verdict != VerdictComplete {
				incomplete++
			}
		}
		return report, fmt.Errorf("%w: %d of %d dimensions are not complete", ErrIncompleteStatistics, incomplete, len(report.Dimensions))
	}
	report.LastSuccessAt = report.FinishedAt
	return report, nil
}

func unsupportedDimension(name, detail string) Dimension {
	return Dimension{Name: name, Verdict: VerdictUnsupported, Reason: ReasonCapabilityUnsupported, Detail: detail}
}

func notImplementedDimension(name, detail string) Dimension {
	return Dimension{Name: name, Verdict: VerdictUnsupported, Reason: ReasonNotImplemented, Detail: detail}
}

// currentObjectsDimension measures dimension 1: the current objects under the
// prefix, through a complete streaming listing.
func (s *Scanner) currentObjectsDimension(ctx context.Context, report *Report) Dimension {
	const name = DimensionCurrentObjects
	if s.provider == nil || !s.provider.Supports(objstore.CapabilityListObjects) {
		// A provider that cannot list is NOT an empty bucket: it is a
		// measurement that did not happen, and a zero must never stand in
		// for a complete count.
		return unsupportedDimension(name,
			"requires the list_objects capability; a provider that cannot list must not report zero objects as a complete count")
	}
	var count, bytes int64
	err := s.provider.ListObjects(ctx, s.prefix, func(o objstore.ObjectSummary) error {
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if o.Size < 0 {
			// A negative stored size cannot be accounted for; summing it
			// would silently shrink the total while looking complete.
			return fmt.Errorf("%w: object %q reports a negative size %d", errVisitAborted, o.Key, o.Size)
		}
		count++
		bytes += o.Size
		return nil
	})
	if err != nil {
		reason := classifyListError(err)
		report.Errors = append(report.Errors, ErrorEntry{Dimension: name, Reason: reason, Err: err})
		return Dimension{
			Name: name, Verdict: VerdictIncomplete, Reason: reason,
			Count: count, Bytes: bytes,
			Detail: "the current-object listing did not complete; the partial count must not be consumed as a complete one",
		}
	}
	return Dimension{Name: name, Verdict: VerdictComplete, Reason: ReasonNone, Count: count, Bytes: bytes}
}

// orphanedObjectsDimension measures dimension 5 by reusing the read-only
// StorageReconciler.
//
// The reconciler is only read; nothing is deleted and no record is written.
// Its report does not expose an exact orphaned byte total, so this dimension
// stays incomplete with ReasonNotImplemented instead of guessing a number
// (ADR 0019 section 4.4: an incomplete figure must never overwrite an
// authoritative counter, and an approximation must never pass for it).
func (s *Scanner) orphanedObjectsDimension(ctx context.Context, report *Report) Dimension {
	const name = DimensionOrphanedObjects
	if s.store == nil || s.provider == nil {
		err := errors.New("capacity: orphaned-object reconciliation needs a store and a provider")
		report.Errors = append(report.Errors, ErrorEntry{Dimension: name, Reason: ReasonProviderError, Err: err})
		return Dimension{Name: name, Verdict: VerdictIncomplete, Reason: ReasonProviderError,
			Detail: "a store and a provider are required to reconcile objects against records"}
	}
	reconciler := attachment.NewStorageReconciler(s.store)
	out, err := reconciler.Reconcile(ctx, s.provider, s.prefix)
	if err != nil {
		reason := classifyListError(err)
		report.Errors = append(report.Errors, ErrorEntry{Dimension: name, Reason: reason, Err: err})
		return Dimension{Name: name, Verdict: VerdictIncomplete, Reason: reason,
			Detail: "the storage-to-record reconciliation failed; no orphaned-object count is claimed"}
	}

	// The orphaned count is exact only when the bounded anomaly detail list was
	// not truncated; the report states every anomaly kind in one total, so a
	// truncated list mixes kinds and cannot be split. The orphaned bytes are
	// never derivable: StorageReconcileReport carries no per-anomaly or
	// per-kind byte total. Guessing (for example ListedBytes minus MatchedBytes)
	// is forbidden.
	var orphanedCount int64
	if out.Anomalies == len(out.AnomalyDetails) {
		for _, a := range out.AnomalyDetails {
			if a.Kind == attachment.StorageAnomalyUnrecorded {
				orphanedCount++
			}
		}
	}
	return Dimension{
		Name: name, Verdict: VerdictIncomplete, Reason: ReasonNotImplemented,
		Count:  orphanedCount,
		Detail: fmt.Sprintf("StorageReconcileReport carries no per-kind byte total and bounds its anomaly details (examined=%d anomalies=%d details=%d), so orphaned bytes cannot be derived without guessing; need a typed reconciliation result with per-kind count and bytes", out.Examined, out.Anomalies, len(out.AnomalyDetails)),
	}
}

// classifyListError maps a failure of a read-only listing to the reason the
// report must record. An unclassified error is never treated as complete.
func classifyListError(err error) Reason {
	switch {
	case err == nil:
		return ReasonNone
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return ReasonScanInterrupted
	case errors.Is(err, ErrPermissionDenied), errors.Is(err, fs.ErrPermission):
		return ReasonPermissionDenied
	case errors.Is(err, objstore.ErrUnsupported):
		return ReasonCapabilityUnsupported
	case errors.Is(err, ErrPaginationFailure), errors.Is(err, errVisitAborted):
		return ReasonPaginationFailure
	default:
		return ReasonProviderError
	}
}
