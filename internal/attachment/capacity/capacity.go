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

// Package capacity implements the read-only object-storage capacity accounting
// required by ADR 0019 (T10.24).
//
// This package is deliberately READ ONLY. It never writes a usage counter,
// never deletes an object, never aborts an upload, never writes a record and
// never touches a state machine (ADR 0019 sections 4.4 and 4.5). The safe
// correction path is a separate, future deliverable and has no entry point
// here.
//
// Every report carries its own completeness. A statistic cannot be consumed
// without it: Report.Complete/Trusted is false unless every dimension is
// complete, and Scanner.Scan returns ErrIncompleteStatistics whenever any
// dimension is not complete. A listing that failed must never be read as "the
// bucket is empty", because that is how a capacity figure silently becomes
// wrong (ADR 0019 sections 4.2 and 4.5).
package capacity

import (
	"errors"
	"time"
)

// Verdict is the completeness of one dimension of a capacity report.
type Verdict string

const (
	// VerdictComplete means the dimension was measured in full. Only a
	// complete dimension may be consumed as a capacity figure.
	VerdictComplete Verdict = "complete"

	// VerdictIncomplete means the measurement was attempted but did not
	// finish. Its Count and Bytes are partial and must never be consumed as a
	// total.
	VerdictIncomplete Verdict = "incomplete"

	// VerdictUnsupported means the provider or this slice cannot measure the
	// dimension at all. It is never an empty result (ADR 0019 section 4.5.3).
	VerdictUnsupported Verdict = "unsupported"
)

// Reason names why a dimension is not complete. The values are the concrete
// causes the error report of ADR 0019 section 4.2.3 has to distinguish.
type Reason string

const (
	ReasonNone                  Reason = "none"
	ReasonPaginationFailure     Reason = "pagination_failure"
	ReasonPermissionDenied      Reason = "permission_denied"
	ReasonCapabilityUnsupported Reason = "capability_unsupported"
	ReasonScanInterrupted       Reason = "scan_interrupted"
	ReasonConcurrentUnsettled   Reason = "concurrent_unsettled"
	ReasonProviderError         Reason = "provider_error"
	ReasonEmptyPrefix           Reason = "empty_prefix"
	ReasonNotImplemented        Reason = "not_implemented"
)

// Dimension names of the accounting dimensions of ADR 0019 section 3.
//
// ADR 0019 lists twelve items. Item 12 (completeness, last success time and
// error report) is not a Dimension entry: it is the Report itself. Items 1-11
// are carried as Dimension entries, with item 10 split into its two directions
// (incremental counters and the record-to-storage reconciliation), so a report
// exposes twelve Dimension entries.
const (
	// Dimension 1: every current object under the prefix, completely paged.
	DimensionCurrentObjects = "current_objects"
	// Dimension 2: historical (noncurrent) object versions.
	DimensionHistoricalVersions = "historical_versions"
	// Dimension 3: delete markers.
	DimensionDeleteMarkers = "delete_markers"
	// Dimension 4: unfinished multipart uploads and their parts.
	DimensionIncompleteMultipartUploads = "incomplete_multipart_uploads"
	// Dimension 5: objects the storage holds without an authoritative record.
	DimensionOrphanedObjects = "orphaned_objects"
	// Dimension 6: objects awaiting deletion.
	DimensionPendingDeletion = "pending_deletion"
	// Dimension 7: bytes still held by historical storage backends.
	DimensionHistoricalBackends = "historical_backends"
	// Dimension 8: temporary copies made during a migration.
	DimensionMigrationTempCopies = "migration_temp_copies"
	// Dimension 9: capacity blocked by a retention lock or legal hold.
	DimensionRetentionLocked = "retention_locked"
	// Dimension 10 (incremental side): authoritative incremental counters.
	DimensionIncrementalCounters = "incremental_counters"
	// Dimension 10 (reverse reconciliation): records whose object is missing.
	DimensionRecordToStorage = "record_to_storage"
	// Dimension 11: difference detection and safe correction.
	DimensionReconciliationCorrection = "reconciliation_correction"
)

// Dimension is one independently reportable accounting dimension.
//
// Count and Bytes are only meaningful when Verdict is VerdictComplete; for
// VerdictIncomplete they are partial or zero, and for VerdictUnsupported they
// are zero. Detail explains a non-complete verdict and is empty for a complete
// one.
type Dimension struct {
	Name    string
	Verdict Verdict
	Reason  Reason
	Count   int64
	Bytes   int64
	Detail  string
}

// ErrorEntry is one concrete error behind a non-complete dimension, so the
// error report of ADR 0019 section 4.2.3 keeps the underlying cause instead of
// only a label.
type ErrorEntry struct {
	Dimension string
	Reason    Reason
	Err       error
}

// Report is the outcome of one full accounting scan.
//
// LastSuccessAt is only meaningful inside the report that produced it: this
// slice has no persistence and no RPC or event exposure, so the last successful
// scan time is NOT available across processes and must not be relied on as a
// stored value. It is set to FinishedAt only when every dimension is complete
// and stays zero otherwise.
type Report struct {
	StartedAt     time.Time
	FinishedAt    time.Time
	LastSuccessAt time.Time
	Prefix        string
	Dimensions    []Dimension
	Errors        []ErrorEntry
}

// Complete reports whether every dimension of the report is complete.
//
// An empty report is never complete: a scan that produced nothing has not
// measured anything. This is the core guard of ADR 0019 section 4.2.2: a
// statistic without full completeness cannot be consumed.
func (r Report) Complete() bool {
	if len(r.Dimensions) == 0 {
		return false
	}
	for _, d := range r.Dimensions {
		if d.Verdict != VerdictComplete {
			return false
		}
	}
	return true
}

// Trusted reports whether the report may be consumed as an authoritative
// capacity figure. It is equivalent to Complete() and exists so a caller can
// read the intent at the call site; it is never more permissive.
func (r Report) Trusted() bool {
	return r.Complete()
}

// Dimension returns the named dimension and whether it is present.
func (r Report) Dimension(name string) (Dimension, bool) {
	for _, d := range r.Dimensions {
		if d.Name == name {
			return d, true
		}
	}
	return Dimension{}, false
}

var (
	// ErrIncompleteStatistics means at least one dimension of the returned
	// report is not complete. Scan returns it together with the report so a
	// caller can diagnose the gap, and a caller that only checks err == nil
	// can never consume an incomplete figure as a complete one.
	ErrIncompleteStatistics = errors.New("capacity: statistics are incomplete")

	// ErrEmptyPrefix refuses a scan without an object key prefix. A shared
	// bucket must never be scanned as a whole, and an empty prefix is a
	// configuration mistake, not an empty bucket.
	ErrEmptyPrefix = errors.New("capacity: empty_prefix: an object key prefix is required")

	// ErrPaginationFailure lets a provider classify a listing failure so the
	// report names it as ReasonPaginationFailure instead of a generic provider
	// error. This package never raises it on its own.
	ErrPaginationFailure = errors.New("capacity: the object listing did not complete")

	// ErrPermissionDenied lets a provider classify an authorization failure so
	// the report names it as ReasonPermissionDenied instead of a generic
	// provider error.
	ErrPermissionDenied = errors.New("capacity: the provider denied the scan")

	// errVisitAborted marks an error raised by this package's own listing
	// visitor. It aborts the listing like a failed page and is reported as
	// ReasonPaginationFailure.
	errVisitAborted = errors.New("capacity: the object listing visit was aborted")
)
