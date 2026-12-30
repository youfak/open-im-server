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
	"os"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

// scanProvider is a stand-in for an object-storage provider. It is not a
// cryptographic double: it records only what the scanner asked for, so a test
// can prove that a scan never mutates the provider and never treats an absent
// capability as an empty bucket.
type scanProvider struct {
	engine string
	bucket string
	caps   map[objstore.Capability]bool

	objects []objstore.ObjectSummary
	listErr error

	listCalls int
	mutations []string
}

func newScanProvider(caps ...objstore.Capability) *scanProvider {
	set := make(map[objstore.Capability]bool, len(caps))
	for _, c := range caps {
		set[c] = true
	}
	return &scanProvider{engine: "minio", bucket: "bucket-1", caps: set}
}

func capUnsupportedError(c objstore.Capability) error {
	return fmt.Errorf("%w: %s", objstore.ErrUnsupported, c)
}

var _ objstore.Lifecycle = (*scanProvider)(nil)

func (p *scanProvider) Engine() string                             { return p.engine }
func (p *scanProvider) Bucket() string                             { return p.bucket }
func (p *scanProvider) Capabilities() map[objstore.Capability]bool { return p.caps }
func (p *scanProvider) Supports(c objstore.Capability) bool        { return p.caps[c] }

func (p *scanProvider) DeleteObject(context.Context, string) error {
	p.mutations = append(p.mutations, "DeleteObject")
	return nil
}

func (p *scanProvider) DeleteObjects(context.Context, []string) error {
	p.mutations = append(p.mutations, "DeleteObjects")
	return nil
}

func (p *scanProvider) DeleteObjectVersion(context.Context, string, string) error {
	p.mutations = append(p.mutations, "DeleteObjectVersion")
	return nil
}

func (p *scanProvider) ListObjectVersions(context.Context, string) ([]objstore.ObjectVersion, error) {
	return nil, capUnsupportedError(objstore.CapabilityListObjectVersions)
}

func (p *scanProvider) AbortMultipartUpload(context.Context, string, string) error {
	p.mutations = append(p.mutations, "AbortMultipartUpload")
	return nil
}

func (p *scanProvider) ListMultipartUploads(context.Context, string) ([]objstore.MultipartUpload, error) {
	return nil, capUnsupportedError(objstore.CapabilityListMultipartUploads)
}

func (p *scanProvider) ListObjects(ctx context.Context, prefix string, visit func(objstore.ObjectSummary) error) error {
	if !p.Supports(objstore.CapabilityListObjects) {
		return capUnsupportedError(objstore.CapabilityListObjects)
	}
	p.listCalls++
	if p.listErr != nil {
		return p.listErr
	}
	for _, o := range p.objects {
		if !strings.HasPrefix(o.Key, prefix) {
			continue
		}
		if err := visit(o); err != nil {
			return err
		}
	}
	return nil
}

func (p *scanProvider) ObjectLockBlocksDelete(context.Context, string) (bool, error) {
	return false, capUnsupportedError(objstore.CapabilityObjectLockDetection)
}

func (p *scanProvider) VerifyDeleted(context.Context, string) error {
	return capUnsupportedError(objstore.CapabilityDeleteVerification)
}

func hasErrorEntry(report Report, dimension string, reason Reason) bool {
	for _, e := range report.Errors {
		if e.Dimension == dimension && e.Reason == reason && e.Err != nil {
			return true
		}
	}
	return false
}

func TestACompleteCurrentObjectListingIsCountedButTheReportStaysIncomplete(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.objects = []objstore.ObjectSummary{
		{Key: "e2ee/obj-1", Size: 10},
		{Key: "e2ee/obj-2", Size: 20},
		{Key: "e2ee/obj-3", Size: 30},
		{Key: "other/ignored", Size: 999},
	}
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("a report with unimplemented dimensions must be incomplete, got %v", err)
	}
	dim, ok := report.Dimension(DimensionCurrentObjects)
	if !ok {
		t.Fatal("current_objects must be reported")
	}
	if dim.Verdict != VerdictComplete || dim.Reason != ReasonNone {
		t.Fatalf("a complete listing must be complete, got %+v", dim)
	}
	if dim.Count != 3 || dim.Bytes != 60 {
		t.Fatalf("expected 3 objects and 60 bytes, got %+v", dim)
	}
	if report.Complete() || report.Trusted() {
		t.Fatalf("a report with unsupported dimensions must never be complete: %+v", report)
	}
	if !report.LastSuccessAt.IsZero() {
		t.Fatal("an incomplete scan must not claim a last success time")
	}
}

func TestAListingErrorMarksCurrentObjectsIncomplete(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.listErr = fmt.Errorf("page 2 failed: %w", ErrPaginationFailure)
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("a failed listing must be incomplete, got %v", err)
	}
	dim, _ := report.Dimension(DimensionCurrentObjects)
	if dim.Verdict != VerdictIncomplete || dim.Reason != ReasonPaginationFailure {
		t.Fatalf("a failed listing must be marked incomplete with pagination_failure, got %+v", dim)
	}
	if !hasErrorEntry(report, DimensionCurrentObjects, ReasonPaginationFailure) {
		t.Fatalf("the failure must be recorded in Errors, got %+v", report.Errors)
	}
	if report.Complete() {
		t.Fatal("a failed listing must never be complete")
	}
}

func TestAVisitErrorMarksCurrentObjectsIncomplete(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.objects = []objstore.ObjectSummary{
		{Key: "e2ee/obj-1", Size: 10},
		{Key: "e2ee/obj-2", Size: -1},
	}
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("a visit error must be incomplete, got %v", err)
	}
	dim, _ := report.Dimension(DimensionCurrentObjects)
	if dim.Verdict != VerdictIncomplete || dim.Reason != ReasonPaginationFailure {
		t.Fatalf("a visit error must be marked incomplete with pagination_failure, got %+v", dim)
	}
	if !hasErrorEntry(report, DimensionCurrentObjects, ReasonPaginationFailure) {
		t.Fatalf("the visit failure must be recorded in Errors, got %+v", report.Errors)
	}
	if report.Complete() {
		t.Fatal("a visit error must never be complete")
	}
}

func TestAnUnknownListingErrorIsIncompleteAndNeverComplete(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.listErr = errors.New("the provider failed in an unknown way")
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("an unknown listing error must be incomplete, got %v", err)
	}
	dim, _ := report.Dimension(DimensionCurrentObjects)
	if dim.Verdict != VerdictIncomplete || dim.Reason != ReasonProviderError {
		t.Fatalf("an unclassified error must be incomplete with provider_error, got %+v", dim)
	}
	if report.Complete() {
		t.Fatal("an unknown listing error must never be complete")
	}
}

func TestAPermissionErrorIsClassifiedAsPermissionDenied(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.listErr = fmt.Errorf("access denied: %w", fs.ErrPermission)
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("a permission failure must be incomplete, got %v", err)
	}
	dim, _ := report.Dimension(DimensionCurrentObjects)
	if dim.Verdict != VerdictIncomplete || dim.Reason != ReasonPermissionDenied {
		t.Fatalf("a permission failure must be classified as permission_denied, got %+v", dim)
	}
}

func TestAProviderWithoutListCapabilityIsUnsupportedAndNeverComplete(t *testing.T) {
	provider := newScanProvider() // no capabilities at all
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("an unsupported provider must be incomplete, got %v", err)
	}
	dim, ok := report.Dimension(DimensionCurrentObjects)
	if !ok {
		t.Fatal("current_objects must be reported even when unsupported")
	}
	if dim.Verdict != VerdictUnsupported || dim.Reason != ReasonCapabilityUnsupported {
		t.Fatalf("a provider without list_objects must be unsupported, got %+v", dim)
	}
	if dim.Verdict == VerdictComplete || dim.Count != 0 || dim.Bytes != 0 {
		t.Fatalf("an unsupported capability must never look like an empty complete bucket, got %+v", dim)
	}
	if provider.listCalls != 0 {
		t.Fatal("the listing must not be attempted without the capability")
	}
	if report.Complete() {
		t.Fatal("an unsupported capability must never be complete")
	}
}

func TestAnEmptyPrefixIsRefusedWithoutAReport(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrEmptyPrefix) {
		t.Fatalf("an empty prefix must be refused, got %v", err)
	}
	if !strings.Contains(err.Error(), string(ReasonEmptyPrefix)) {
		t.Fatalf("the refusal must carry the %q reason, got %v", ReasonEmptyPrefix, err)
	}
	if len(report.Dimensions) != 0 || report.Prefix != "" || !report.StartedAt.IsZero() {
		t.Fatalf("a refused scan must not produce a report, got %+v", report)
	}
	if report.Complete() || report.Trusted() {
		t.Fatal("an empty report must never be complete")
	}
	if provider.listCalls != 0 {
		t.Fatal("a refused scan must not touch the provider")
	}
}

func TestUnsupportedAndUnimplementedDimensionsAreExplicitlyRegistered(t *testing.T) {
	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.objects = []objstore.ObjectSummary{{Key: "e2ee/obj-1", Size: 5}}
	scanner := NewScanner(e2eestore.NewAttachmentMemory(), provider, "e2ee/")

	report, err := scanner.Scan(context.Background())
	if !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("the first slice must always be incomplete, got %v", err)
	}
	if len(report.Dimensions) != 12 {
		t.Fatalf("expected 12 dimension entries, got %d", len(report.Dimensions))
	}
	expected := map[string]Reason{
		DimensionHistoricalVersions:         ReasonCapabilityUnsupported,
		DimensionDeleteMarkers:              ReasonCapabilityUnsupported,
		DimensionIncompleteMultipartUploads: ReasonCapabilityUnsupported,
		DimensionMigrationTempCopies:        ReasonCapabilityUnsupported,
		DimensionRetentionLocked:            ReasonCapabilityUnsupported,
		DimensionPendingDeletion:            ReasonNotImplemented,
		DimensionHistoricalBackends:         ReasonNotImplemented,
		DimensionIncrementalCounters:        ReasonNotImplemented,
		DimensionRecordToStorage:            ReasonNotImplemented,
		DimensionReconciliationCorrection:   ReasonNotImplemented,
	}
	for name, reason := range expected {
		dim, ok := report.Dimension(name)
		if !ok {
			t.Errorf("dimension %q must be explicitly registered", name)
			continue
		}
		if dim.Verdict != VerdictUnsupported {
			t.Errorf("dimension %q must be unsupported, got %+v", name, dim)
		}
		if dim.Reason != reason {
			t.Errorf("dimension %q must carry reason %q, got %q", name, reason, dim.Reason)
		}
		if dim.Detail == "" {
			t.Errorf("dimension %q must explain what is missing", name)
		}
	}
	orphaned, ok := report.Dimension(DimensionOrphanedObjects)
	if !ok {
		t.Fatal("orphaned_objects must be reported")
	}
	if orphaned.Verdict != VerdictIncomplete || orphaned.Reason != ReasonNotImplemented {
		t.Fatalf("orphaned_objects cannot derive orphaned bytes yet and must stay incomplete, got %+v", orphaned)
	}
	if orphaned.Detail == "" {
		t.Fatal("orphaned_objects must explain what is missing")
	}
	if report.Complete() || report.Trusted() {
		t.Fatal("the report must never be complete while dimensions are missing")
	}
}

// guardedStore panics if a scan ever writes a usage counter, so a read-only
// scan cannot silently touch the metric.
type guardedStore struct {
	e2eestore.AttachmentStore
	usageWrites int
}

func (s *guardedStore) AddUsage(context.Context, *e2eestore.AttachmentUsage) error {
	s.usageWrites++
	panic("capacity: a read-only scan must never write a usage counter")
}

func TestTheScanIsReadOnly(t *testing.T) {
	ctx := context.Background()
	inner := e2eestore.NewAttachmentMemory()
	if err := inner.CreateObject(ctx, &e2eestore.AttachmentObject{
		ObjectID:         "recorded-1",
		OwnerUserID:      "user-a",
		Provider:         "minio",
		Bucket:           "bucket-1",
		ObjectKey:        "e2ee/recorded-1",
		State:            e2eestore.AttachmentStateBound,
		CiphertextLength: 10,
		LifecycleVersion: 1,
	}); err != nil {
		t.Fatalf("seed the record: %v", err)
	}
	if err := inner.AddUsage(ctx, &e2eestore.AttachmentUsage{
		Scope: "total", Day: "2026-12-30", AddedBytes: 10, ObjectCount: 1,
	}); err != nil {
		t.Fatalf("seed the usage counter: %v", err)
	}
	beforeUsage, err := inner.GetUsage(ctx, "total", "2026-12-30")
	if err != nil {
		t.Fatalf("read the seeded usage: %v", err)
	}
	beforeObject, err := inner.GetObject(ctx, "recorded-1")
	if err != nil {
		t.Fatalf("read the seeded object: %v", err)
	}

	provider := newScanProvider(objstore.CapabilityListObjects)
	provider.objects = []objstore.ObjectSummary{
		{Key: "e2ee/recorded-1", Size: 10},
		{Key: "e2ee/orphan-1", Size: 5},
	}
	guard := &guardedStore{AttachmentStore: inner}
	if _, err := NewScanner(guard, provider, "e2ee/").Scan(ctx); !errors.Is(err, ErrIncompleteStatistics) {
		t.Fatalf("expected an incomplete scan, got %v", err)
	}
	if guard.usageWrites != 0 {
		t.Fatal("the scan wrote a usage counter")
	}
	if len(provider.mutations) != 0 {
		t.Fatalf("the scan mutated the provider: %v", provider.mutations)
	}
	afterUsage, err := inner.GetUsage(ctx, "total", "2026-12-30")
	if err != nil {
		t.Fatalf("read the usage after the scan: %v", err)
	}
	if *afterUsage != *beforeUsage {
		t.Fatalf("the usage counter changed from %+v to %+v", beforeUsage, afterUsage)
	}
	afterObject, err := inner.GetObject(ctx, "recorded-1")
	if err != nil {
		t.Fatalf("read the object after the scan: %v", err)
	}
	if afterObject.State != beforeObject.State || afterObject.LifecycleVersion != beforeObject.LifecycleVersion {
		t.Fatalf("the object record changed from %+v to %+v", beforeObject, afterObject)
	}
}

// TestThePackageSourceContainsNoWriteOrDeleteCall statically proves that the
// production code of this package has no call that could write a counter,
// delete an object, abort an upload or change a record.
func TestThePackageSourceContainsNoWriteOrDeleteCall(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	forbidden := []string{
		".AddUsage(",
		".DeleteObject(",
		".DeleteObjects(",
		".DeleteObjectVersion(",
		".AbortMultipartUpload(",
		".CreateObject(",
		".UpdateObjectState(",
		".CompleteUploadSession(",
		".AbortUploadSession(",
		".AddReference(",
		".RevokeReferenceAccess(",
		".DestroyReference(",
		".MigrateReferenceIdentity(",
		".RemoveReference(",
		".RecountReferences(",
		".CreateDeleteTask(",
		".UpdateDeleteTask(",
		".AppendLifecycleEvent(",
		"e2ee_attachment_usage",
	}
	scanned := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		scanned++
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			code := line
			if idx := strings.Index(code, "//"); idx >= 0 {
				code = code[:idx]
			}
			for _, token := range forbidden {
				if strings.Contains(code, token) {
					t.Errorf("%s:%d calls a forbidden write/delete path %q", name, i+1, token)
				}
			}
		}
	}
	if scanned == 0 {
		t.Fatal("no production source was scanned")
	}
}
