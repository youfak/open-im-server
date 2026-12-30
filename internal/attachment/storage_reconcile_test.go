package attachment

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

const reconcilePrefix = "e2ee/"

func newReconcileProvider(engine, bucket string, objects map[string]int64) *bucketBoundProvider {
	p := newFullProvider(engine)
	p.objects = objects
	return &bucketBoundProvider{fakeProvider: p, bucket: bucket}
}

func seedReconcileRecord(
	t *testing.T,
	store *e2eestore.AttachmentMemory,
	objectID, provider, bucket, key string,
	ciphertextLength int64,
) {
	t.Helper()
	if err := store.CreateObject(context.Background(), &e2eestore.AttachmentObject{
		ObjectID:         objectID,
		OwnerUserID:      "user-a",
		Provider:         provider,
		Bucket:           bucket,
		ObjectKey:        key,
		State:            e2eestore.AttachmentStateBound,
		CiphertextLength: ciphertextLength,
		LifecycleVersion: 1,
	}); err != nil {
		t.Fatalf("seed the record: %v", err)
	}
}

func TestAnObjectWithoutARecordIsReportedAndNeverRemoved(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 10})

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if report.Examined != 1 || report.Matched != 0 || report.Anomalies != 1 {
		t.Fatalf("an object no record accounts for must be reported, got %+v", report)
	}
	if len(report.AnomalyDetails) != 1 || report.AnomalyDetails[0].Kind != StorageAnomalyUnrecorded {
		t.Fatalf("expected one unrecorded anomaly, got %+v", report.AnomalyDetails)
	}
	if len(provider.deletedObjects) != 0 || len(provider.deletedVersions) != 0 || len(provider.abortedUploads) != 0 {
		t.Fatal("a reconciliation must never remove anything")
	}
}

func TestAMatchedObjectIsCountedAndItsSizeDriftIsReported(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 12})
	seedReconcileRecord(t, store, "obj-1", "minio", "bucket-1", "e2ee/obj-1", 10)

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if report.Examined != 1 || report.Matched != 1 || report.Anomalies != 0 {
		t.Fatalf("a recorded object of this bucket must match, got %+v", report)
	}
	if report.MatchedBytes != 12 || report.RecordedBytes != 10 || report.SizeDriftBytes != 2 {
		t.Fatalf("the drift between the stored size and the record must be reported, got %+v", report)
	}
}

func TestARecordOfAnotherBucketIsNeverMatched(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 10})
	seedReconcileRecord(t, store, "obj-1", "minio", "other-bucket", "e2ee/obj-1", 10)

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if report.Matched != 0 || report.Anomalies != 1 {
		t.Fatalf("a record of another bucket must never match, got %+v", report)
	}
	got := report.AnomalyDetails[0]
	if got.Kind != StorageAnomalyForeignRecord || got.RecordedBucket != "other-bucket" {
		t.Fatalf("expected a foreign record anomaly, got %+v", got)
	}
}

func TestARecordPointingAtAnotherKeyIsReported(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 10})
	seedReconcileRecord(t, store, "obj-1", "minio", "bucket-1", "e2ee/elsewhere", 10)

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if report.Matched != 0 || report.Anomalies != 1 || report.AnomalyDetails[0].Kind != StorageAnomalyKeyMismatch {
		t.Fatalf("a record pointing at another key must be reported, got %+v", report)
	}
}

func TestAReconciliationRefusesAProviderThatCannotList(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := &bucketBoundProvider{fakeProvider: newPlainDeleteProvider("minio"), bucket: "bucket-1"}

	if _, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix); !errors.Is(err, objstore.ErrUnsupported) {
		t.Fatalf("a provider that cannot list must be refused, got %v", err)
	}
}

func TestAReconciliationRefusesAProviderThatIsNotBoundToOneBucket(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newFullProvider("minio")

	if _, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix); err == nil {
		t.Fatal("a provider that cannot name its bucket must be refused")
	}
}

func TestAReconciliationRefusesAnEmptyPrefix(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 10})

	if _, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, ""); err == nil {
		t.Fatal("a shared bucket must never be scanned as a whole")
	}
}

func TestTheAnomalyDetailsAreBounded(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	objects := make(map[string]int64, 40)
	for i := 0; i < 40; i++ {
		objects[fmt.Sprintf("e2ee/obj-%02d", i)] = 1
	}
	provider := newReconcileProvider("minio", "bucket-1", objects)

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if report.Anomalies != 40 {
		t.Fatalf("every discrepancy must be counted, got %d", report.Anomalies)
	}
	if len(report.AnomalyDetails) != maxDriftDetails {
		t.Fatalf("the detail list must stay bounded at %d, got %d", maxDriftDetails, len(report.AnomalyDetails))
	}
}

func TestAFailedListingIsNeverReportedAsAReconciliation(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := newReconcileProvider("minio", "bucket-1", map[string]int64{"e2ee/obj-1": 10})
	provider.listObjectsErr = errors.New("the provider failed")

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err == nil {
		t.Fatal("a failed listing must not be reported as a reconciliation")
	}
	if report.Examined != 0 || report.Anomalies != 0 {
		t.Fatalf("a partial listing must never be reported, got %+v", report)
	}
}

// partialListingProvider visits one object and then fails, so a test can prove
// that a partial listing is discarded instead of being reported as a
// reconciliation.
type partialListingProvider struct {
	*bucketBoundProvider
}

func (p *partialListingProvider) ListObjects(ctx context.Context, prefix string, visit func(objstore.ObjectSummary) error) error {
	if err := visit(objstore.ObjectSummary{Key: "e2ee/obj-1", Size: 10}); err != nil {
		return err
	}
	return errors.New("the provider failed halfway")
}

func TestAPartialListingIsNeverReportedAsAReconciliation(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	provider := &partialListingProvider{bucketBoundProvider: newReconcileProvider("minio", "bucket-1", nil)}

	report, err := NewStorageReconciler(store).Reconcile(context.Background(), provider, reconcilePrefix)
	if err == nil {
		t.Fatal("a partial listing must not be reported as a reconciliation")
	}
	if report.Examined != 0 || report.Anomalies != 0 {
		t.Fatalf("a partial listing must never be reported, got %+v", report)
	}
}
