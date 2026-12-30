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
package attachment

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

// StorageAnomalyKind names one discrepancy between what the object storage
// holds and what the records say.
type StorageAnomalyKind string

const (
	// StorageAnomalyUnrecorded is an object the storage holds that no record
	// accounts for.
	//
	// It is reported and NEVER removed: without a record there is no owner, no
	// lifecycle and no authority to delete anything on its behalf.
	StorageAnomalyUnrecorded StorageAnomalyKind = "unrecorded"

	// StorageAnomalyKeyMismatch is an object whose record points at another
	// key. Nothing may be inferred about it.
	StorageAnomalyKeyMismatch StorageAnomalyKind = "key_mismatch"

	// StorageAnomalyForeignRecord is an object whose record names another
	// provider or another bucket. It must never be reclaimed through this
	// adapter.
	StorageAnomalyForeignRecord StorageAnomalyKind = "foreign_record"
)

// StorageAnomaly is one discrepancy.
type StorageAnomaly struct {
	Kind     StorageAnomalyKind
	Key      string
	ObjectID string
	// RecordedProvider and RecordedBucket are set for a foreign record.
	RecordedProvider string
	RecordedBucket   string
}

// StorageReconcileReport is the outcome of one read-only reconciliation.
//
// It counts what the storage holds. It never changes anything.
type StorageReconcileReport struct {
	// Examined is how many current objects the listing visited.
	Examined int
	// ListedBytes is the stored size of every visited object.
	ListedBytes int64
	// Matched counts the objects a record accounts for in this provider and
	// this bucket.
	Matched int
	// MatchedBytes is the stored size of the matched objects.
	MatchedBytes int64
	// RecordedBytes is the ciphertext length the records claim for the matched
	// objects, and SizeDriftBytes is MatchedBytes minus RecordedBytes.
	RecordedBytes  int64
	SizeDriftBytes int64
	// Anomalies counts every discrepancy, including the ones beyond the
	// bounded detail list.
	Anomalies int
	// AnomalyDetails is bounded by maxDriftDetails, so a pathological backlog
	// cannot grow a report without limit.
	AnomalyDetails []StorageAnomaly
}

// StorageReconciler compares what the object storage holds with what the
// records say.
//
// It is READ ONLY. It never deletes an object, never aborts an upload, never
// writes a record and never writes a counter: an object the storage holds
// without a record has no ownership evidence, so nothing may be removed on its
// behalf, and a counter must not be corrected from a listing that does not
// include historical versions.
type StorageReconciler struct {
	store e2eestore.AttachmentStore
}

// NewStorageReconciler returns a reconciler over one store.
func NewStorageReconciler(store e2eestore.AttachmentStore) *StorageReconciler {
	return &StorageReconciler{store: store}
}

// Reconcile compares the current objects under prefix with the records.
//
// It requires a provider that can list a bucket AND that is bound to exactly
// one bucket: a listing of a bucket the adapter cannot name must never be
// matched against records. It requires a non-empty prefix: a shared bucket
// must never be scanned as a whole.
//
// The object id is derived from the key by removing the prefix, which is how
// the upload path builds the key. A record that points at another key, another
// provider or another bucket is reported and never matched.
//
// It covers the storage-to-records direction only. A record whose object is
// missing from the storage needs an enumeration of the records, which this
// reconciliation does not perform.
func (r *StorageReconciler) Reconcile(
	ctx context.Context,
	provider objstore.Lifecycle,
	prefix string,
) (StorageReconcileReport, error) {
	var report StorageReconcileReport
	if r == nil || r.store == nil {
		return report, errors.New("attachment: a storage reconciliation needs a store")
	}
	if provider == nil {
		return report, errors.New("attachment: a storage reconciliation needs a provider")
	}
	if !provider.Supports(objstore.CapabilityListObjects) {
		return report, fmt.Errorf("attachment: %w", objstore.ErrUnsupported)
	}
	bounder, ok := provider.(objstore.BucketNamer)
	if !ok {
		return report, errors.New("attachment: a storage reconciliation needs a provider bound to one bucket")
	}
	if prefix == "" {
		return report, errors.New("attachment: a storage reconciliation needs an object key prefix")
	}
	bucket := bounder.Bucket()
	engine := provider.Engine()

	err := provider.ListObjects(ctx, prefix, func(o objstore.ObjectSummary) error {
		report.Examined++
		report.ListedBytes += o.Size
		objectID := strings.TrimPrefix(o.Key, prefix)
		if objectID == "" || objectID == o.Key {
			// The key does not carry an object id under this prefix, so no
			// record can be looked up for it.
			report.add(StorageAnomaly{Kind: StorageAnomalyUnrecorded, Key: o.Key})
			return nil
		}
		record, err := r.store.GetObject(ctx, objectID)
		switch {
		case errors.Is(err, e2eestore.ErrNotFound):
			report.add(StorageAnomaly{Kind: StorageAnomalyUnrecorded, Key: o.Key, ObjectID: objectID})
			return nil
		case err != nil:
			// An unknown store failure must never be read as "no record".
			return err
		case record == nil:
			report.add(StorageAnomaly{Kind: StorageAnomalyUnrecorded, Key: o.Key, ObjectID: objectID})
			return nil
		}
		switch {
		case record.ObjectKey != o.Key:
			report.add(StorageAnomaly{Kind: StorageAnomalyKeyMismatch, Key: o.Key, ObjectID: objectID})
		case record.Provider != engine || record.Bucket != bucket:
			report.add(StorageAnomaly{
				Kind:             StorageAnomalyForeignRecord,
				Key:              o.Key,
				ObjectID:         objectID,
				RecordedProvider: record.Provider,
				RecordedBucket:   record.Bucket,
			})
		default:
			report.Matched++
			report.MatchedBytes += o.Size
			report.RecordedBytes += record.CiphertextLength
		}
		return nil
	})
	if err != nil {
		// A partial listing must never be reported as a reconciliation.
		return StorageReconcileReport{}, err
	}
	report.SizeDriftBytes = report.MatchedBytes - report.RecordedBytes
	return report, nil
}

func (r *StorageReconcileReport) add(a StorageAnomaly) {
	r.Anomalies++
	if len(r.AnomalyDetails) < maxDriftDetails {
		r.AnomalyDetails = append(r.AnomalyDetails, a)
	}
}
