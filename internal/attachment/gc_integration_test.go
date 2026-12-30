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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
)

// This test creates and destroys a bucket, so it must never run against a
// production bucket: the endpoint has to be supplied explicitly and the test
// skips without it.
//
//	OPENIM_S3_TEST_ENDPOINT     e.g. http://127.0.0.1:9000
//	OPENIM_S3_TEST_ACCESS_KEY
//	OPENIM_S3_TEST_SECRET_KEY
func s3Env(t *testing.T) (endpoint, accessKey, secretKey, region string) {
	t.Helper()
	endpoint = os.Getenv("OPENIM_S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("OPENIM_S3_TEST_ENDPOINT is not set; skipping the isolated object-store test")
	}
	return endpoint,
		os.Getenv("OPENIM_S3_TEST_ACCESS_KEY"),
		os.Getenv("OPENIM_S3_TEST_SECRET_KEY"),
		os.Getenv("OPENIM_S3_TEST_REGION")
}

func newS3Client(t *testing.T, endpoint, accessKey, secretKey, region string) *minio.Client {
	t.Helper()
	u, err := url.Parse(endpoint)
	if err != nil {
		t.Fatalf("parse endpoint: %v", err)
	}
	client, err := minio.New(u.Host, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: u.Scheme == "https",
		Region: region,
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	return client
}

// newIsolatedVersionedBucket creates a versioned bucket and removes it when the
// test ends.
func newIsolatedVersionedBucket(t *testing.T, client *minio.Client, name string) {
	t.Helper()
	ctx := context.Background()
	if err := client.MakeBucket(ctx, name, minio.MakeBucketOptions{}); err != nil {
		t.Fatalf("make bucket %s: %v", name, err)
	}
	t.Cleanup(func() {
		cleanCtx := context.Background()
		err := client.RemoveBucketWithOptions(cleanCtx, name, minio.RemoveBucketOptions{ForceDelete: true})
		if err == nil {
			return
		}
		for info := range client.ListObjects(cleanCtx, name, minio.ListObjectsOptions{
			Recursive:    true,
			WithVersions: true,
		}) {
			if info.Err != nil {
				t.Logf("cleanup listing of %s failed: %v", name, info.Err)
				return
			}
			if rmErr := client.RemoveObject(cleanCtx, name, info.Key,
				minio.RemoveObjectOptions{VersionID: info.VersionID}); rmErr != nil {
				t.Logf("cleanup of %s@%s failed: %v", info.Key, info.VersionID, rmErr)
				return
			}
		}
		if rmErr := client.RemoveBucket(cleanCtx, name); rmErr != nil {
			t.Logf("cleanup of bucket %s failed: %v", name, rmErr)
		}
	})
	err := client.SetBucketVersioning(ctx, name, minio.BucketVersioningConfiguration{Status: minio.Enabled})
	if err != nil {
		t.Fatalf("enable versioning on %s: %v", name, err)
	}
}

func randomBucket(t *testing.T, prefix string) string {
	t.Helper()
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("read random: %v", err)
	}
	return "openim-e2ee-" + prefix + "-" + hex.EncodeToString(buf)
}

// TestACollectorRunReclaimsARealVersionedObject is the end-to-end evidence: a
// real provider, a real versioned bucket, a real deletion and a real
// verification, driven through the state machine, the authoritative review,
// the persisted task and the worker.
func TestACollectorRunReclaimsARealVersionedObject(t *testing.T) {
	ctx := context.Background()
	endpoint, accessKey, secretKey, region := s3Env(t)
	bucket := randomBucket(t, "collector")

	adapter, err := objstore.NewS3Compatible(objstore.S3Config{
		Engine:          "minio",
		Bucket:          bucket,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		Region:          region,
	})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	client := newS3Client(t, endpoint, accessKey, secretKey, region)
	newIsolatedVersionedBucket(t, client, bucket)

	for _, body := range []string{"first version", "second version"} {
		_, err := client.PutObject(ctx, bucket, "objects/obj-1",
			bytes.NewReader([]byte(body)), int64(len(body)), minio.PutObjectOptions{})
		if err != nil {
			t.Fatalf("put object: %v", err)
		}
	}

	store := e2eestore.NewAttachmentMemory()
	manager := newTestManager(store)
	executor := NewExecutor(store, ProviderSet{"minio": adapter})
	worker := NewWorker(manager, executor, store, NopLogger{}, nil, func() int64 { return 2_000 })
	newTestObjectWith(t, store, &e2eestore.AttachmentObject{
		ObjectID:              "obj-1",
		OwnerUserID:           "owner-1",
		Provider:              "minio",
		Bucket:                bucket,
		ObjectKey:             "objects/obj-1",
		CiphertextLength:      4096,
		State:                 e2eestore.AttachmentStateActive,
		StorageExpiresAt:      1_500,
		UnreferencedExpiresAt: 1_500,
		LifecycleVersion:      1,
		CreatedAt:             1_000,
		UpdatedAt:             1_000,
	})

	if _, err := manager.RequestDestruction(ctx, "obj-1", "conv-1", 7); err != nil {
		t.Fatalf("request destruction: %v", err)
	}
	plan, err := manager.PlanDeletion(ctx, "obj-1", ReclaimReasonDestruction,
		e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		t.Fatalf("plan deletion: %v", err)
	}
	if plan.Blocked || len(plan.Tasks) != 1 {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	report, err := worker.RunDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("run due tasks: %v", err)
	}
	if report.Completed != 1 || report.Blocked != 0 || report.Retried != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateDeleted {
		t.Fatalf("object state = %v, want DELETED", got)
	}
	if err := adapter.VerifyDeleted(ctx, "objects/obj-1"); err != nil {
		t.Fatalf("the object must really be gone: %v", err)
	}
	if report.ReleasedBytes != 4096 {
		t.Fatalf("released bytes = %d, want 4096", report.ReleasedBytes)
	}
}
