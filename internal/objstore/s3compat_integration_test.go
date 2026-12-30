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

package objstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/minio/minio-go/v7"
)

// These tests create and destroy buckets. They must never run against a
// production bucket, so the endpoint has to be supplied explicitly and the
// tests skip without it.
//
// Required environment:
//
//	OPENIM_S3_TEST_ENDPOINT     e.g. http://127.0.0.1:9000
//	OPENIM_S3_TEST_ACCESS_KEY
//	OPENIM_S3_TEST_SECRET_KEY
//
// Optional: OPENIM_S3_TEST_REGION
func s3TestEnv(t *testing.T) (endpoint, accessKey, secretKey, region string) {
	t.Helper()
	endpoint = os.Getenv("OPENIM_S3_TEST_ENDPOINT")
	if endpoint == "" {
		t.Skip("OPENIM_S3_TEST_ENDPOINT is not set; skipping the isolated object-store tests")
	}
	accessKey = os.Getenv("OPENIM_S3_TEST_ACCESS_KEY")
	secretKey = os.Getenv("OPENIM_S3_TEST_SECRET_KEY")
	region = os.Getenv("OPENIM_S3_TEST_REGION")
	return endpoint, accessKey, secretKey, region
}

func newTestClient(t *testing.T) *minio.Client {
	t.Helper()
	endpoint, accessKey, secretKey, region := s3TestEnv(t)
	adapter, err := NewS3Compatible(S3Config{
		Engine:          "test",
		Bucket:          "unused",
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		Region:          region,
	})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	return adapter.client
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("read random: %v", err)
	}
	return hex.EncodeToString(buf)
}

// newIsolatedBucket creates a bucket with a random name and removes it when the
// test ends.
func newIsolatedBucket(t *testing.T, client *minio.Client, prefix string, versioning, objectLock bool) string {
	t.Helper()
	ctx := context.Background()
	name := "openim-e2ee-" + prefix + "-" + randomSuffix(t)
	if err := client.MakeBucket(ctx, name, minio.MakeBucketOptions{ObjectLocking: objectLock}); err != nil {
		t.Fatalf("make bucket %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		err := client.RemoveBucketWithOptions(ctx, name, minio.RemoveBucketOptions{ForceDelete: true})
		if err == nil {
			return
		}
		// ForceDelete is a MinIO extension and is refused on some buckets, so
		// fall back to removing every version and marker explicitly.
		for info := range client.ListObjects(ctx, name, minio.ListObjectsOptions{
			Recursive:    true,
			WithVersions: true,
		}) {
			if info.Err != nil {
				t.Logf("cleanup listing of bucket %s failed: %v", name, info.Err)
				return
			}
			rmErr := client.RemoveObject(ctx, name, info.Key, minio.RemoveObjectOptions{VersionID: info.VersionID})
			if rmErr != nil {
				t.Logf("cleanup of %s@%s failed: %v", info.Key, info.VersionID, rmErr)
				return
			}
		}
		if rmErr := client.RemoveBucket(ctx, name); rmErr != nil {
			t.Logf("cleanup of bucket %s failed: %v", name, rmErr)
		}
	})
	if versioning {
		err := client.SetBucketVersioning(ctx, name, minio.BucketVersioningConfiguration{
			Status: minio.Enabled,
		})
		if err != nil {
			t.Fatalf("enable versioning on %s: %v", name, err)
		}
	}
	return name
}

// newTestAdapter returns an adapter bound to one isolated bucket.
func newTestAdapter(t *testing.T, bucket string) *S3Compatible {
	t.Helper()
	endpoint, accessKey, secretKey, region := s3TestEnv(t)
	adapter, err := NewS3Compatible(S3Config{
		Engine:          "test",
		Bucket:          bucket,
		Endpoint:        endpoint,
		AccessKeyID:     accessKey,
		SecretAccessKey: secretKey,
		Region:          region,
	})
	if err != nil {
		t.Fatalf("new adapter: %v", err)
	}
	if adapter.Bucket() != bucket {
		t.Fatalf("adapter bucket = %q, want %q", adapter.Bucket(), bucket)
	}
	return adapter
}

func putTestObject(t *testing.T, client *minio.Client, bucket, key, body string) {
	t.Helper()
	_, err := client.PutObject(context.Background(), bucket, key,
		bytes.NewReader([]byte(body)), int64(len(body)), minio.PutObjectOptions{})
	if err != nil {
		t.Fatalf("put %s/%s: %v", bucket, key, err)
	}
}

// TestS3CompatibleCapabilitiesAreHonest pins what the adapter claims: it can
// prove a complete deletion, and it does not claim to manage bucket lifecycle
// rules.
func TestS3CompatibleCapabilitiesAreHonest(t *testing.T) {
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "caps", false, false)
	adapter := newTestAdapter(t, bucket)

	if !ReclaimsCompletely(adapter) {
		t.Fatal("an s3-compatible adapter must be able to prove a complete deletion")
	}
	missing := MissingCapabilities(adapter)
	if len(missing) != 1 || missing[0] != CapabilityObjectLifecycle {
		t.Fatalf("missing capabilities = %v, want only object lifecycle", missing)
	}
}

// TestS3CompatiblePlainDeleteIsNotACompleteDeletion is the rule the collector
// depends on: on a versioned bucket a successful plain delete still leaves
// versions behind, so it must never be recorded as a reclamation.
func TestS3CompatiblePlainDeleteIsNotACompleteDeletion(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "plain", true, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "objects/one", "first")
	putTestObject(t, client, bucket, "objects/one", "second")

	if err := adapter.DeleteObject(ctx, "objects/one"); err != nil {
		t.Fatalf("plain delete: %v", err)
	}
	versions, err := adapter.ListObjectVersions(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) < 2 {
		t.Fatalf("versions after a plain delete = %d, want the data versions to survive", len(versions))
	}
	if err := adapter.VerifyDeleted(ctx, "objects/one"); err == nil {
		t.Fatal("a plain delete on a versioned bucket must not verify as deleted")
	}
}

// TestS3CompatibleReclaimsEveryVersion proves a complete reclamation: every
// version and every delete marker is removed, and only then does verification
// succeed.
func TestS3CompatibleReclaimsEveryVersion(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "versions", true, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "objects/one", "first")
	putTestObject(t, client, bucket, "objects/one", "second")
	if err := adapter.DeleteObject(ctx, "objects/one"); err != nil {
		t.Fatalf("plain delete: %v", err)
	}

	versions, err := adapter.ListObjectVersions(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	for _, v := range versions {
		if v.VersionID == "" {
			t.Fatalf("version without an id: %+v", v)
		}
		if err := adapter.DeleteObjectVersion(ctx, "objects/one", v.VersionID); err != nil {
			t.Fatalf("delete version %s: %v", v.VersionID, err)
		}
	}
	if err := adapter.VerifyDeleted(ctx, "objects/one"); err != nil {
		t.Fatalf("verify deleted: %v", err)
	}
	remaining, err := adapter.ListObjectVersions(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list versions after reclamation: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("versions survived: %+v", remaining)
	}
}

// TestS3CompatibleListsOnlyTheExactKey pins that a key which happens to be a
// prefix of other keys never drags those other objects into a reclamation.
func TestS3CompatibleListsOnlyTheExactKey(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "prefix", true, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "objects/a", "a")
	putTestObject(t, client, bucket, "objects/ab", "ab")
	putTestObject(t, client, bucket, "objects/abc", "abc")

	versions, err := adapter.ListObjectVersions(ctx, "objects/a")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) != 1 || versions[0].Key != "objects/a" {
		t.Fatalf("versions = %+v, want only objects/a", versions)
	}
}

// TestS3CompatibleAbortsAnUnfinishedUpload covers the part of a reclamation
// that a plain object delete never touches: an abandoned multipart upload and
// its parts.
func TestS3CompatibleAbortsAnUnfinishedUpload(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "multipart", false, false)
	adapter := newTestAdapter(t, bucket)

	uploadID, err := adapter.core.NewMultipartUpload(ctx, bucket, "objects/one", minio.PutObjectOptions{})
	if err != nil {
		t.Fatalf("new multipart upload: %v", err)
	}
	part := make([]byte, 5*1024*1024)
	if _, err := adapter.core.PutObjectPart(ctx, bucket, "objects/one", uploadID, 1,
		bytes.NewReader(part), int64(len(part)), minio.PutObjectPartOptions{}); err != nil {
		t.Fatalf("put part: %v", err)
	}

	uploads, err := adapter.ListMultipartUploads(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list unfinished uploads: %v", err)
	}
	found := false
	for _, u := range uploads {
		if u.UploadID == uploadID {
			found = true
		}
	}
	if !found {
		t.Fatalf("unfinished upload %s was not listed: %+v", uploadID, uploads)
	}

	if err := adapter.AbortMultipartUpload(ctx, uploadID, "objects/one"); err != nil {
		t.Fatalf("abort multipart upload: %v", err)
	}
	after, err := adapter.ListMultipartUploads(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list unfinished uploads after abort: %v", err)
	}
	for _, u := range after {
		if u.UploadID == uploadID {
			t.Fatal("the unfinished upload survived the abort")
		}
	}
}

// TestS3CompatibleDeletesInBatch covers the batch capability.
func TestS3CompatibleDeletesInBatch(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "batch", false, false)
	adapter := newTestAdapter(t, bucket)
	keys := []string{"objects/one", "objects/two", "objects/three"}
	for _, key := range keys {
		putTestObject(t, client, bucket, key, "body")
	}

	if err := adapter.DeleteObjects(ctx, keys); err != nil {
		t.Fatalf("batch delete: %v", err)
	}
	for _, key := range keys {
		if err := adapter.VerifyDeleted(ctx, key); err != nil {
			t.Fatalf("verify %s: %v", key, err)
		}
	}
}

// TestS3CompatibleDetectsALegalHold pins that a locked object is reported as
// blocked instead of being deleted, and that a bucket without object lock is
// not reported as locked.
func TestS3CompatibleDetectsALegalHold(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	plain := newIsolatedBucket(t, client, "nolock", false, false)
	plainAdapter := newTestAdapter(t, plain)
	putTestObject(t, client, plain, "objects/one", "body")
	blocked, err := plainAdapter.ObjectLockBlocksDelete(ctx, "objects/one")
	if err != nil {
		t.Fatalf("object lock on a bucket without lock: %v", err)
	}
	if blocked {
		t.Fatal("a bucket without object lock must not report a lock")
	}

	bucket := newIsolatedBucket(t, client, "lock", true, true)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "objects/one", "body")

	versions, err := adapter.ListObjectVersions(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) != 1 || versions[0].VersionID == "" {
		t.Fatalf("versions = %+v, want exactly one addressable version", versions)
	}
	locked := versions[0].VersionID

	on := minio.LegalHoldEnabled
	err = client.PutObjectLegalHold(ctx, bucket, "objects/one", minio.PutObjectLegalHoldOptions{
		VersionID: locked,
		Status:    &on,
	})
	if err != nil {
		t.Fatalf("put legal hold: %v", err)
	}

	blocked, err = adapter.ObjectLockBlocksDelete(ctx, "objects/one")
	if err != nil {
		t.Fatalf("object lock with a legal hold: %v", err)
	}
	if !blocked {
		t.Fatal("a legal hold must be reported as blocking")
	}
	blocked, err = adapter.ObjectLockBlocksVersionDelete(ctx, "objects/one", locked)
	if err != nil {
		t.Fatalf("version lock with a legal hold: %v", err)
	}
	if !blocked {
		t.Fatal("a legal hold on a version must be reported as blocking that version")
	}

	// An object lock protects a VERSION. Removing the locked version must
	// fail, while a plain delete only adds a delete marker and is allowed.
	if err := adapter.DeleteObjectVersion(ctx, "objects/one", locked); err == nil {
		t.Fatal("a locked version must not be removed")
	}
	if err := adapter.DeleteObject(ctx, "objects/one"); err != nil {
		t.Fatalf("plain delete on a versioned bucket: %v", err)
	}
	afterPlain, err := adapter.ListObjectVersions(ctx, "objects/one")
	if err != nil {
		t.Fatalf("list versions after a plain delete: %v", err)
	}
	survived := false
	for _, v := range afterPlain {
		if v.VersionID == locked {
			survived = true
		}
	}
	if !survived {
		t.Fatal("the locked version must survive a plain delete")
	}

	off := minio.LegalHoldDisabled
	err = client.PutObjectLegalHold(ctx, bucket, "objects/one", minio.PutObjectLegalHoldOptions{
		VersionID: locked,
		Status:    &off,
	})
	if err != nil {
		t.Fatalf("release legal hold: %v", err)
	}
	blocked, err = adapter.ObjectLockBlocksVersionDelete(ctx, "objects/one", locked)
	if err != nil {
		t.Fatalf("version lock after release: %v", err)
	}
	if blocked {
		t.Fatal("a released legal hold must not block")
	}

	for _, v := range afterPlain {
		if err := adapter.DeleteObjectVersion(ctx, "objects/one", v.VersionID); err != nil {
			t.Fatalf("delete version %s: %v", v.VersionID, err)
		}
	}
	if err := adapter.VerifyDeleted(ctx, "objects/one"); err != nil {
		t.Fatalf("verify deleted: %v", err)
	}
}

// TestS3CompatibleRefusesAnEmptyVersionID pins that a version delete without a
// version id is refused rather than turned into a plain delete.
func TestS3CompatibleRefusesAnEmptyVersionID(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "noversion", true, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "objects/one", "body")

	err := adapter.DeleteObjectVersion(ctx, "objects/one", "")
	if err == nil {
		t.Fatal("a version delete without a version id must be refused")
	}
	if errors.Is(err, ErrUnsupported) {
		t.Fatal("the refusal must not be reported as an unsupported capability")
	}
	if err := adapter.AbortMultipartUpload(ctx, "", "objects/one"); err == nil {
		t.Fatal("an abort without an upload id must be refused")
	}
}
