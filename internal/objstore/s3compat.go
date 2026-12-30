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
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// ErrBucketMismatch means a deletion was asked for in a bucket this adapter is
// not bound to. Deleting in the wrong bucket is irreversible, so it is refused.
var ErrBucketMismatch = errors.New("objstore: the adapter is not bound to this bucket")

// VersionLockChecker is implemented by an adapter that can tell whether one
// specific version is protected by an object lock.
//
// It matters because an object lock protects a VERSION, not the key: on a
// versioned bucket a plain delete only adds a delete marker and is allowed even
// while a version is locked, so a key-level answer is not enough before a
// version is removed.
type VersionLockChecker interface {
	ObjectLockBlocksVersionDelete(ctx context.Context, key, versionID string) (bool, error)
}

// BucketNamer is implemented by an adapter that is bound to exactly one bucket.
//
// A collector must check it against the bucket recorded on the object before it
// deletes anything: a storage backend switch or a configuration mistake must
// never turn into a deletion in the wrong bucket.
type BucketNamer interface {
	Bucket() string
}

// S3Config describes one S3-compatible endpoint and the single bucket the
// adapter is bound to.
type S3Config struct {
	// Engine is the provider name recorded on an object. It must match what
	// the object record says, otherwise the collector will not find it.
	Engine string
	Bucket string
	// Endpoint is a full URL, for example https://s3.example.com.
	Endpoint        string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Region          string
}

// S3Compatible is a Lifecycle over an S3-compatible API.
//
// It exists because the upstream abstraction github.com/openimsdk/tools/s3
// exposes only DeleteObject and AbortMultipartUpload, which cannot reclaim a
// versioned object completely. This adapter talks to the provider directly
// with the same credentials and the same bucket, and it reports honestly what
// it can prove.
//
// It is deliberately bound to ONE bucket: every method operates on that bucket
// only, and a caller must confirm the bucket recorded on the object first.
type S3Compatible struct {
	engine string
	bucket string
	client *minio.Client
	// core exposes the low-level calls the high-level client keeps unexported,
	// aborting an unfinished upload among them.
	core *minio.Core
}

var _ Lifecycle = (*S3Compatible)(nil)
var _ BucketNamer = (*S3Compatible)(nil)
var _ VersionLockChecker = (*S3Compatible)(nil)

// NewS3Compatible returns an adapter for one bucket of one S3-compatible
// endpoint.
func NewS3Compatible(cfg S3Config) (*S3Compatible, error) {
	if cfg.Engine == "" {
		return nil, errors.New("objstore: an s3 adapter needs its engine name")
	}
	if cfg.Bucket == "" {
		return nil, errors.New("objstore: an s3 adapter needs its bucket")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("objstore: parse endpoint: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("objstore: endpoint %q has no host", cfg.Endpoint)
	}
	opts := &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken),
		Secure: u.Scheme == "https",
		Region: cfg.Region,
	}
	client, err := minio.New(u.Host, opts)
	if err != nil {
		return nil, fmt.Errorf("objstore: new s3 client: %w", err)
	}
	return &S3Compatible{
		engine: cfg.Engine,
		bucket: cfg.Bucket,
		client: client,
		core:   &minio.Core{Client: client},
	}, nil
}

func (s *S3Compatible) Engine() string { return s.engine }

func (s *S3Compatible) Bucket() string { return s.bucket }

// Capabilities reports what this adapter can actually do.
//
// Object lifecycle rules are reported as absent on purpose: this adapter never
// configures bucket lifecycle rules, and a collector must not depend on them.
func (s *S3Compatible) Capabilities() map[Capability]bool {
	return map[Capability]bool{
		CapabilityDeleteObject:         true,
		CapabilityDeleteObjects:        true,
		CapabilityDeleteObjectVersion:  true,
		CapabilityListObjectVersions:   true,
		CapabilityAbortMultipartUpload: true,
		CapabilityListMultipartUploads: true,
		CapabilityObjectLifecycle:      false,
		CapabilityObjectLockDetection:  true,
		CapabilityDeleteVerification:   true,
		CapabilityListObjects:          true,
	}
}

func (s *S3Compatible) Supports(c Capability) bool { return s.Capabilities()[c] }

// DeleteObject removes the current version of an object.
//
// On a versioned bucket this is NOT a complete physical deletion: it leaves
// noncurrent versions and adds a delete marker. The caller must confirm with
// VerifyDeleted before it records the object as reclaimed.
func (s *S3Compatible) DeleteObject(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}

// DeleteObjects removes several current versions in one call.
func (s *S3Compatible) DeleteObjects(ctx context.Context, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	objects := make(chan minio.ObjectInfo, len(keys))
	for _, key := range keys {
		objects <- minio.ObjectInfo{Key: key}
	}
	close(objects)
	var first error
	for res := range s.client.RemoveObjects(ctx, s.bucket, objects, minio.RemoveObjectsOptions{}) {
		if res.Err != nil && first == nil {
			first = fmt.Errorf("objstore: delete %s: %w", res.ObjectName, res.Err)
		}
	}
	return first
}

// DeleteObjectVersion removes one specific version.
//
// GovernanceBypass is deliberately never set: bypassing a governance lock
// would defeat the very retention the lock exists for, and a compliance lock
// cannot be bypassed at all.
func (s *S3Compatible) DeleteObjectVersion(ctx context.Context, key, versionID string) error {
	if versionID == "" {
		return errors.New("objstore: a version delete needs a version id")
	}
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{VersionID: versionID})
}

// ListObjectVersions returns every stored version of exactly one key, including
// noncurrent versions and delete markers.
//
// The prefix listing is filtered down to the exact key: a key that happens to
// be a prefix of other keys must never make those other objects part of a
// reclamation.
func (s *S3Compatible) ListObjectVersions(ctx context.Context, key string) ([]ObjectVersion, error) {
	out := make([]ObjectVersion, 0, 4)
	for info := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:       key,
		Recursive:    true,
		WithVersions: true,
	}) {
		if info.Err != nil {
			return nil, fmt.Errorf("objstore: list versions of %s: %w", key, info.Err)
		}
		if info.Key != key {
			continue
		}
		out = append(out, ObjectVersion{
			Key:            info.Key,
			VersionID:      info.VersionID,
			IsDeleteMarker: info.IsDeleteMarker,
			Size:           info.Size,
		})
	}
	return out, nil
}

// AbortMultipartUpload discards an unfinished upload and its parts.
func (s *S3Compatible) AbortMultipartUpload(ctx context.Context, uploadID, key string) error {
	if uploadID == "" {
		return errors.New("objstore: an abort needs an upload id")
	}
	return s.core.AbortMultipartUpload(ctx, s.bucket, key, uploadID)
}

// ListMultipartUploads returns the unfinished uploads under a prefix.
func (s *S3Compatible) ListMultipartUploads(ctx context.Context, prefix string) ([]MultipartUpload, error) {
	out := make([]MultipartUpload, 0, 4)
	for info := range s.client.ListIncompleteUploads(ctx, s.bucket, prefix, true) {
		if info.Err != nil {
			return nil, fmt.Errorf("objstore: list unfinished uploads: %w", info.Err)
		}
		out = append(out, MultipartUpload{Key: info.Key, UploadID: info.UploadID})
	}
	return out, nil
}

// ListObjects visits every current object under a prefix.
//
// It lists the current objects only: a versioned bucket keeps historical
// versions this listing does not report, and a delete marker hides a key from
// it. A caller that must account for every stored byte has to ask for the
// versions of one key as well.
func (s *S3Compatible) ListObjects(ctx context.Context, prefix string, visit func(ObjectSummary) error) error {
	if visit == nil {
		return errors.New("objstore: a listing needs a visitor")
	}
	for info := range s.client.ListObjects(ctx, s.bucket, minio.ListObjectsOptions{
		Prefix:    prefix,
		Recursive: true,
	}) {
		if info.Err != nil {
			return fmt.Errorf("objstore: list objects under %s: %w", prefix, info.Err)
		}
		if err := visit(ObjectSummary{Key: info.Key, Size: info.Size}); err != nil {
			return err
		}
	}
	return nil
}

// ObjectLockBlocksDelete reports whether a retention lock or a legal hold
// prevents the deletion.
//
// The bucket configuration is read first: a bucket without object lock cannot
// hold a locked object, and asking per object would only produce noise. An
// unknown error is returned rather than read as "not locked", so a caller
// retries instead of deleting something it cannot judge.
func (s *S3Compatible) ObjectLockBlocksDelete(ctx context.Context, key string) (bool, error) {
	return s.ObjectLockBlocksVersionDelete(ctx, key, "")
}

// ObjectLockBlocksVersionDelete reports whether a retention lock or a legal
// hold prevents removing one specific version.
//
// An empty versionID asks about the current version. An unknown error is
// returned rather than read as "not locked", so a caller retries instead of
// deleting something it cannot judge.
func (s *S3Compatible) ObjectLockBlocksVersionDelete(ctx context.Context, key, versionID string) (bool, error) {
	enabled, err := s.bucketHasObjectLock(ctx)
	if err != nil {
		return false, err
	}
	if !enabled {
		return false, nil
	}
	status, err := s.client.GetObjectLegalHold(ctx, s.bucket, key, minio.GetObjectLegalHoldOptions{
		VersionID: versionID,
	})
	if err != nil {
		if isNoSuchObject(err) {
			return false, nil
		}
		return false, fmt.Errorf("objstore: read legal hold of %s: %w", key, err)
	}
	if status != nil && *status == minio.LegalHoldEnabled {
		return true, nil
	}
	mode, until, err := s.client.GetObjectRetention(ctx, s.bucket, key, versionID)
	if err != nil {
		if isNoSuchObject(err) || isNoRetention(err) {
			// The object simply carries no retention, which is not a lock.
			return false, nil
		}
		return false, fmt.Errorf("objstore: read retention of %s: %w", key, err)
	}
	if mode != nil && until != nil && until.After(time.Now()) {
		return true, nil
	}
	return false, nil
}

// bucketHasObjectLock reports whether the bucket has object lock enabled.
func (s *S3Compatible) bucketHasObjectLock(ctx context.Context) (bool, error) {
	enabled, _, _, _, err := s.client.GetObjectLockConfig(ctx, s.bucket)
	if err != nil {
		if isNoObjectLockConfiguration(err) {
			return false, nil
		}
		return false, fmt.Errorf("objstore: read object lock config of %s: %w", s.bucket, err)
	}
	return strings.EqualFold(enabled, "Enabled"), nil
}

// VerifyDeleted confirms that no version of the object remains.
//
// It proves absence by enumerating versions, so it is only as strong as the
// listing consistency of the provider. It never reports success for a weaker
// check.
func (s *S3Compatible) VerifyDeleted(ctx context.Context, key string) error {
	versions, err := s.ListObjectVersions(ctx, key)
	if err != nil {
		return err
	}
	if len(versions) > 0 {
		return fmt.Errorf("objstore: %d version(s) of %s remain", len(versions), key)
	}
	return nil
}

// isNoSuchObject reports whether the provider says the object or version does
// not exist.
func isNoSuchObject(err error) bool {
	code := minio.ToErrorResponse(err).Code
	return code == "NoSuchKey" || code == "NoSuchVersion" || code == "NoSuchObject"
}

// isNoObjectLockConfiguration reports whether the bucket simply has no object
// lock configuration, which is not a failure.
func isNoObjectLockConfiguration(err error) bool {
	code := minio.ToErrorResponse(err).Code
	return code == "ObjectLockConfigurationNotFoundError"
}

// isNoRetention reports whether the provider says this object carries no
// retention configuration. That is the normal case for an unlocked object, not
// a failure and not a lock.
func isNoRetention(err error) bool {
	code := minio.ToErrorResponse(err).Code
	return code == "NoSuchObjectLockConfiguration" || code == "ObjectLockConfigurationNotFoundError"
}
