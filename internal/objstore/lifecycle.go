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

// Package objstore is the object-storage adapter of the attachment lifecycle.
//
// The upstream abstraction github.com/openimsdk/tools/s3 exposes only
// DeleteObject and AbortMultipartUpload. That is not enough to reclaim an
// attachment completely: with versioning enabled a successful DeleteObject
// leaves noncurrent versions and a delete marker behind, and an unfinished
// multipart upload cannot be discovered without ListMultipartUploads.
//
// This package therefore states the capabilities the lifecycle needs, reports
// honestly which of them a provider actually has, and refuses an operation it
// cannot perform. It never reports success for something it did not do, and it
// never lets a plain delete be mistaken for a complete physical deletion
// (AGENTS.md section 16.6, ADR 0009 section 2.18).
package objstore

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/openimsdk/tools/s3"
)

// ErrUnsupported means the provider cannot perform the operation. It is a
// hard failure, never a reason to fall back to a weaker operation that would
// be reported as success.
var ErrUnsupported = errors.New("objstore: capability is not supported by this provider")

// Capability names one object-storage capability the attachment lifecycle
// needs. The set is closed: adding a member is a reviewed change.
type Capability string

const (
	CapabilityDeleteObject         Capability = "delete_object"
	CapabilityDeleteObjects        Capability = "delete_objects"
	CapabilityDeleteObjectVersion  Capability = "delete_object_version"
	CapabilityListObjectVersions   Capability = "list_object_versions"
	CapabilityAbortMultipartUpload Capability = "abort_multipart_upload"
	CapabilityListMultipartUploads Capability = "list_multipart_uploads"
	CapabilityObjectLifecycle      Capability = "object_lifecycle"
	CapabilityObjectLockDetection  Capability = "object_lock_detection"
	CapabilityDeleteVerification   Capability = "delete_verification"
	CapabilityListObjects          Capability = "list_objects"
)

// AllCapabilities is the complete reviewed capability set.
var AllCapabilities = []Capability{
	CapabilityDeleteObject,
	CapabilityDeleteObjects,
	CapabilityDeleteObjectVersion,
	CapabilityListObjectVersions,
	CapabilityAbortMultipartUpload,
	CapabilityListMultipartUploads,
	CapabilityObjectLifecycle,
	CapabilityObjectLockDetection,
	CapabilityDeleteVerification,
	CapabilityListObjects,
}

// ObjectVersion is one stored version of an object.
type ObjectVersion struct {
	Key       string
	VersionID string
	// IsDeleteMarker reports whether this version is a delete marker rather
	// than data. A delete marker must never be mistaken for a reclaimed object.
	IsDeleteMarker bool
	Size           int64
}

// MultipartUpload is one unfinished multipart upload.
type MultipartUpload struct {
	Key      string
	UploadID string
}

// ObjectSummary is one CURRENT object of a bucket listing.
//
// It carries no name, no content type and no user metadata: an end-to-end
// encrypted attachment object is opaque ciphertext, and a listing must never
// become a source of file metadata. Historical versions are not part of it; a
// caller that needs them must ask for one key.
type ObjectSummary struct {
	Key  string
	Size int64
}

// Lifecycle is the surface the attachment garbage collector needs.
//
// Every method either performs the operation or returns ErrUnsupported. None
// of them may report success for a weaker operation.
type Lifecycle interface {
	// Engine names the provider, so a historical object can still be reclaimed
	// after the deployment switched to another one.
	Engine() string

	// Capabilities reports what this provider actually supports. A false entry
	// is a fact, not a hint: the matching method must return ErrUnsupported.
	Capabilities() map[Capability]bool

	// Supports is a convenience over Capabilities.
	Supports(c Capability) bool

	// DeleteObject removes the current version of an object.
	//
	// It is NOT a complete physical deletion when the provider versions
	// objects. Callers must confirm with VerifyDeleted before they record an
	// object as reclaimed.
	DeleteObject(ctx context.Context, key string) error

	// DeleteObjects removes several objects in one call.
	DeleteObjects(ctx context.Context, keys []string) error

	// DeleteObjectVersion removes one specific version.
	DeleteObjectVersion(ctx context.Context, key, versionID string) error

	// ListObjectVersions returns every stored version of one object, including
	// noncurrent versions and delete markers.
	ListObjectVersions(ctx context.Context, key string) ([]ObjectVersion, error)

	// AbortMultipartUpload discards an unfinished upload and its parts.
	AbortMultipartUpload(ctx context.Context, uploadID, key string) error

	// ListMultipartUploads returns the unfinished uploads under a prefix, so an
	// abandoned upload can be discovered and reclaimed.
	ListMultipartUploads(ctx context.Context, prefix string) ([]MultipartUpload, error)

	// ListObjects visits every current object under a prefix.
	//
	// It visits instead of returning a slice on purpose: a bucket can hold far
	// more objects than fit in memory, and a silently truncated listing would
	// make a reconciliation look complete when it is not. Historical versions
	// and delete markers are NOT included.
	ListObjects(ctx context.Context, prefix string, visit func(ObjectSummary) error) error

	// ObjectLockBlocksDelete reports whether a retention lock prevents the
	// deletion. A blocked deletion must surface as a blocked state, never as a
	// silent success.
	ObjectLockBlocksDelete(ctx context.Context, key string) (bool, error)

	// VerifyDeleted confirms that no version of the object remains.
	//
	// It must return ErrUnsupported when the provider cannot enumerate
	// versions, because in that case a plain delete cannot be shown to have
	// removed everything.
	VerifyDeleted(ctx context.Context, key string) error
}

// Adapter wraps an upstream s3.Interface.
//
// The upstream interface supports DeleteObject and AbortMultipartUpload only,
// so every other capability is reported as absent and every matching method
// returns ErrUnsupported. Nothing here pretends to do more than it can.
type Adapter struct {
	inner s3.Interface
}

var _ Lifecycle = (*Adapter)(nil)

// NewAdapter wraps an upstream object-storage client.
func NewAdapter(inner s3.Interface) *Adapter {
	return &Adapter{inner: inner}
}

func (a *Adapter) Engine() string { return a.inner.Engine() }

func (a *Adapter) Capabilities() map[Capability]bool {
	return map[Capability]bool{
		CapabilityDeleteObject:         true,
		CapabilityAbortMultipartUpload: true,

		// Absent in the upstream interface. Each of these is a real gap, not an
		// oversight of this adapter: filling them requires provider SDK work.
		CapabilityDeleteObjects:        false,
		CapabilityDeleteObjectVersion:  false,
		CapabilityListObjectVersions:   false,
		CapabilityListMultipartUploads: false,
		CapabilityObjectLifecycle:      false,
		CapabilityObjectLockDetection:  false,
		CapabilityDeleteVerification:   false,
		CapabilityListObjects:          false,
	}
}

func (a *Adapter) Supports(c Capability) bool { return a.Capabilities()[c] }

func (a *Adapter) DeleteObject(ctx context.Context, key string) error {
	return a.inner.DeleteObject(ctx, key)
}

func (a *Adapter) AbortMultipartUpload(ctx context.Context, uploadID, key string) error {
	return a.inner.AbortMultipartUpload(ctx, uploadID, key)
}

func unsupported(c Capability) error {
	return fmt.Errorf("%w: %s", ErrUnsupported, c)
}

func (a *Adapter) DeleteObjects(ctx context.Context, keys []string) error {
	return unsupported(CapabilityDeleteObjects)
}

func (a *Adapter) DeleteObjectVersion(ctx context.Context, key, versionID string) error {
	return unsupported(CapabilityDeleteObjectVersion)
}

func (a *Adapter) ListObjectVersions(ctx context.Context, key string) ([]ObjectVersion, error) {
	return nil, unsupported(CapabilityListObjectVersions)
}

func (a *Adapter) ListMultipartUploads(ctx context.Context, prefix string) ([]MultipartUpload, error) {
	return nil, unsupported(CapabilityListMultipartUploads)
}

func (a *Adapter) ListObjects(ctx context.Context, prefix string, visit func(ObjectSummary) error) error {
	return unsupported(CapabilityListObjects)
}

func (a *Adapter) ObjectLockBlocksDelete(ctx context.Context, key string) (bool, error) {
	return false, unsupported(CapabilityObjectLockDetection)
}

// VerifyDeleted refuses to confirm a deletion it cannot check. A provider that
// cannot enumerate versions cannot show that a plain delete removed everything,
// so the collector must treat the object as not yet reclaimed.
func (a *Adapter) VerifyDeleted(ctx context.Context, key string) error {
	return unsupported(CapabilityDeleteVerification)
}

// MissingCapabilities returns the capabilities a provider lacks, in a stable
// order. It exists so an operator and a test can see the gap without reading
// prose.
func MissingCapabilities(l Lifecycle) []Capability {
	caps := l.Capabilities()
	missing := make([]Capability, 0, len(AllCapabilities))
	for _, c := range AllCapabilities {
		if !caps[c] {
			missing = append(missing, c)
		}
	}
	sort.Slice(missing, func(i, j int) bool { return missing[i] < missing[j] })
	return missing
}

// ReclaimsCompletely reports whether a provider can prove that an object is
// physically gone. A false result means the collector must not record the
// object as reclaimed.
func ReclaimsCompletely(l Lifecycle) bool {
	return l.Supports(CapabilityListObjectVersions) &&
		l.Supports(CapabilityDeleteObjectVersion) &&
		l.Supports(CapabilityDeleteVerification)
}
