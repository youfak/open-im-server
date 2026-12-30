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
	"testing"
	"time"

	"github.com/openimsdk/tools/s3"
)

// recordingClient is a stand-in for an upstream object-storage client. It is
// not a cryptographic double: it only records which calls the adapter
// delegates, so a test can prove that a supported operation really reaches the
// provider and an unsupported one never does.
type recordingClient struct {
	deleted   []string
	aborted   []string
	deleteErr error
}

func (c *recordingClient) Engine() string { return "recording" }

func (c *recordingClient) PartLimit() (*s3.PartLimit, error) { return nil, nil }

func (c *recordingClient) InitiateMultipartUpload(ctx context.Context, name string, opt *s3.PutOption) (*s3.InitiateMultipartUploadResult, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) CompleteMultipartUpload(ctx context.Context, uploadID string, name string, parts []s3.Part) (*s3.CompleteMultipartUploadResult, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) PartSize(ctx context.Context, size int64) (int64, error) { return 0, nil }

func (c *recordingClient) AuthSign(ctx context.Context, uploadID string, name string, expire time.Duration, partNumbers []int) (*s3.AuthSignResult, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) PresignedPutObject(ctx context.Context, name string, expire time.Duration, opt *s3.PutOption) (*s3.PresignedPutResult, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) DeleteObject(ctx context.Context, name string) error {
	c.deleted = append(c.deleted, name)
	return c.deleteErr
}

func (c *recordingClient) CopyObject(ctx context.Context, src string, dst string) (*s3.CopyObjectInfo, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) StatObject(ctx context.Context, name string) (*s3.ObjectInfo, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) IsNotFound(err error) bool { return false }

func (c *recordingClient) AbortMultipartUpload(ctx context.Context, uploadID string, name string) error {
	c.aborted = append(c.aborted, uploadID+"|"+name)
	return nil
}

func (c *recordingClient) ListUploadedParts(ctx context.Context, uploadID string, name string, partNumberMarker int, maxParts int) (*s3.ListUploadedPartsResult, error) {
	return nil, ErrUnsupported
}

func (c *recordingClient) AccessURL(ctx context.Context, name string, expire time.Duration, opt *s3.AccessURLOption) (string, error) {
	return "", ErrUnsupported
}

func (c *recordingClient) FormData(ctx context.Context, name string, size int64, contentType string, duration time.Duration) (*s3.FormData, error) {
	return nil, ErrUnsupported
}

var _ s3.Interface = (*recordingClient)(nil)

func TestAdapterReportsOnlyWhatTheUpstreamInterfaceCanDo(t *testing.T) {
	a := NewAdapter(&recordingClient{})
	caps := a.Capabilities()
	if len(caps) != len(AllCapabilities) {
		t.Fatalf("the adapter must report every capability, got %d want %d", len(caps), len(AllCapabilities))
	}
	for _, c := range AllCapabilities {
		if _, ok := caps[c]; !ok {
			t.Fatalf("capability %q is not reported", c)
		}
	}
	// Only these two exist in the upstream interface.
	if !caps[CapabilityDeleteObject] || !caps[CapabilityAbortMultipartUpload] {
		t.Fatal("the two upstream operations must be reported as supported")
	}
	for _, c := range []Capability{
		CapabilityDeleteObjects,
		CapabilityDeleteObjectVersion,
		CapabilityListObjectVersions,
		CapabilityListMultipartUploads,
		CapabilityObjectLifecycle,
		CapabilityObjectLockDetection,
		CapabilityDeleteVerification,
		CapabilityListObjects,
	} {
		if caps[c] {
			t.Errorf("capability %q must be reported as absent until a provider implements it", c)
		}
	}
}

func TestAdapterRefusesEveryOperationItCannotPerform(t *testing.T) {
	ctx := context.Background()
	client := &recordingClient{}
	a := NewAdapter(client)

	if err := a.DeleteObjects(ctx, []string{"k"}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("DeleteObjects must be refused, got %v", err)
	}
	if err := a.DeleteObjectVersion(ctx, "k", "v"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("DeleteObjectVersion must be refused, got %v", err)
	}
	if _, err := a.ListObjectVersions(ctx, "k"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ListObjectVersions must be refused, got %v", err)
	}
	if _, err := a.ListMultipartUploads(ctx, "p"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ListMultipartUploads must be refused, got %v", err)
	}
	if _, err := a.ObjectLockBlocksDelete(ctx, "k"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ObjectLockBlocksDelete must be refused, got %v", err)
	}
	if err := a.VerifyDeleted(ctx, "k"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("VerifyDeleted must be refused, got %v", err)
	}
	if err := a.ListObjects(ctx, "p", func(ObjectSummary) error { return nil }); !errors.Is(err, ErrUnsupported) {
		t.Errorf("ListObjects must be refused, got %v", err)
	}

	// A refused operation must never reach the provider.
	if len(client.deleted) != 0 || len(client.aborted) != 0 {
		t.Fatalf("a refused operation reached the provider: deleted=%v aborted=%v", client.deleted, client.aborted)
	}
}

func TestAdapterDelegatesTheTwoSupportedOperations(t *testing.T) {
	ctx := context.Background()
	client := &recordingClient{}
	a := NewAdapter(client)
	if err := a.DeleteObject(ctx, "objects/obj-1"); err != nil {
		t.Fatal(err)
	}
	if err := a.AbortMultipartUpload(ctx, "up-1", "objects/obj-1"); err != nil {
		t.Fatal(err)
	}
	if len(client.deleted) != 1 || client.deleted[0] != "objects/obj-1" {
		t.Fatalf("DeleteObject was not delegated: %v", client.deleted)
	}
	if len(client.aborted) != 1 || client.aborted[0] != "up-1|objects/obj-1" {
		t.Fatalf("AbortMultipartUpload was not delegated: %v", client.aborted)
	}
	if a.Engine() != "recording" {
		t.Fatalf("the engine must be reported so a historical object stays reclaimable, got %q", a.Engine())
	}
}

// A plain delete must never be recorded as a complete physical reclamation
// when the provider cannot enumerate versions.
func TestAPlainDeleteIsNeverACompleteReclamation(t *testing.T) {
	ctx := context.Background()
	a := NewAdapter(&recordingClient{})
	if err := a.DeleteObject(ctx, "objects/obj-1"); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyDeleted(ctx, "objects/obj-1"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("verification must be refused rather than assumed, got %v", err)
	}
	if ReclaimsCompletely(a) {
		t.Fatal("a provider that cannot enumerate versions must not be reported as reclaiming completely")
	}
}

func TestMissingCapabilitiesIsCompleteAndStablyOrdered(t *testing.T) {
	a := NewAdapter(&recordingClient{})
	missing := MissingCapabilities(a)
	if len(missing) != 8 {
		t.Fatalf("eight capabilities are absent today, got %d: %v", len(missing), missing)
	}
	for i := 1; i < len(missing); i++ {
		if missing[i-1] >= missing[i] {
			t.Fatalf("the order must be stable and strictly increasing, got %v", missing)
		}
	}
}

func TestCapabilitySetIsClosedAndUnique(t *testing.T) {
	seen := make(map[Capability]bool, len(AllCapabilities))
	for _, c := range AllCapabilities {
		if c == "" {
			t.Fatal("a capability must have a name")
		}
		if seen[c] {
			t.Fatalf("capability %q is listed twice", c)
		}
		seen[c] = true
	}
	if len(AllCapabilities) != 10 {
		t.Fatalf("the reviewed capability set has ten members, got %d", len(AllCapabilities))
	}
}
