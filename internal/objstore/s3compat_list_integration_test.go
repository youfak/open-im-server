package objstore

import (
	"context"
	"errors"
	"testing"
)

// TestS3CompatibleListObjectsVisitsTheCurrentObjectsOfAPrefix pins the bucket
// level listing: it visits exactly the current objects under the prefix, it
// reports their stored size, it never reports an object outside the prefix,
// and a visitor that fails stops the listing.
func TestS3CompatibleListObjectsVisitsTheCurrentObjectsOfAPrefix(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "list", false, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "e2ee/one", "12345")
	putTestObject(t, client, bucket, "e2ee/nested/two", "123")
	putTestObject(t, client, bucket, "other/three", "1")

	seen := make(map[string]int64)
	if err := adapter.ListObjects(ctx, "e2ee/", func(o ObjectSummary) error {
		seen[o.Key] = o.Size
		return nil
	}); err != nil {
		t.Fatalf("list objects: %v", err)
	}
	if len(seen) != 2 || seen["e2ee/one"] != 5 || seen["e2ee/nested/two"] != 3 {
		t.Fatalf("listing = %v, want exactly the two objects under e2ee/", seen)
	}

	stop := errors.New("stop")
	if err := adapter.ListObjects(ctx, "e2ee/", func(ObjectSummary) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("a failing visitor must stop the listing, got %v", err)
	}
	if err := adapter.ListObjects(ctx, "e2ee/", nil); err == nil {
		t.Fatal("a listing without a visitor must be refused")
	}
}

// TestS3CompatibleListObjectsHidesAKeyBehindADeleteMarker documents what the
// listing does NOT report: on a versioned bucket a deleted key disappears from
// the current listing while its versions still exist, so a listing alone can
// never prove that storage was reclaimed.
func TestS3CompatibleListObjectsHidesAKeyBehindADeleteMarker(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	bucket := newIsolatedBucket(t, client, "listver", true, false)
	adapter := newTestAdapter(t, bucket)
	putTestObject(t, client, bucket, "e2ee/gone", "payload")

	if err := adapter.DeleteObject(ctx, "e2ee/gone"); err != nil {
		t.Fatalf("plain delete: %v", err)
	}
	seen := 0
	if err := adapter.ListObjects(ctx, "e2ee/", func(ObjectSummary) error {
		seen++
		return nil
	}); err != nil {
		t.Fatalf("list objects: %v", err)
	}
	if seen != 0 {
		t.Fatalf("a key behind a delete marker must not be listed as a current object, got %d", seen)
	}
	versions, err := adapter.ListObjectVersions(ctx, "e2ee/gone")
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) == 0 {
		t.Fatal("the versions must still exist: a listing alone can never prove a reclamation")
	}
}
