package attachment

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// usageDay is the day bucket of the pinned clock the tests use.
const usageDay = "1970-01-01"

func completeUpload(t *testing.T, srv *attachmentServer, ctx context.Context, uploadID string) error {
	t.Helper()
	_, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID: uploadID,
		Parts:    []string{"etag-1", "etag-2", "etag-3"},
	})
	return err
}

// A completed upload occupies capacity, so it is accounted in the scopes the
// collector releases from. Without this the buckets only ever grew on the
// release side and could never describe what is stored.
func TestACompletedUploadIsAccountedInItsScopes(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)

	resp := initiateUpload(t, srv, ctx, testObject, 10)
	if err := completeUpload(t, srv, ctx, resp.GetUploadID()); err != nil {
		t.Fatalf("complete: %v", err)
	}

	for _, scope := range []string{"total", "user:" + testUser} {
		got, err := store.GetUsage(context.Background(), scope, usageDay)
		if err != nil {
			t.Fatalf("usage of %s: %v", scope, err)
		}
		if got.AddedBytes != 10 {
			t.Fatalf("%s: added bytes = %d, want 10", scope, got.AddedBytes)
		}
		if got.ObjectCount != 1 {
			t.Fatalf("%s: object count = %d, want 1", scope, got.ObjectCount)
		}
		if got.ReleasedBytes != 0 {
			t.Fatalf("%s: an upload must not record released bytes", scope)
		}
	}
}

// The day bucket must come from the server clock, in UTC, exactly like the
// collector's release accounting.
func TestTheUsageDayFollowsTheServerClock(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	nowMs := time.Date(2026, 12, 30, 23, 59, 59, 0, time.UTC).UnixMilli()
	srv, store, _ := newTestServer(t, storage, nowMs)
	ctx := ctxAs(testUser)

	resp := initiateUpload(t, srv, ctx, testObject, 10)
	if err := completeUpload(t, srv, ctx, resp.GetUploadID()); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, err := store.GetUsage(context.Background(), "total", "2026-12-30"); err != nil {
		t.Fatalf("the bucket of the server day must exist: %v", err)
	}
}

// A retried completion must not count the same object twice.
func TestARetriedCompletionIsNotCountedTwice(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)

	resp := initiateUpload(t, srv, ctx, testObject, 10)
	if err := completeUpload(t, srv, ctx, resp.GetUploadID()); err != nil {
		t.Fatalf("the first completion: %v", err)
	}
	if err := completeUpload(t, srv, ctx, resp.GetUploadID()); err == nil {
		t.Fatal("a second completion of a closed session must be refused")
	}

	got, err := store.GetUsage(context.Background(), "total", usageDay)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if got.AddedBytes != 10 || got.ObjectCount != 1 {
		t.Fatalf("a retried completion must not count twice, got %+v", got)
	}
}

// An upload that never became usable must never be accounted: the collector
// would release bytes that were never added.
func TestAnUploadThatNeverBecameUsableIsNotAccounted(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)

	// A checksum that differs from the declared one fails the completion.
	resp, err := srv.InitiateE2EEUpload(ctx, &pbattachment.InitiateE2EEUploadReq{
		ObjectID:           testObject,
		ContainerVersion:   e2atV1(),
		CiphertextLength:   10,
		ChunkSize:          4,
		ChecksumAlgorithm:  "sha256",
		CiphertextChecksum: []byte{1, 2, 3},
	})
	if err != nil {
		t.Fatalf("initiate: %v", err)
	}
	if _, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID:           resp.GetUploadID(),
		Parts:              []string{"etag-1"},
		CiphertextChecksum: []byte{1, 2, 4},
	}); err == nil {
		t.Fatal("a mismatching checksum must fail the upload")
	}

	// An aborted upload is not accounted either.
	other := initiateUpload(t, srv, ctx, testObject2, 10)
	if _, err := srv.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{UploadID: other.GetUploadID()}); err != nil {
		t.Fatalf("abort: %v", err)
	}

	if _, err := store.GetUsage(context.Background(), "total", usageDay); err == nil {
		t.Fatal("no bucket may exist when nothing became usable")
	} else if !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("unexpected error: %v", err)
	}
}
