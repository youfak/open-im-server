package attachment

import (
	"context"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// seedGrantingReference adds a message reference one user holds and returns
// the authoritative record.
//
// A zero expiresAt means the reference has no access window of its own.
func seedGrantingReference(
	t *testing.T,
	store *e2eestore.AttachmentMemory,
	objectID, userID string,
	expiresAt int64,
) *e2eestore.AttachmentReference {
	t.Helper()
	ref, err := store.AddReference(context.Background(), &e2eestore.AttachmentReference{
		ObjectID:       objectID,
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "conversation-1",
		Seq:            7,
		UserID:         userID,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		t.Fatalf("seed the reference: %v", err)
	}
	return ref
}

// downloadFor runs one download and returns the response and the error.
func downloadFor(srv *attachmentServer, userID, objectID string) (*pbattachment.GetE2EEAttachmentURLResp, error) {
	return srv.GetE2EEAttachmentURL(ctxAs(userID), &pbattachment.GetE2EEAttachmentURLReq{ObjectID: objectID})
}

func TestACallerWithoutAReferenceGetsNoCredential(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)

	if _, err := downloadFor(srv, testUser, testObject); err == nil {
		t.Fatal("an object no reference points at must not grant a credential")
	}
	if auth.calls != 0 {
		t.Fatal("a caller without a reference must be refused before any authorization runs")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for a caller without a reference")
	}
}

func TestAReferenceHeldByAnotherUserGrantsNothing(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	seedGrantingReference(t, store, testObject, testOther, 0)

	if _, err := downloadFor(srv, testUser, testObject); err == nil {
		t.Fatal("a reference of another user must not authorize this caller")
	}
	if auth.calls != 0 {
		t.Fatal("a caller without a reference of their own must be refused before any authorization runs")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for a caller who holds no reference")
	}
}

func TestARevokedReferenceStopsGrantingAccessImmediately(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	ref := seedGrantingReference(t, store, testObject, testUser, 0)

	if _, err := store.RevokeReferenceAccess(context.Background(), ref.ReferenceID,
		e2eestore.AttachmentReferenceReasonReferenceRemoved, 1000); err != nil {
		t.Fatalf("revoke the reference: %v", err)
	}

	if _, err := downloadFor(srv, testUser, testObject); err == nil {
		t.Fatal("a revoked reference must stop granting access immediately")
	}
	if auth.calls != 0 {
		t.Fatal("a revoked reference must be refused before any authorization runs")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created after the access was revoked")
	}
}

func TestADestroyedReferenceStopsGrantingAccess(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	ref := seedGrantingReference(t, store, testObject, testUser, 0)

	if _, err := store.DestroyReference(context.Background(), ref.ReferenceID, 1000); err != nil {
		t.Fatalf("destroy the reference: %v", err)
	}

	if _, err := downloadFor(srv, testUser, testObject); err == nil {
		t.Fatal("a destroyed reference must not authorize a download")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for a destroyed reference")
	}
}

func TestAReferenceWhoseWindowEndedGrantsNothing(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	// The access window of the reference ends exactly now.
	seedGrantingReference(t, store, testObject, testUser, 1000)

	if _, err := downloadFor(srv, testUser, testObject); err == nil {
		t.Fatal("a reference whose access window ended must not authorize a download")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created after the access window ended")
	}
}

func TestTheCredentialNeverOutlivesTheReferenceWindow(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	seedGrantingReference(t, store, testObject, testUser, 1000+30000)

	resp, err := downloadFor(srv, testUser, testObject)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if want := int64(1000 + 30000); resp.GetExpireTime() != want {
		t.Fatalf("the credential must end with the access window %d, got %d", want, resp.GetExpireTime())
	}
	if len(storage.accessTTLs) != 1 || storage.accessTTLs[0] != 30*time.Second {
		t.Fatalf("the storage credential must be bounded by the access window, got %v", storage.accessTTLs)
	}
}

func TestTheCredentialNeverOutlivesTheServerStorageLifetime(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 1000+60000)
	seedGrantingReference(t, store, testObject, testUser, 0)

	resp, err := downloadFor(srv, testUser, testObject)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if want := int64(1000 + 60000); resp.GetExpireTime() != want {
		t.Fatalf("the credential must end with the server storage lifetime %d, got %d", want, resp.GetExpireTime())
	}
	if len(storage.accessTTLs) != 1 || storage.accessTTLs[0] != 60*time.Second {
		t.Fatalf("the storage credential must be bounded by the server storage lifetime, got %v", storage.accessTTLs)
	}
}
