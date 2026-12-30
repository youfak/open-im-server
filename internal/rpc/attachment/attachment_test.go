package attachment

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/mcontext"
	"github.com/openimsdk/tools/s3"
	"google.golang.org/grpc"
)

// fakeStorage is an object storage that records what it was asked to do.
// It never touches a real bucket.
type fakeStorage struct {
	engine   string
	bucket   string
	partSize int64
	statSize int64

	initiatedKeys []string
	abortedIDs    []string
	completedIDs  []string
	accessKeys    []string
	accessTTLs    []time.Duration

	failAbort bool
}

func (f *fakeStorage) Engine() string { return f.engine }

func (f *fakeStorage) PartLimit() (*s3.PartLimit, error) {
	return &s3.PartLimit{MinPartSize: 1, MaxPartSize: 1 << 30, MaxNumSize: 10000}, nil
}

func (f *fakeStorage) PartSize(context.Context, int64) (int64, error) { return f.partSize, nil }

func (f *fakeStorage) InitiateMultipartUpload(_ context.Context, key string) (string, string, error) {
	f.initiatedKeys = append(f.initiatedKeys, key)
	return f.bucket, "provider-upload-1", nil
}

func (f *fakeStorage) AuthSign(_ context.Context, uploadID, key string, _ time.Duration, partNumbers []int) (*s3.AuthSignResult, error) {
	parts := make([]s3.SignPart, 0, len(partNumbers))
	for _, n := range partNumbers {
		parts = append(parts, s3.SignPart{
			PartNumber: n,
			URL:        "https://storage.invalid/" + key + "?part=" + string(rune('0'+n%10)),
			Query:      url.Values{"uploadId": []string{uploadID}},
			Header:     http.Header{"X-Part": []string{"1"}},
		})
	}
	return &s3.AuthSignResult{URL: "https://storage.invalid/" + key, Parts: parts}, nil
}

func (f *fakeStorage) CompleteMultipartUpload(_ context.Context, uploadID, key string, parts []s3.Part) (*s3.CompleteMultipartUploadResult, error) {
	f.completedIDs = append(f.completedIDs, uploadID)
	return &s3.CompleteMultipartUploadResult{Bucket: f.bucket, Key: key, ETag: "etag"}, nil
}

func (f *fakeStorage) AbortMultipartUpload(_ context.Context, uploadID, key string) error {
	if f.failAbort {
		return errAbortFailed
	}
	f.abortedIDs = append(f.abortedIDs, uploadID)
	return nil
}

func (f *fakeStorage) StatObject(_ context.Context, key string) (*s3.ObjectInfo, error) {
	return &s3.ObjectInfo{Key: key, Size: f.statSize, ETag: "etag"}, nil
}

func (f *fakeStorage) AccessURL(_ context.Context, key string, expire time.Duration) (string, error) {
	f.accessKeys = append(f.accessKeys, key)
	f.accessTTLs = append(f.accessTTLs, expire)
	return "https://storage.invalid/" + key + "?sig=1", nil
}

// recordingS3 records the options the upstream adapter was given, so the
// content type and the absence of a filename can be asserted.
type recordingS3 struct {
	putContentType    string
	accessContentType string
	accessFilename    string
}

func (r *recordingS3) Engine() string { return "minio" }

func (r *recordingS3) PartLimit() (*s3.PartLimit, error) { return &s3.PartLimit{}, nil }

func (r *recordingS3) InitiateMultipartUpload(_ context.Context, name string, opt *s3.PutOption) (*s3.InitiateMultipartUploadResult, error) {
	if opt != nil {
		r.putContentType = opt.ContentType
	}
	return &s3.InitiateMultipartUploadResult{Bucket: "b", Key: name, UploadID: "u"}, nil
}

func (r *recordingS3) CompleteMultipartUpload(context.Context, string, string, []s3.Part) (*s3.CompleteMultipartUploadResult, error) {
	return &s3.CompleteMultipartUploadResult{}, nil
}

func (r *recordingS3) PartSize(context.Context, int64) (int64, error) { return 1, nil }

func (r *recordingS3) AuthSign(context.Context, string, string, time.Duration, []int) (*s3.AuthSignResult, error) {
	return &s3.AuthSignResult{}, nil
}

func (r *recordingS3) PresignedPutObject(context.Context, string, time.Duration, *s3.PutOption) (*s3.PresignedPutResult, error) {
	return &s3.PresignedPutResult{}, nil
}

func (r *recordingS3) DeleteObject(context.Context, string) error { return nil }

func (r *recordingS3) CopyObject(context.Context, string, string) (*s3.CopyObjectInfo, error) {
	return &s3.CopyObjectInfo{}, nil
}

func (r *recordingS3) StatObject(context.Context, string) (*s3.ObjectInfo, error) {
	return &s3.ObjectInfo{}, nil
}

func (r *recordingS3) IsNotFound(error) bool { return false }

func (r *recordingS3) AbortMultipartUpload(context.Context, string, string) error { return nil }

func (r *recordingS3) ListUploadedParts(context.Context, string, string, int, int) (*s3.ListUploadedPartsResult, error) {
	return &s3.ListUploadedPartsResult{}, nil
}

func (r *recordingS3) AccessURL(_ context.Context, name string, _ time.Duration, opt *s3.AccessURLOption) (string, error) {
	if opt != nil {
		r.accessContentType = opt.ContentType
		r.accessFilename = opt.Filename
	}
	return "https://storage.invalid/" + name, nil
}

func (r *recordingS3) FormData(context.Context, string, int64, string, time.Duration) (*s3.FormData, error) {
	return &s3.FormData{}, nil
}

var errAbortFailed = errAbort("the object storage refused the abort")

type errAbort string

func (e errAbort) Error() string { return string(e) }

// The references below have the reviewed shape: at least 32 characters of
// [A-Za-z0-9]. They never encode a property of an attachment.
const (
	testUser    = "user-a"
	testOther   = "user-b"
	testObject  = "0123456789abcdef0123456789abcdef"
	testObject2 = "fedcba9876543210fedcba9876543210"
	testBucket  = "isolated-test-bucket"
)

const (
	policyUnspecified   = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_UNSPECIFIED
	policyDefault       = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_DEFAULT
	policyFollowMessage = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FOLLOW_MESSAGE
	policyFixedTTL      = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FIXED_TTL
	policyPermanent     = pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_PERMANENT
)

func testAttachmentConfig() config.Attachment {
	return config.Attachment{
		Enabled:               true,
		ObjectKeyPrefix:       "e2ee/",
		DefaultStorageTTL:     7 * 24 * time.Hour,
		MaxStorageTTL:         30 * 24 * time.Hour,
		UploadSessionTTL:      time.Hour,
		UnreferencedTTL:       24 * time.Hour,
		DownloadCredentialTTL: 5 * time.Minute,
		MaxCiphertextLength:   1 << 20,
		MaxParts:              100,
	}
}

func newTestStorage() *fakeStorage {
	return &fakeStorage{engine: "minio", bucket: testBucket, partSize: 4}
}

func newTestServer(
	t *testing.T,
	storage ObjectStorage,
	nowMs int64,
) (*attachmentServer, *e2eestore.AttachmentMemory, *lifecycle.Manager) {
	t.Helper()
	store := e2eestore.NewAttachmentMemory()
	now := func() int64 { return nowMs }
	manager := lifecycle.NewManager(store, nil, now)
	cfg := &Config{
		RpcConfig: testAttachmentConfig(),
		Store:     store,
		Storage:   storage,
		Manager:   manager,
		Now:       now,
	}
	return &attachmentServer{config: cfg, store: store, storage: storage, manager: manager, now: now}, store, manager
}

func ctxAs(userID string) context.Context {
	return mcontext.SetOpUserID(mcontext.NewCtx("operation-1"), userID)
}

func e2atV1() pbattachment.AttachmentContainerVersion {
	return pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1
}

func initiateUpload(
	t *testing.T,
	s *attachmentServer,
	ctx context.Context,
	objectID string,
	length int64,
) *pbattachment.InitiateE2EEUploadResp {
	t.Helper()
	resp, err := s.InitiateE2EEUpload(ctx, &pbattachment.InitiateE2EEUploadReq{
		ObjectID:         objectID,
		ContainerVersion: e2atV1(),
		CiphertextLength: length,
		ChunkSize:        1024,
	})
	if err != nil {
		t.Fatalf("initiate the upload: %v", err)
	}
	return resp
}

func TestADeploymentThatDoesNotOfferAttachmentsRefusesEveryCall(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.RpcConfig.Enabled = false
	ctx := ctxAs(testUser)
	if _, err := srv.InitiateE2EEUpload(ctx, &pbattachment.InitiateE2EEUploadReq{ObjectID: testObject}); err == nil {
		t.Fatal("a deployment that does not offer attachments must refuse the upload")
	}
	if _, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{ObjectID: testObject}); err == nil {
		t.Fatal("a deployment that does not offer attachments must refuse the credential")
	}
	if _, err := srv.ListAttachmentLifecycleEvents(ctx, &pbattachment.ListAttachmentLifecycleEventsReq{}); err == nil {
		t.Fatal("a deployment that does not offer attachments must refuse the event stream")
	}
}

func TestAnUnauthenticatedRequestIsRefused(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	if _, err := srv.InitiateE2EEUpload(context.Background(), &pbattachment.InitiateE2EEUploadReq{ObjectID: testObject}); err == nil {
		t.Fatal("a request that carries no user must be refused")
	}
	if _, err := srv.GetE2EEAttachmentURL(context.Background(), &pbattachment.GetE2EEAttachmentURLReq{ObjectID: testObject}); err == nil {
		t.Fatal("a request that carries no user must be refused")
	}
}

func TestStartRefusesAnEnabledDeploymentThatCannotHonourAttachments(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"no maximum ciphertext length", func(c *Config) { c.RpcConfig.MaxCiphertextLength = 0 }},
		{"no default storage lifetime", func(c *Config) { c.RpcConfig.DefaultStorageTTL = 0 }},
		{"no upload session lifetime", func(c *Config) { c.RpcConfig.UploadSessionTTL = 0 }},
		{"no download credential lifetime", func(c *Config) { c.RpcConfig.DownloadCredentialTTL = 0 }},
		{"no object storage", func(c *Config) { c.Storage = nil }},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			cfg := &Config{
				RpcConfig: testAttachmentConfig(),
				Store:     e2eestore.NewAttachmentMemory(),
				Storage:   newTestStorage(),
			}
			one.mutate(cfg)
			server := grpc.NewServer()
			if err := Start(context.Background(), cfg, nil, server); err == nil {
				t.Fatal("a deployment that cannot honour attachments must refuse to start")
			}
			if len(server.GetServiceInfo()) != 0 {
				t.Fatal("a deployment that refused to start must not register anything")
			}
		})
	}
}

func TestStartRegistersTheServiceOfAnAssembledDeployment(t *testing.T) {
	cfg := &Config{
		RpcConfig: testAttachmentConfig(),
		Store:     e2eestore.NewAttachmentMemory(),
		Storage:   newTestStorage(),
	}
	server := grpc.NewServer()
	if err := Start(context.Background(), cfg, nil, server); err != nil {
		t.Fatalf("start: %v", err)
	}
	found := false
	for name := range server.GetServiceInfo() {
		if strings.HasSuffix(name, "AttachmentService") {
			found = true
		}
	}
	if !found {
		t.Fatal("an assembled deployment must register the attachment service")
	}
}

func TestAnObjectReferenceMustHaveTheReviewedShape(t *testing.T) {
	cases := []struct {
		name     string
		objectID string
	}{
		{"empty", ""},
		{"too short", "abc"},
		{"too long", strings.Repeat("a", 129)},
		{"not alphanumeric", strings.Repeat("a", 31) + "/"},
		{"carries a path separator", strings.Repeat("a", 16) + "../" + strings.Repeat("b", 16)},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			if err := validateObjectID(one.objectID); err == nil {
				t.Fatalf("the reference %q must be refused", one.objectID)
			}
		})
	}
	if err := validateObjectID(testObject); err != nil {
		t.Fatalf("a reviewed reference must be accepted: %v", err)
	}
}

func TestAnUnknownContainerVersionIsRefusedInsteadOfBeingTreatedAsPlaintext(t *testing.T) {
	storage := newTestStorage()
	srv, _, _ := newTestServer(t, storage, 1000)
	_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
		ObjectID:         testObject,
		CiphertextLength: 10,
		ChunkSize:        4,
	})
	if err == nil {
		t.Fatal("an unspecified container version must be refused")
	}
	if len(storage.initiatedKeys) != 0 {
		t.Fatal("a refused request must not start an upload in object storage")
	}
}

func TestACiphertextLengthOutsideTheDeploymentRangeIsRefused(t *testing.T) {
	storage := newTestStorage()
	srv, _, _ := newTestServer(t, storage, 1000)
	for _, length := range []int64{0, -1, srv.config.RpcConfig.MaxCiphertextLength + 1} {
		_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
			ObjectID:         testObject,
			ContainerVersion: e2atV1(),
			CiphertextLength: length,
			ChunkSize:        4,
		})
		if err == nil {
			t.Fatalf("the ciphertext length %d must be refused", length)
		}
	}
	if len(storage.initiatedKeys) != 0 {
		t.Fatal("a refused request must not start an upload in object storage")
	}
}

func TestAnUnknownChecksumAlgorithmIsRefusedInsteadOfBeingIgnored(t *testing.T) {
	if err := validateChecksum("md5", []byte{1}); err == nil {
		t.Fatal("an unknown checksum algorithm must be refused")
	}
	if err := validateChecksum("sha256", nil); err == nil {
		t.Fatal("an algorithm without a checksum must be refused")
	}
	if err := validateChecksum("", []byte{1}); err == nil {
		t.Fatal("a checksum without an algorithm must be refused")
	}
	if err := validateChecksum("", nil); err != nil {
		t.Fatalf("an absent checksum must be accepted: %v", err)
	}
	if err := validateChecksum("sha256", []byte{1, 2, 3}); err != nil {
		t.Fatalf("the reviewed algorithm must be accepted: %v", err)
	}
}

func TestTheServerStorageLifetimeIsClampedAndNeverSilentlySubstituted(t *testing.T) {
	cfg := testAttachmentConfig()

	if _, err := clampStorageTTL(cfg, policyFollowMessage, 0); err == nil {
		t.Fatal("FOLLOW_MESSAGE must be refused instead of being replaced by another lifetime")
	}

	for _, one := range []pbattachment.AttachmentStoragePolicy{policyUnspecified, policyDefault} {
		ttl, err := clampStorageTTL(cfg, one, 0)
		if err != nil {
			t.Fatalf("the deployment default must be honoured: %v", err)
		}
		if ttl != cfg.DefaultStorageTTL {
			t.Fatalf("expected the deployment default %s, got %s", cfg.DefaultStorageTTL, ttl)
		}
	}

	ttl, err := clampStorageTTL(cfg, policyFixedTTL, int64((40*24*time.Hour)/time.Second))
	if err != nil {
		t.Fatalf("a fixed lifetime must be honoured: %v", err)
	}
	if ttl != cfg.MaxStorageTTL {
		t.Fatalf("a sender must never extend the lifetime beyond the deployment maximum, got %s", ttl)
	}

	ttl, err = clampStorageTTL(cfg, policyFixedTTL, 1)
	if err != nil {
		t.Fatalf("a fixed lifetime must be honoured: %v", err)
	}
	if ttl != minStorageTTL {
		t.Fatalf("a lifetime that would end before the upload finishes must be raised, got %s", ttl)
	}

	for _, seconds := range []int64{0, -1} {
		if _, err := clampStorageTTL(cfg, policyFixedTTL, seconds); err == nil {
			t.Fatalf("a fixed lifetime of %d seconds must be refused", seconds)
		}
	}

	ttl, err = clampStorageTTL(cfg, policyPermanent, 0)
	if err != nil {
		t.Fatalf("permanent must be answered: %v", err)
	}
	if ttl != cfg.MaxStorageTTL {
		t.Fatalf("permanent must not take effect while a deployment maximum applies, got %s", ttl)
	}

	unbounded := cfg
	unbounded.MaxStorageTTL = 0
	ttl, err = clampStorageTTL(unbounded, policyPermanent, 0)
	if err != nil {
		t.Fatalf("permanent must be answered: %v", err)
	}
	if ttl != 0 {
		t.Fatalf("permanent must mean no storage expiry when nothing forces one, got %s", ttl)
	}

	if _, err := clampStorageTTL(cfg, pbattachment.AttachmentStoragePolicy(99), 0); err == nil {
		t.Fatal("an unknown storage policy must be refused")
	}
}

func TestAnInitiatedUploadStoresAnOpaqueObjectAndSignsItsParts(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	if resp.GetObjectID() != testObject {
		t.Fatalf("a server that honours the proposal must keep the reference, got %q", resp.GetObjectID())
	}
	if resp.GetPartSize() != 4 {
		t.Fatalf("expected the object-storage part size, got %d", resp.GetPartSize())
	}
	if got := len(resp.GetSign().GetParts()); got != 3 {
		t.Fatalf("expected three signed parts for ten bytes of four, got %d", got)
	}
	if want := int64(1000) + (7 * 24 * time.Hour).Milliseconds(); resp.GetStorageExpiresAt() != want {
		t.Fatalf("expected the clamped storage lifetime %d, got %d", want, resp.GetStorageExpiresAt())
	}
	if want := int64(1000) + time.Hour.Milliseconds(); resp.GetExpireTime() != want {
		t.Fatalf("expected the upload session expiry %d, got %d", want, resp.GetExpireTime())
	}

	object, err := store.GetObject(ctx, testObject)
	if err != nil {
		t.Fatalf("read the object record: %v", err)
	}
	if object.State != e2eestore.AttachmentStateUploading {
		t.Fatalf("expected UPLOADING, got %v", object.State)
	}
	if object.ObjectKey != "e2ee/"+testObject {
		t.Fatalf("the object key must only carry the prefix and the reference, got %q", object.ObjectKey)
	}
	if object.Provider != "minio" || object.Bucket != testBucket {
		t.Fatalf("the actual provider and bucket must be recorded, got %q/%q", object.Provider, object.Bucket)
	}
	if object.OwnerUserID != testUser {
		t.Fatalf("the caller must be recorded as the owner, got %q", object.OwnerUserID)
	}
	if object.CiphertextLength != 10 || object.ChunkSize != 1024 {
		t.Fatalf("the declared container must be recorded, got %d/%d", object.CiphertextLength, object.ChunkSize)
	}

	session, err := store.GetUploadSession(ctx, resp.GetUploadID())
	if err != nil {
		t.Fatalf("read the upload session: %v", err)
	}
	if session.ProviderUploadID != "provider-upload-1" {
		t.Fatalf("the provider upload identifier must be persisted, got %q", session.ProviderUploadID)
	}
	if session.MaxParts != 3 || session.PartSize != 4 {
		t.Fatalf("the transfer plan must be persisted, got %d/%d", session.MaxParts, session.PartSize)
	}
}

func TestTheObjectStorageAdapterOnlyWritesAnOpaqueContentTypeAndNoFilename(t *testing.T) {
	recorder := &recordingS3{}
	storage := NewS3Storage(recorder)
	ctx := context.Background()
	key := "e2ee/" + testObject

	if _, _, err := storage.InitiateMultipartUpload(ctx, key); err != nil {
		t.Fatalf("initiate: %v", err)
	}
	if recorder.putContentType != octetStream {
		t.Fatalf("an E2EE attachment must be stored as an opaque content type, got %q", recorder.putContentType)
	}

	if _, err := storage.AccessURL(ctx, key, time.Minute); err != nil {
		t.Fatalf("access url: %v", err)
	}
	if recorder.accessContentType != octetStream {
		t.Fatalf("the credential must serve an opaque content type, got %q", recorder.accessContentType)
	}
	if recorder.accessFilename != "" {
		t.Fatalf("an E2EE attachment must never disclose a filename, got %q", recorder.accessFilename)
	}
}

func TestAReferenceThatAlreadyExistsIsRefusedWithoutRevealingItsOwner(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	if err := store.CreateObject(context.Background(), &e2eestore.AttachmentObject{
		ObjectID:         testObject,
		OwnerUserID:      testOther,
		State:            e2eestore.AttachmentStateUploaded,
		LifecycleVersion: 1,
	}); err != nil {
		t.Fatalf("seed the foreign object: %v", err)
	}

	_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
		ObjectID:         testObject,
		ContainerVersion: e2atV1(),
		CiphertextLength: 10,
		ChunkSize:        4,
	})
	if err == nil {
		t.Fatal("a reference that already exists must be refused")
	}
	answer := err.Error()
	if !strings.Contains(answer, "the object reference is not available") {
		t.Fatalf("expected the generic answer, got %q", answer)
	}
	if strings.Contains(answer, "another account") {
		t.Fatalf("the answer must not disclose that the reference belongs to another account: %q", answer)
	}
	if len(storage.abortedIDs) != 1 {
		t.Fatal("the upload that was started in object storage must be aborted")
	}
}

func TestAPartLimitBelowThePartCountAbortsTheUploadInObjectStorage(t *testing.T) {
	t.Run("requested limit", func(t *testing.T) {
		storage := newTestStorage()
		srv, _, _ := newTestServer(t, storage, 1000)
		_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
			ObjectID:         testObject,
			ContainerVersion: e2atV1(),
			CiphertextLength: 10,
			ChunkSize:        4,
			MaxParts:         2,
		})
		if err == nil {
			t.Fatal("a requested part limit below the part count must be refused")
		}
		if len(storage.abortedIDs) != 1 {
			t.Fatal("the upload that was started in object storage must be aborted")
		}
	})

	t.Run("deployment limit", func(t *testing.T) {
		storage := newTestStorage()
		srv, _, _ := newTestServer(t, storage, 1000)
		srv.config.RpcConfig.MaxParts = 2
		_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
			ObjectID:         testObject,
			ContainerVersion: e2atV1(),
			CiphertextLength: 10,
			ChunkSize:        4,
		})
		if err == nil {
			t.Fatal("more transfer parts than the deployment allows must be refused")
		}
		if len(storage.abortedIDs) != 1 {
			t.Fatal("the upload that was started in object storage must be aborted")
		}
	})
}

func TestACompletedUploadBecomesUsableAndGetsAnUnreferencedDeadline(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	out, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID: resp.GetUploadID(),
		Parts:    []string{"etag-1", "etag-2", "etag-3"},
	})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if out.GetCiphertextLength() != 10 {
		t.Fatalf("expected the stored ciphertext length, got %d", out.GetCiphertextLength())
	}
	if want := int64(1000) + (24 * time.Hour).Milliseconds(); out.GetUnreferencedExpiresAt() != want {
		t.Fatalf("expected the unreferenced deadline %d, got %d", want, out.GetUnreferencedExpiresAt())
	}
	if out.GetStorageExpiresAt() != resp.GetStorageExpiresAt() {
		t.Fatal("the authoritative storage lifetime must not change at completion")
	}
	if len(storage.completedIDs) != 1 {
		t.Fatal("the upload must be completed in object storage exactly once")
	}

	object, err := store.GetObject(ctx, testObject)
	if err != nil {
		t.Fatalf("read the object record: %v", err)
	}
	if object.State != e2eestore.AttachmentStateUploaded {
		t.Fatalf("expected UPLOADED, got %v", object.State)
	}

	session, err := store.GetUploadSession(ctx, resp.GetUploadID())
	if err != nil {
		t.Fatalf("read the upload session: %v", err)
	}
	if session.State != e2eestore.AttachmentUploadStateCompleted {
		t.Fatalf("expected a completed session, got %v", session.State)
	}
	if session.CiphertextLength != 10 {
		t.Fatalf("the stored length must be recorded, got %d", session.CiphertextLength)
	}
}

func TestAChecksumThatDiffersFromTheDeclaredOneFailsTheUpload(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, _, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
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
		Parts:              []string{"etag-1", "etag-2", "etag-3"},
		CiphertextChecksum: []byte{1, 2, 4},
	}); err == nil {
		t.Fatal("a checksum that differs from the declared one must fail the upload")
	}
	if len(storage.completedIDs) != 0 {
		t.Fatal("a mismatching checksum must not complete the upload in object storage")
	}

	if _, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID:           resp.GetUploadID(),
		Parts:              []string{"etag-1", "etag-2", "etag-3"},
		CiphertextChecksum: []byte{1, 2, 3},
	}); err != nil {
		t.Fatalf("the declared checksum must be accepted: %v", err)
	}
}

func TestAnObjectThatIsNotTheDeclaredCiphertextIsReclaimedAndNeverStaysDownloadable(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 99
	srv, store, manager := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	if _, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID: resp.GetUploadID(),
		Parts:    []string{"etag-1", "etag-2", "etag-3"},
	}); err == nil {
		t.Fatal("a stored object that differs from the declared ciphertext must fail")
	}

	object, err := store.GetObject(ctx, testObject)
	if err != nil {
		t.Fatalf("read the object record: %v", err)
	}
	if lifecycle.AvailabilityGrantsDownload(lifecycle.ProjectObject(object)) {
		t.Fatal("an object that is not what was declared must not stay downloadable")
	}

	session, err := store.GetUploadSession(ctx, resp.GetUploadID())
	if err != nil {
		t.Fatalf("read the upload session: %v", err)
	}
	if session.State != e2eestore.AttachmentUploadStateAborted {
		t.Fatalf("expected a closed session, got %v", session.State)
	}

	tasks, err := manager.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list the due tasks: %v", err)
	}
	if len(tasks) != 1 {
		t.Fatalf("expected one persisted deletion, got %d", len(tasks))
	}
	if tasks[0].Target != e2eestore.AttachmentDeleteTargetObject {
		t.Fatalf("expected an object deletion, got %v", tasks[0].Target)
	}
}

func TestSigningPartsIsRefusedOutsideTheSession(t *testing.T) {
	storage := newTestStorage()
	srv, _, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	if _, err := srv.SignE2EEUploadParts(ctx, &pbattachment.SignE2EEUploadPartsReq{
		UploadID: resp.GetUploadID(),
	}); err == nil {
		t.Fatal("an empty part list must be refused")
	}
	for _, n := range []int32{0, 4} {
		if _, err := srv.SignE2EEUploadParts(ctx, &pbattachment.SignE2EEUploadPartsReq{
			UploadID:    resp.GetUploadID(),
			PartNumbers: []int32{n},
		}); err == nil {
			t.Fatalf("the part number %d must be refused", n)
		}
	}
	if _, err := srv.SignE2EEUploadParts(ctxAs(testOther), &pbattachment.SignE2EEUploadPartsReq{
		UploadID:    resp.GetUploadID(),
		PartNumbers: []int32{1},
	}); err == nil {
		t.Fatal("a session of another account must never be usable")
	}

	out, err := srv.SignE2EEUploadParts(ctx, &pbattachment.SignE2EEUploadPartsReq{
		UploadID:    resp.GetUploadID(),
		PartNumbers: []int32{1, 2},
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if got := len(out.GetParts()); got != 2 {
		t.Fatalf("expected two signed parts, got %d", got)
	}
}

func TestAnExpiredUploadSessionIsRefused(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, _, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)
	srv.now = func() int64 { return resp.GetExpireTime() }

	if _, err := srv.SignE2EEUploadParts(ctx, &pbattachment.SignE2EEUploadPartsReq{
		UploadID:    resp.GetUploadID(),
		PartNumbers: []int32{1},
	}); err == nil {
		t.Fatal("an expired session must not sign parts")
	}
	if _, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID: resp.GetUploadID(),
		Parts:    []string{"etag-1"},
	}); err == nil {
		t.Fatal("an expired session must not complete")
	}
}

func TestAnAbortedUploadClosesTheSessionAbortsThePartsAndPlansTheDeletion(t *testing.T) {
	storage := newTestStorage()
	srv, store, manager := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	if _, err := srv.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{
		UploadID: resp.GetUploadID(),
	}); err != nil {
		t.Fatalf("abort: %v", err)
	}
	if len(storage.abortedIDs) != 1 {
		t.Fatal("the unfinished parts must be aborted in object storage")
	}

	session, err := store.GetUploadSession(ctx, resp.GetUploadID())
	if err != nil {
		t.Fatalf("read the upload session: %v", err)
	}
	if session.State != e2eestore.AttachmentUploadStateAborted {
		t.Fatalf("expected an aborted session, got %v", session.State)
	}

	object, err := store.GetObject(ctx, testObject)
	if err != nil {
		t.Fatalf("read the object record: %v", err)
	}
	if lifecycle.AvailabilityGrantsDownload(lifecycle.ProjectObject(object)) {
		t.Fatal("an aborted upload must not stay downloadable")
	}

	tasks, err := manager.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list the due tasks: %v", err)
	}
	if len(tasks) != 1 {
		t.Fatalf("expected one persisted deletion, got %d", len(tasks))
	}

	if _, err := srv.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{
		UploadID: resp.GetUploadID(),
	}); err != nil {
		t.Fatalf("an abort must be idempotent: %v", err)
	}
	again, err := manager.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list the due tasks: %v", err)
	}
	if len(again) != 1 {
		t.Fatal("a repeated abort must not plan a second physical deletion")
	}
}

func TestAFailedProviderAbortPlansAPersistedDeletionInsteadOfLosingTheParts(t *testing.T) {
	storage := newTestStorage()
	storage.failAbort = true
	srv, _, manager := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)

	if _, err := srv.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{
		UploadID: resp.GetUploadID(),
	}); err != nil {
		t.Fatalf("abort: %v", err)
	}

	tasks, err := manager.ListDueTasks(ctx, 10)
	if err != nil {
		t.Fatalf("list the due tasks: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("expected a multipart and an object deletion, got %d", len(tasks))
	}
	targets := make(map[e2eestore.AttachmentDeleteTarget]bool, len(tasks))
	for _, task := range tasks {
		targets[task.Target] = true
	}
	if !targets[e2eestore.AttachmentDeleteTargetMultipart] {
		t.Fatal("the unfinished parts must be planned for a persisted deletion")
	}
	if !targets[e2eestore.AttachmentDeleteTargetObject] {
		t.Fatal("the object record must be planned for a persisted deletion")
	}
}

func TestAnAbortOfACompletedSessionIsRefused(t *testing.T) {
	storage := newTestStorage()
	storage.statSize = 10
	srv, _, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	resp := initiateUpload(t, srv, ctx, testObject, 10)
	if _, err := srv.CompleteE2EEUpload(ctx, &pbattachment.CompleteE2EEUploadReq{
		UploadID: resp.GetUploadID(),
		Parts:    []string{"etag-1", "etag-2", "etag-3"},
	}); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, err := srv.AbortE2EEUpload(ctx, &pbattachment.AbortE2EEUploadReq{
		UploadID: resp.GetUploadID(),
	}); err == nil {
		t.Fatal("a completed session must not be aborted")
	}
}

// recordingAuthorizer records the decision it was asked for.
type recordingAuthorizer struct {
	calls    int
	userID   string
	objectID string
	refs     int
	deny     bool
}

func (r *recordingAuthorizer) AuthorizeAttachmentDownload(
	_ context.Context,
	userID, objectID string,
	refs []*e2eestore.AttachmentReference,
) error {
	r.calls++
	r.userID = userID
	r.objectID = objectID
	r.refs = len(refs)
	if r.deny {
		return errAbort("the message does not authorize this download")
	}
	return nil
}

func seedObject(
	t *testing.T,
	store *e2eestore.AttachmentMemory,
	objectID string,
	state e2eestore.AttachmentState,
	storageExpiresAt int64,
) {
	t.Helper()
	if err := store.CreateObject(context.Background(), &e2eestore.AttachmentObject{
		ObjectID:         objectID,
		OwnerUserID:      testUser,
		ObjectKey:        "e2ee/" + objectID,
		State:            state,
		StorageExpiresAt: storageExpiresAt,
		CiphertextLength: 10,
		LifecycleVersion: 1,
	}); err != nil {
		t.Fatalf("seed the object: %v", err)
	}
}

func TestEveryDownloadCredentialIsRefusedWhenNoAuthorizerIsConfigured(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	ctx := ctxAs(testUser)
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	seedGrantingReference(t, store, testObject, testUser, 0)

	if _, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID: testObject,
	}); err == nil {
		t.Fatal("a deployment without message-level authorization must refuse every credential")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for an unauthorized download")
	}
}

func TestADownloadIsRefusedWhenTheRemoteObjectIsNoLongerAvailable(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	ctx := ctxAs(testUser)

	seedObject(t, store, testObject, e2eestore.AttachmentStateExpired, 0)
	if _, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID: testObject,
	}); err == nil {
		t.Fatal("an expired object must not grant a credential")
	}

	// The state has not been flipped yet, but the SERVER STORAGE lifetime
	// already ended. A credential must not be handed out in the meantime.
	seedObject(t, store, testObject2, e2eestore.AttachmentStateBound, 999)
	if _, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID: testObject2,
	}); err == nil {
		t.Fatal("an object whose server storage lifetime ended must not grant a credential")
	}

	if auth.calls != 0 {
		t.Fatal("an unavailable object must be refused before any authorization runs")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for an unavailable object")
	}
}

func TestAnAuthorizedCallerGetsAShortLivedCredential(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	auth := &recordingAuthorizer{}
	srv.config.Authorizer = auth
	ctx := ctxAs(testUser)
	// The server storage lifetime must outlive the configured credential
	// lifetime, so this case exercises the configured lifetime itself.
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 1000+600000)
	if _, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       testObject,
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "conversation-1",
		Seq:            7,
		UserID:         testUser,
	}); err != nil {
		t.Fatalf("seed the reference: %v", err)
	}

	resp, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID: testObject,
	})
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if resp.GetUrl() == "" {
		t.Fatal("an authorized download must return a credential")
	}
	if want := int64(1000) + (5 * time.Minute).Milliseconds(); resp.GetExpireTime() != want {
		t.Fatalf("expected the short-lived expiry %d, got %d", want, resp.GetExpireTime())
	}
	if resp.GetCiphertextLength() != 10 {
		t.Fatalf("the caller must learn the ciphertext length it has to expect, got %d", resp.GetCiphertextLength())
	}
	if auth.calls != 1 || auth.userID != testUser || auth.objectID != testObject || auth.refs != 1 {
		t.Fatalf("the authorizer must decide from the caller and the authoritative references: %+v", auth)
	}
	if len(storage.accessKeys) != 1 || storage.accessKeys[0] != "e2ee/"+testObject {
		t.Fatalf("the credential must address the recorded object key, got %v", storage.accessKeys)
	}
}

func TestADownloadIsRefusedWhenTheAuthorizerRefuses(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	srv.config.Authorizer = &recordingAuthorizer{deny: true}
	ctx := ctxAs(testUser)
	seedObject(t, store, testObject, e2eestore.AttachmentStateBound, 0)
	seedGrantingReference(t, store, testObject, testUser, 0)

	if _, err := srv.GetE2EEAttachmentURL(ctx, &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID: testObject,
	}); err == nil {
		t.Fatal("a refused authorization must refuse the credential")
	}
	if len(storage.accessKeys) != 0 {
		t.Fatal("no credential may be created for a refused download")
	}
}

func TestTheLifecycleEventStreamIsNotServedUnfiltered(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	_, err := srv.ListAttachmentLifecycleEvents(ctxAs(testUser), &pbattachment.ListAttachmentLifecycleEventsReq{})
	if err == nil {
		t.Fatal("an unfiltered global event stream must not be served")
	}
	if !strings.Contains(err.Error(), "refusing to serve an unfiltered stream") {
		t.Fatalf("expected the explicit refusal, got %q", err.Error())
	}
}

// TestTheAttachmentProtocolCarriesNoPlaintextSensitiveField locks the rule that
// an E2EE attachment request and descriptor must never carry a property of the
// attachment itself. The real name, the real type and the media properties stay
// inside the encrypted body, so a future protocol change that adds one of these
// fields must fail here instead of silently leaking it to the server, to the
// object storage or to a log.
func TestTheAttachmentProtocolCarriesNoPlaintextSensitiveField(t *testing.T) {
	forbidden := []string{
		"filename", "name", "mime", "contenttype", "hash", "plaintext",
		"extension", "width", "height", "duration", "exif",
		"thumbnail", "cover", "waveform",
	}
	messages := []any{
		&pbattachment.InitiateE2EEUploadReq{},
		&pbattachment.SignE2EEUploadPartsReq{},
		&pbattachment.CompleteE2EEUploadReq{},
		&pbattachment.AbortE2EEUploadReq{},
		&pbattachment.GetE2EEAttachmentURLReq{},
		&pbattachment.ListAttachmentLifecycleEventsReq{},
		&pbattachment.AttachmentDescriptor{},
		&pbattachment.AttachmentLifecycleEvent{},
	}
	for _, message := range messages {
		typ := reflect.TypeOf(message).Elem()
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if !field.IsExported() {
				continue
			}
			lowered := strings.ToLower(field.Name)
			for _, word := range forbidden {
				if strings.Contains(lowered, word) {
					t.Fatalf("%s.%s must not carry a plaintext-sensitive property (%q)",
						typ.Name(), field.Name, word)
				}
			}
		}
	}
}
