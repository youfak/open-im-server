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

package api

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	rpcattachment "github.com/openimsdk/open-im-server/v3/internal/rpc/attachment"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/tools/mw"
	"github.com/openimsdk/tools/s3"
)

// wireStorage is an object storage that records nothing and never touches a
// bucket. It exists so the real attachment domain can be assembled in process.
type wireStorage struct{ partSize int64 }

func (w *wireStorage) Engine() string { return "minio" }

func (w *wireStorage) PartLimit() (*s3.PartLimit, error) {
	return &s3.PartLimit{MinPartSize: 1, MaxPartSize: 1 << 30, MaxNumSize: 10000}, nil
}

func (w *wireStorage) PartSize(context.Context, int64) (int64, error) { return w.partSize, nil }

func (w *wireStorage) InitiateMultipartUpload(context.Context, string) (string, string, error) {
	return "wire-bucket", "provider-upload-1", nil
}

func (w *wireStorage) AuthSign(_ context.Context, uploadID, key string, _ time.Duration, partNumbers []int) (*s3.AuthSignResult, error) {
	parts := make([]s3.SignPart, 0, len(partNumbers))
	for _, n := range partNumbers {
		parts = append(parts, s3.SignPart{
			PartNumber: n,
			URL:        "https://storage.invalid/" + key,
			Query:      url.Values{"partNumber": []string{strconv.Itoa(n)}},
			Header:     http.Header{"X-Part": []string{"1"}},
		})
	}
	return &s3.AuthSignResult{URL: "https://storage.invalid/" + key, Parts: parts}, nil
}

func (w *wireStorage) CompleteMultipartUpload(context.Context, string, string, []s3.Part) (*s3.CompleteMultipartUploadResult, error) {
	return &s3.CompleteMultipartUploadResult{Bucket: "wire-bucket", ETag: "etag"}, nil
}

func (w *wireStorage) AbortMultipartUpload(context.Context, string, string) error { return nil }

func (w *wireStorage) StatObject(_ context.Context, key string) (*s3.ObjectInfo, error) {
	return &s3.ObjectInfo{Key: key, ETag: "etag"}, nil
}

func (w *wireStorage) AccessURL(_ context.Context, key string, _ time.Duration) (string, error) {
	return "https://storage.invalid/" + key + "?sig=1", nil
}

// newAttachmentWireEngine starts the real attachment domain on an in-process
// gRPC server and mounts the real attachment routes over it, with the same
// context propagation the production router uses.
//
// Only the token check is replaced: the JWT middleware is exercised elsewhere.
// The domain has no message-level download authorizer, exactly like a
// deployment that has not wired one, so every download credential is refused.
func newAttachmentWireEngine(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)

	now := func() int64 { return time.Now().UnixMilli() }
	store := e2eestore.NewAttachmentMemory()
	cfg := &rpcattachment.Config{
		RpcConfig: config.Attachment{
			Enabled:               true,
			ObjectKeyPrefix:       "e2ee/",
			DefaultStorageTTL:     7 * 24 * time.Hour,
			MaxStorageTTL:         30 * 24 * time.Hour,
			UploadSessionTTL:      time.Hour,
			UnreferencedTTL:       24 * time.Hour,
			DownloadCredentialTTL: 5 * time.Minute,
			MaxCiphertextLength:   1 << 20,
			MaxParts:              100,
		},
		Store:   store,
		Storage: &wireStorage{partSize: 4},
		Manager: lifecycle.NewManager(store, nil, now),
		Now:     now,
	}

	lis := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer(mw.GrpcServer())
	if err := rpcattachment.Start(context.Background(), cfg, nil, server); err != nil {
		t.Fatalf("attachment.Start: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(lis)
	}()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		mw.GrpcClient(),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop()
		_ = lis.Close()
		<-done
	})

	r := gin.New()
	r.Use(mw.GinParseOperationID(), func(c *gin.Context) {
		if userID := c.Request.Header.Get("X-Test-User"); userID != "" {
			c.Set(constant.OpUserID, userID)
		}
		c.Next()
	})
	a := NewAttachmentApi(pbattachment.NewAttachmentServiceClient(conn))
	g := r.Group("/attachment")
	g.POST("/initiate_e2ee_upload", a.InitiateE2EEUpload)
	g.POST("/sign_e2ee_upload_parts", a.SignE2EEUploadParts)
	g.POST("/complete_e2ee_upload", a.CompleteE2EEUpload)
	g.POST("/abort_e2ee_upload", a.AbortE2EEUpload)
	g.POST("/get_e2ee_attachment_url", a.GetE2EEAttachmentURL)
	g.POST("/list_lifecycle_events", a.ListAttachmentLifecycleEvents)
	return r
}

const wireObjectID = "0123456789abcdef0123456789abcdef"

func wireChecksum() []byte {
	sum := make([]byte, 32)
	for i := range sum {
		sum[i] = byte(i + 1)
	}
	return sum
}

// TestAttachmentRoutesSpeakTheSDKWireFormat drives the real attachment routes
// over HTTP with the exact encoding the SDK transport uses, and parses the
// answers the way the SDK does. A field the SDK cannot read, or a number the
// server sends in another shape, fails here instead of in an application.
func TestAttachmentRoutesSpeakTheSDKWireFormat(t *testing.T) {
	r := newAttachmentWireEngine(t)

	initiateResp := &pbattachment.InitiateE2EEUploadResp{}
	envelope := postWire(t, r, "/attachment/initiate_e2ee_upload", "op-1", "user-1", &pbattachment.InitiateE2EEUploadReq{
		ObjectID:           wireObjectID,
		ContainerVersion:   pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1,
		CiphertextLength:   100,
		ChunkSize:          1024,
		CiphertextChecksum: wireChecksum(),
		ChecksumAlgorithm:  "sha256",
		OperationID:        "op-1",
	}, initiateResp)
	if envelope.ErrCode != 0 {
		t.Fatalf("initiate failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
	if initiateResp.ObjectID != wireObjectID {
		t.Fatalf("the parsed object reference is %q, want %q", initiateResp.ObjectID, wireObjectID)
	}
	if initiateResp.UploadID == "" {
		t.Fatal("the parsed response carries no upload session")
	}
	if initiateResp.PartSize != 4 {
		t.Fatalf("partSize = %d, want 4", initiateResp.PartSize)
	}
	if initiateResp.Sign == nil {
		t.Fatal("the parsed response carries no signed transfer parameters")
	}
	if len(initiateResp.Sign.Parts) != 25 {
		t.Fatalf("the parsed response signed %d parts, want 25", len(initiateResp.Sign.Parts))
	}
	if initiateResp.Sign.Parts[0].PartNumber != 1 || initiateResp.Sign.Parts[0].Url == "" {
		t.Fatalf("the first signed part is %v", initiateResp.Sign.Parts[0])
	}

	signResp := &pbattachment.SignE2EEUploadPartsResp{}
	envelope = postWire(t, r, "/attachment/sign_e2ee_upload_parts", "op-2", "user-1", &pbattachment.SignE2EEUploadPartsReq{
		UploadID:    initiateResp.UploadID,
		PartNumbers: []int32{2, 3},
		OperationID: "op-2",
	}, signResp)
	if envelope.ErrCode != 0 {
		t.Fatalf("sign failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
	if len(signResp.Parts) != 2 {
		t.Fatalf("the parsed response signed %d parts, want 2", len(signResp.Parts))
	}
	if signResp.ExpireTime <= 0 {
		t.Fatal("the parsed signing response carries no expiry")
	}

	envelope = postWire(t, r, "/attachment/abort_e2ee_upload", "op-3", "user-1", &pbattachment.AbortE2EEUploadReq{
		UploadID:    initiateResp.UploadID,
		OperationID: "op-3",
	}, nil)
	if envelope.ErrCode != 0 {
		t.Fatalf("abort failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}

	// Aborting an already aborted session succeeds: the client may retry.
	envelope = postWire(t, r, "/attachment/abort_e2ee_upload", "op-4", "user-1", &pbattachment.AbortE2EEUploadReq{
		UploadID:    initiateResp.UploadID,
		OperationID: "op-4",
	}, nil)
	if envelope.ErrCode != 0 {
		t.Fatalf("a repeated abort must succeed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
}

// TestAttachmentRoutesRefuseAnUnspecifiedContainerVersion checks that a
// refusal reaches the SDK as an error code it can read, not as a success.
func TestAttachmentRoutesRefuseAnUnspecifiedContainerVersion(t *testing.T) {
	r := newAttachmentWireEngine(t)
	envelope := postWire(t, r, "/attachment/initiate_e2ee_upload", "op-1", "user-1", &pbattachment.InitiateE2EEUploadReq{
		ObjectID:         wireObjectID,
		CiphertextLength: 100,
		ChunkSize:        1024,
		OperationID:      "op-1",
	}, nil)
	if envelope.ErrCode == 0 {
		t.Fatal("an unspecified container version must never be accepted")
	}
	if envelope.ErrMsg == "" {
		t.Fatal("a refusal must carry a message the SDK can show")
	}
}

// TestAttachmentRoutesRefuseAnUnauthenticatedCaller checks that a request
// without an authenticated account is refused instead of uploading.
func TestAttachmentRoutesRefuseAnUnauthenticatedCaller(t *testing.T) {
	r := newAttachmentWireEngine(t)
	envelope := postWire(t, r, "/attachment/initiate_e2ee_upload", "op-1", "", &pbattachment.InitiateE2EEUploadReq{
		ObjectID:         wireObjectID,
		ContainerVersion: pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1,
		CiphertextLength: 100,
		ChunkSize:        1024,
		OperationID:      "op-1",
	}, nil)
	if envelope.ErrCode == 0 {
		t.Fatal("a request that carries no account must never be accepted")
	}
}

// TestAttachmentRoutesRefuseADownloadCredentialForAnUnknownObject checks that
// holding an object reference is never enough to obtain a credential.
func TestAttachmentRoutesRefuseADownloadCredentialForAnUnknownObject(t *testing.T) {
	r := newAttachmentWireEngine(t)
	envelope := postWire(t, r, "/attachment/get_e2ee_attachment_url", "op-1", "user-1", &pbattachment.GetE2EEAttachmentURLReq{
		ObjectID:    wireObjectID,
		OperationID: "op-1",
	}, nil)
	if envelope.ErrCode == 0 {
		t.Fatal("an object nobody uploaded must never yield a credential")
	}
}

// TestNoAttachmentRouteIsWhitelisted checks that every attachment route
// requires a token: the global middleware must authenticate all of them.
func TestNoAttachmentRouteIsWhitelisted(t *testing.T) {
	for _, entry := range Whitelist {
		if strings.HasPrefix(entry, "/attachment") {
			t.Fatalf("the attachment route %q must never skip token authentication", entry)
		}
	}
}
