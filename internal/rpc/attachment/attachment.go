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

// Package attachment is the native server-side module for end-to-end
// encrypted attachments.
//
// It is deliberately NOT the legacy `third` upload path: an E2EE attachment
// carries no file name, no content type and no plaintext hash, it is never
// deduplicated on a hash, and it is never served from a long-lived signed
// URL. Every object it stores is opaque ciphertext.
package attachment

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
	"github.com/openimsdk/tools/s3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// octetStream is the only content type an E2EE attachment object ever gets.
//
// A request cannot choose one: the real type stays inside the encrypted body.
const octetStream = "application/octet-stream"

// ObjectStorage is the object-storage surface of an E2EE attachment upload.
//
// It deliberately has no content-hash lookup and no "already exists" branch:
// deduplicating on a plaintext hash would expose that two users hold the same
// file, and the legacy path must never be reused for an E2EE attachment.
type ObjectStorage interface {
	Engine() string
	PartLimit() (*s3.PartLimit, error)
	PartSize(ctx context.Context, size int64) (int64, error)
	InitiateMultipartUpload(ctx context.Context, key string) (bucket, uploadID string, err error)
	AuthSign(ctx context.Context, uploadID, key string, expire time.Duration, partNumbers []int) (*s3.AuthSignResult, error)
	CompleteMultipartUpload(ctx context.Context, uploadID, key string, parts []s3.Part) (*s3.CompleteMultipartUploadResult, error)
	AbortMultipartUpload(ctx context.Context, uploadID, key string) error
	StatObject(ctx context.Context, key string) (*s3.ObjectInfo, error)
	AccessURL(ctx context.Context, key string, expire time.Duration) (string, error)
}

// s3Storage adapts the upstream object-storage interface.
type s3Storage struct{ impl s3.Interface }

// NewS3Storage wraps an upstream object-storage client.
func NewS3Storage(impl s3.Interface) ObjectStorage { return &s3Storage{impl: impl} }

func (s *s3Storage) Engine() string { return s.impl.Engine() }

func (s *s3Storage) PartLimit() (*s3.PartLimit, error) { return s.impl.PartLimit() }

func (s *s3Storage) PartSize(ctx context.Context, size int64) (int64, error) {
	return s.impl.PartSize(ctx, size)
}

func (s *s3Storage) InitiateMultipartUpload(ctx context.Context, key string) (string, string, error) {
	res, err := s.impl.InitiateMultipartUpload(ctx, key, &s3.PutOption{ContentType: octetStream})
	if err != nil {
		return "", "", err
	}
	if res == nil || res.UploadID == "" {
		return "", "", errs.New("attachment: the object storage returned no upload id").Wrap()
	}
	return res.Bucket, res.UploadID, nil
}

func (s *s3Storage) AuthSign(ctx context.Context, uploadID, key string, expire time.Duration, partNumbers []int) (*s3.AuthSignResult, error) {
	return s.impl.AuthSign(ctx, uploadID, key, expire, partNumbers)
}

func (s *s3Storage) CompleteMultipartUpload(ctx context.Context, uploadID, key string, parts []s3.Part) (*s3.CompleteMultipartUploadResult, error) {
	return s.impl.CompleteMultipartUpload(ctx, uploadID, key, parts)
}

func (s *s3Storage) AbortMultipartUpload(ctx context.Context, uploadID, key string) error {
	return s.impl.AbortMultipartUpload(ctx, uploadID, key)
}

func (s *s3Storage) StatObject(ctx context.Context, key string) (*s3.ObjectInfo, error) {
	return s.impl.StatObject(ctx, key)
}

// AccessURL returns a short-lived credential.
//
// It never sets a filename: the upstream helper would derive one from the
// object name, and an E2EE attachment must not disclose one.
func (s *s3Storage) AccessURL(ctx context.Context, key string, expire time.Duration) (string, error) {
	return s.impl.AccessURL(ctx, key, expire, &s3.AccessURLOption{ContentType: octetStream})
}

// MessageAuthorizer answers whether a caller may download one attachment
// object through the message that references it.
//
// Possessing an objectID must never be enough to download an object, so a
// deployment without this authorizer must refuse every download credential
// instead of granting one.
type MessageAuthorizer interface {
	AuthorizeAttachmentDownload(ctx context.Context, userID, objectID string, refs []*e2eestore.AttachmentReference) error
}

// Config is the configuration of the attachment domain.
type Config struct {
	RpcConfig   config.Attachment
	Discovery   config.Discovery
	Share       config.Share
	MongoConfig config.Mongo
	RedisConfig config.Redis

	// Store is the attachment persistence. A deployment leaves it nil and
	// lets Start build the Mongo backed one; a test injects the in-memory
	// implementation, which enforces the same rules.
	Store e2eestore.AttachmentStore
	// Storage is the object storage. A deployment must provide it.
	Storage ObjectStorage
	// Manager is the lifecycle manager. A nil one is built over Store.
	Manager *lifecycle.Manager
	// Authorizer decides message-level download access. Without it every
	// download credential is refused.
	Authorizer MessageAuthorizer
	// Groups answers who may currently read a group. Without it the domain
	// refuses to bind an object into a group conversation, and a deployment
	// that supplies no Authorizer of its own keeps refusing every download
	// credential instead of granting one it cannot justify.
	Groups GroupParticipants
	// Now returns Unix milliseconds. It exists so a test can pin time.
	Now func() int64
	// DeviceID returns the device of the caller. A nil one records no device.
	DeviceID func(ctx context.Context) string
}

// attachmentServer implements the attachment service.
type attachmentServer struct {
	pbattachment.UnimplementedAttachmentServiceServer
	config *Config
	store  e2eestore.AttachmentStore
	// storage is nil when the deployment does not offer E2EE attachments.
	storage ObjectStorage
	manager *lifecycle.Manager
	now     func() int64
}

// ready reports whether this deployment can serve the attachment RPCs.
//
// A deployment that does not offer E2EE attachments must refuse the calls
// instead of quietly answering them.
func (s *attachmentServer) ready() error {
	if s.config == nil || !s.config.RpcConfig.Enabled {
		return errs.New("attachment: this deployment does not offer end-to-end encrypted attachments").Wrap()
	}
	if s.store == nil || s.storage == nil || s.manager == nil {
		return errs.New("attachment: the domain is not assembled").Wrap()
	}
	return nil
}

// Start registers the attachment service.
//
// A deployment that offers E2EE attachments must be able to honour them: a
// misconfigured one must fail at startup instead of coming up and quietly
// accepting uploads it cannot store or expire.
func Start(ctx context.Context, cfg *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error {
	return start(ctx, cfg, client, server, false, true)
}

// start assembles the domain and registers it.
//
// `isolated` registers the panic and timeout guarded wrapper instead of the raw
// server, and `withHealth` registers the standard gRPC health service. A
// process that already serves another domain passes false for the latter: a
// second health service on the same gRPC server is a duplicate registration.
func start(ctx context.Context, cfg *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar, isolated, withHealth bool) error {
	now := cfg.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	srv := &attachmentServer{config: cfg, now: now}
	// A deployment that supplies the group membership but no authorizer of
	// its own gets the production one. The configuration is completed here
	// rather than in every entry point, so the two can never disagree about
	// which authorizer a deployment runs.
	if cfg.Authorizer == nil && cfg.Groups != nil {
		cfg.Authorizer = NewMembershipAuthorizer(cfg.Groups, now)
	}
	if cfg.RpcConfig.Enabled {
		if cfg.RpcConfig.MaxCiphertextLength <= 0 {
			return errs.New("attachment is enabled but maxCiphertextLength is not positive; refusing to start").Wrap()
		}
		if cfg.RpcConfig.DefaultStorageTTL <= 0 {
			return errs.New("attachment is enabled but defaultStorageTTL is not positive; refusing to start").Wrap()
		}
		// A tier list that cannot be resolved must never be applied: the
		// deployment would silently accept or reject lifetimes by accident.
		if err := lifecycle.ValidateTiers(storageTiers(cfg.RpcConfig)); err != nil {
			return errs.WrapMsg(err, "attachment is enabled but the configured storage tiers are invalid; refusing to start")
		}
		if cfg.RpcConfig.UploadSessionTTL <= 0 {
			return errs.New("attachment is enabled but uploadSessionTTL is not positive; refusing to start").Wrap()
		}
		if cfg.RpcConfig.DownloadCredentialTTL <= 0 {
			return errs.New("attachment is enabled but downloadCredentialTTL is not positive; refusing to start").Wrap()
		}
		if cfg.Storage == nil {
			return errs.New("attachment is enabled but no object storage is configured; refusing to start").Wrap()
		}
		store := cfg.Store
		if store == nil {
			dbb := dbbuild.NewBuilder(&cfg.MongoConfig, &cfg.RedisConfig)
			mgocli, err := dbb.Mongo(ctx)
			if err != nil {
				return err
			}
			mongoStore, err := e2eestore.NewAttachmentMongo(mgocli.GetDB())
			if err != nil {
				return err
			}
			store = mongoStore
		}
		manager := cfg.Manager
		if manager == nil {
			// A nil retention policy means no forced retention is configured.
			// The group and account policies are still an open decision.
			manager = lifecycle.NewManager(store, nil, now)
		}
		srv.store = store
		srv.storage = cfg.Storage
		srv.manager = manager
	}
	var impl pbattachment.AttachmentServiceServer = srv
	if isolated {
		impl = newIsolatedServer(srv, cfg.RpcConfig.CallTimeout, newDomainBudget(cfg.RpcConfig))
	}
	pbattachment.RegisterAttachmentServiceServer(server, impl)

	if withHealth {
		healthServer := health.NewServer()
		healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
		healthpb.RegisterHealthServer(server, healthServer)
	}

	log.ZInfo(ctx, "attachment rpc registered", "enabled", cfg.RpcConfig.Enabled, "isolated", isolated)
	return nil
}

// randomID returns an unpredictable identifier. It is never derived from the
// attachment, its name, its size or any of its properties.
func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// objectKey returns the storage key of an object.
//
// The key is derived from the random object reference and the configured
// prefix only. It never encodes a file name, a content type, a plaintext
// hash or any property of the attachment.
func (s *attachmentServer) objectKey(objectID string) string {
	prefix := s.config.RpcConfig.ObjectKeyPrefix
	if prefix == "" {
		prefix = "e2ee/"
	}
	return prefix + objectID
}

// caller returns the authenticated user of the request.
func caller(ctx context.Context) (string, error) {
	userID := mcontext.GetOpUserID(ctx)
	if userID == "" {
		return "", errs.New("attachment: the request carries no user").Wrap()
	}
	return userID, nil
}

// deviceOf returns the device of the request, when the deployment records
// one.
func (s *attachmentServer) deviceOf(ctx context.Context) string {
	if s.config.DeviceID == nil {
		return ""
	}
	return s.config.DeviceID(ctx)
}
