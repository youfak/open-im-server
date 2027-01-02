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

package cmd

import (
	"context"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/rpc/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/e2ee"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/startrpc"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache/redis"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/s3/minio"
	"github.com/openimsdk/tools/system/program"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
)

type E2EERpcCmd struct {
	*RootCmd
	ctx              context.Context
	configMap        map[string]any
	e2eeConfig       *e2ee.Config
	attachmentConfig *attachment.Config
}

func NewE2EERpcCmd() *E2EERpcCmd {
	var e2eeConfig e2ee.Config
	var attachmentConfig attachment.Config
	ret := &E2EERpcCmd{e2eeConfig: &e2eeConfig, attachmentConfig: &attachmentConfig}
	ret.configMap = map[string]any{
		config.OpenIMRPCE2EECfgFileName:       &e2eeConfig.RpcConfig,
		config.OpenIMRPCAttachmentCfgFileName: &attachmentConfig.RpcConfig,
		config.ShareFileName:                  &e2eeConfig.Share,
		config.LocalCacheConfigFileName:       &e2eeConfig.LocalCacheConfig,
		config.DiscoveryConfigFilename:        &e2eeConfig.Discovery,
		config.MongodbConfigFileName:          &e2eeConfig.MongoConfig,
		config.RedisConfigFileName:            &e2eeConfig.RedisConfig,
	}
	ret.RootCmd = NewRootCmd(program.GetProcessName(), WithConfigMap(ret.configMap))
	ret.ctx = context.WithValue(context.Background(), "version", version.Version)
	ret.Command.RunE = func(cmd *cobra.Command, args []string) error {
		return ret.runE()
	}

	return ret
}

func (e *E2EERpcCmd) Exec() error {
	return e.Execute()
}

func (e *E2EERpcCmd) runE() error {
	return startrpc.Start(e.ctx, &e.e2eeConfig.Discovery, &e.e2eeConfig.RpcConfig.CircuitBreaker, &e.e2eeConfig.RpcConfig.RateLimiter, &e.e2eeConfig.RpcConfig.Prometheus, e.e2eeConfig.RpcConfig.RPC.ListenIP,
		e.e2eeConfig.RpcConfig.RPC.RegisterIP, e.e2eeConfig.RpcConfig.RPC.AutoSetPorts, e.e2eeConfig.RpcConfig.RPC.Ports,
		e.Index(), e.e2eeConfig.Discovery.RpcService.E2EE, nil, e.e2eeConfig,
		[]string{
			e.e2eeConfig.RpcConfig.GetConfigFileName(),
			e.attachmentConfig.RpcConfig.GetConfigFileName(),
			e.e2eeConfig.Share.GetConfigFileName(),
			e.e2eeConfig.Discovery.GetConfigFileName(),
		},
		[]string{
			e.e2eeConfig.Discovery.RpcService.MessageGateway,
		},
		e.start)
}

// start registers the key domain first and the attachment domain second.
//
// The attachment domain must never be able to stop the key domain from coming
// up (ADR 0010): a key service that refused to start because an object storage
// credential is wrong would take every end-to-end encrypted conversation down
// with it. Mount therefore never returns an error, and an attachment domain
// that cannot be assembled registers nothing, so a caller receives UNIMPLEMENTED
// instead of a success that would imply the operation happened.
func (e *E2EERpcCmd) start(ctx context.Context, cfg *e2ee.Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error {
	if err := e2ee.Start(ctx, cfg, client, server); err != nil {
		return err
	}
	att := e.attachmentConfig
	att.Discovery = cfg.Discovery
	att.Share = cfg.Share
	att.MongoConfig = cfg.MongoConfig
	att.RedisConfig = cfg.RedisConfig
	if MountAttachment(ctx, att, client, server) {
		// Only a domain that was actually mounted, and that therefore enforces
		// its own budget, may stop spending the process-wide one.
		startrpc.ExcludeFromSharedBudget(attachment.BudgetExemptMethodPrefix())
	}
	return nil
}

// MountAttachment assembles and registers the attachment domain, and reports
// whether it was registered.
//
// It is shared by every process that can host the domain, so the object
// storage, the group membership and the registration can never drift apart
// between them.
//
// It never fails its caller: the attachment domain must not be able to stop
// the process it shares (ADR 0010). A domain that cannot be assembled
// registers nothing, and a caller then receives UNIMPLEMENTED instead of a
// success that would imply the operation happened.
func MountAttachment(
	ctx context.Context,
	att *attachment.Config,
	client discovery.SvcDiscoveryRegistry,
	server grpc.ServiceRegistrar,
) bool {
	if att == nil {
		return false
	}
	if att.RpcConfig.Enabled {
		storage, err := attachmentObjectStorage(ctx, att)
		switch {
		case err != nil:
			log.ZError(ctx, "attachment object storage is unavailable; the attachment domain is not mounted", err)
		case storage.Engine() != config.AttachmentUploadEngine:
			// The collector looks an object up by the engine name recorded on
			// it. An adapter that reports another name would create objects
			// nothing can ever reclaim, so the domain is not mounted.
			log.ZError(ctx, "the attachment upload storage reports an unexpected engine name; the attachment domain is not mounted",
				errs.New("attachment: the upload storage reports engine "+storage.Engine()+
					", the collector looks objects up by "+config.AttachmentUploadEngine).Wrap())
		default:
			att.Storage = storage
		}
		// The group membership decides who may be bound and who may be
		// granted a download credential. A domain that cannot read it keeps
		// refusing every group binding and every download rather than
		// authorizing on a guess.
		if name := att.Discovery.RpcService.Group; name != "" {
			connCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			groupConn, err := client.GetConn(connCtx, name)
			cancel()
			if err != nil {
				log.ZError(ctx, "the group membership is unavailable; the attachment domain refuses every group binding and every download", err)
			} else {
				att.Groups = attachment.NewGroupMembership(rpcli.NewGroupClient(groupConn))
			}
		}
	}
	return attachment.Mount(ctx, att, client, server)
}

// attachmentObjectStorage builds the upload and download object storage from
// the attachment domain's OWN credential set.
//
// It reuses the deployment's existing MinIO configuration shape and adapter,
// but it never falls back to the legacy plaintext upload credential: the two
// paths must not share one identity, and the garbage collector keeps a third
// credential set of its own, in the same configuration file, because a
// collector needs to delete while an uploader must not be able to.
func attachmentObjectStorage(ctx context.Context, cfg *attachment.Config) (attachment.ObjectStorage, error) {
	m := cfg.RpcConfig.Minio
	if m.Bucket == "" || m.InternalAddress == "" || m.AccessKeyID == "" || m.SecretAccessKey == "" {
		return nil, errs.New("attachment: minio bucket, internalAddress, accessKeyID and secretAccessKey are required").Wrap()
	}
	dbb := dbbuild.NewBuilder(&cfg.MongoConfig, &cfg.RedisConfig)
	rdb, err := dbb.Redis(ctx)
	if err != nil {
		return nil, err
	}
	impl, err := minio.NewMinio(ctx, redis.NewMinioCache(rdb), *m.Build())
	if err != nil {
		return nil, err
	}
	return attachment.NewS3Storage(impl), nil
}
