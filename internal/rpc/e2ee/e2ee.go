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

// Package e2ee is the native server-side module for end-to-end encryption.
//
// It follows the same shape as the other RPC domains in this repository: a
// Config, a Start function that registers the gRPC services, and one server
// type per protocol service. It reuses the existing auth, configuration,
// database, cache and discovery frameworks and adds no independent database and
// no independent authentication (AGENTS.md section 14).
//
// The server never sees a message body, a user private key, a group secret, an
// attachment key or a universal recovery key. Everything it stores is either
// public key material or routing metadata.
package e2ee

import (
	"context"
	"time"

	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"

	pbcapability "github.com/openimsdk/protocol/capability"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type Config struct {
	RpcConfig        config.E2EE
	Discovery        config.Discovery
	Share            config.Share
	LocalCacheConfig config.LocalCache
}

// e2eeServer implements the E2EE service.
//
// T1.7 implements exactly the surface the maintainer approved: health, protocol
// version, minimum secure version, supported crypto capabilities and the
// deployment switches, all through GetStatus.
//
// The conversation security state handlers are deliberately left to the
// generated Unimplemented stub, so a caller receives gRPC UNIMPLEMENTED instead
// of a success that would imply the operation happened.
//
// A client that receives UNIMPLEMENTED from a security-required RPC must block
// the operation and prompt for an update. It must never fall back to plaintext
// (AGENTS.md section 31).
type e2eeServer struct {
	pbe2ee.UnimplementedE2EEServiceServer
	config *Config
}

// capabilityServer exposes the server-side capability query.
//
// Only GetMinimumSecureVersion is implemented in T1.7. Reporting and
// negotiating client capabilities require a device identity, so they belong to
// T2.x; until then the generated stub answers UNIMPLEMENTED.
type capabilityServer struct {
	pbcapability.UnimplementedCapabilityServiceServer
	config *Config
}

// Start registers the E2EE services on the given gRPC server.
//
// The standard gRPC health service is registered as well, so a container or an
// orchestrator can probe the process without speaking the E2EE protocol.
//
// DeviceService is intentionally NOT registered yet: its handlers belong to
// T2.3, and a service that exists but cannot do anything is worse than one that
// is absent, because a caller could mistake the difference for a deployment
// problem rather than a missing feature.
func Start(ctx context.Context, cfg *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error {
	// A deployment that offers end-to-end encryption must state the lowest
	// client version it still accepts. Without it, any client build would be
	// admitted, including one whose cryptography is known to be weak.
	//
	// Failing at startup is deliberate: a misconfigured deployment must not
	// come up and quietly accept everyone.
	if cfg.RpcConfig.Enabled && cfg.RpcConfig.MinSecureVersion == "" {
		return errs.New("e2ee is enabled but minSecureVersion is empty; refusing to start").Wrap()
	}
	if cfg.RpcConfig.Enabled && len(cfg.RpcConfig.SupportedCipherSuites) == 0 {
		return errs.New("e2ee is enabled but supportedCipherSuites is empty; refusing to start").Wrap()
	}
	if cfg.RpcConfig.Enabled && cfg.RpcConfig.MaxEnvelopeBytes <= 0 {
		return errs.New("e2ee is enabled but maxEnvelopeBytes is not positive; refusing to start").Wrap()
	}

	pbe2ee.RegisterE2EEServiceServer(server, &e2eeServer{config: cfg})
	pbcapability.RegisterCapabilityServiceServer(server, &capabilityServer{config: cfg})

	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(server, healthServer)

	log.ZInfo(ctx, "e2ee rpc registered",
		"enabled", cfg.RpcConfig.Enabled,
		"userVisible", cfg.RpcConfig.UserVisible,
		"securityEnforced", cfg.RpcConfig.SecurityEnforced,
		"minSecureVersion", cfg.RpcConfig.MinSecureVersion,
		"deviceService", "not registered (T2.3)",
	)
	return nil
}

// GetStatus is the health and capability query of this domain.
//
// The three switches are reported separately and must never be collapsed: a
// client that sees Enabled=false knows the deployment does not understand the
// modules, which is different from "E2EE is optional here" and different again
// from "this conversation may send plaintext".
func (s *e2eeServer) GetStatus(ctx context.Context, req *pbe2ee.GetStatusReq) (*pbe2ee.GetStatusResp, error) {
	return &pbe2ee.GetStatusResp{
		Enabled:               s.config.RpcConfig.Enabled,
		UserVisible:           s.config.RpcConfig.UserVisible,
		SecurityEnforced:      s.config.RpcConfig.SecurityEnforced,
		ServerVersion:         version.Version,
		MinSecureVersion:      s.config.RpcConfig.MinSecureVersion,
		SupportedCipherSuites: s.config.RpcConfig.SupportedCipherSuites,
		ServerTime:            time.Now().UnixMilli(),
		ProtocolVersion:       protocolVersion,
	}, nil
}

// GetMinimumSecureVersion returns the lowest client version this deployment
// accepts. A client below it must be refused, not downgraded.
func (s *capabilityServer) GetMinimumSecureVersion(ctx context.Context, req *pbcapability.GetMinimumSecureVersionReq) (*pbcapability.GetMinimumSecureVersionResp, error) {
	return &pbcapability.GetMinimumSecureVersionResp{
		Minimum: &pbcapability.MinimumSecureVersion{
			RequiredVersion: s.config.RpcConfig.MinSecureVersion,
			EffectiveAt:     0,
			Reason:          "deployment policy",
		},
	}, nil
}

// protocolVersion is the protocol surface version this build speaks. It is
// bumped when a message or a service in the e2ee, device, capability or
// lifecycle namespaces changes incompatibly.
const protocolVersion = "1"
