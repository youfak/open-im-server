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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"time"

	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/open-im-server/v3/pkg/notification"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"

	pbcapability "github.com/openimsdk/protocol/capability"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	pbpush "github.com/openimsdk/protocol/push"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

type Config struct {
	RpcConfig        config.E2EE
	Discovery        config.Discovery
	Share            config.Share
	LocalCacheConfig config.LocalCache
	MongoConfig      config.Mongo
	RedisConfig      config.Redis

	// Store is the device and directory persistence. A deployment leaves it nil
	// and lets Start build the Mongo backed one; a test injects the in-memory
	// implementation, which enforces the same rules.
	Store e2eestore.Store
	// TokenKicker invalidates the tokens of a revoked device. A deployment wires
	// the auth client here; without it a revocation still removes the bindings,
	// but an already established connection is not kicked.
	TokenKicker TokenKicker
	// PushInvalidator removes the offline push target of a device whose trust
	// was revoked. A deployment wires the push client here. It is only called
	// when trust is revoked, never for an ordinary inactivation. The push store
	// is keyed by (account, platform), so the invalidation is platform-scoped
	// rather than device-scoped, which is recorded as a known gap.
	PushInvalidator PushInvalidator
	// RevocationNotifier tells the devices of an account that its directory
	// changed. A deployment leaves it nil and lets Start build the one that
	// goes through the message service; without it a revocation still takes
	// effect and its evidence is still written, but the devices learn of it
	// only when they reconnect and on the periodic round.
	RevocationNotifier RevocationNotifier
	// PeerDirectoryNotifier tells the accounts that talk to an account that
	// its device directory changed. A deployment leaves it nil and lets Start
	// build the one that goes through the conversation and message services;
	// without it a revocation still takes effect, but a peer learns of the
	// change only from the directory read its devices make for every message.
	PeerDirectoryNotifier PeerDirectoryNotifier
	// Now returns Unix milliseconds. It exists so tests can pin time.
	Now func() int64
	// Members resolves the devices of a conversation for capability
	// negotiation. A deployment wires the existing membership lookup. Without
	// it, NegotiateCapabilities answers UNIMPLEMENTED instead of computing an
	// intersection from an unknown member set.
	Members ConversationDevices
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
	// store is nil when the deployment does not offer E2EE. Every
	// negotiation RPC then answers UNIMPLEMENTED rather than a result.
	store  e2eestore.Store
	now    func() int64
	policy capabilityPolicy
	// members resolves the devices of a conversation.
	members ConversationDevices
}

// Start registers the E2EE services on the given gRPC server.
//
// The standard gRPC health service is registered as well, so a container or an
// orchestrator can probe the process without speaking the E2EE protocol.
//
// DeviceService is registered only when the deployment offers E2EE. A
// deployment that does not offer it must not expose device RPCs that would
// create trust records it cannot honour. Its key package inventory (T2.5) is
// part of the same service: an RPC that exists but cannot do anything must
// answer UNIMPLEMENTED rather than a success that implies the operation
// happened.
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
	// Device trust signatures are bound to the tenant, so a deployment that
	// cannot name itself cannot verify or issue them safely.
	if cfg.RpcConfig.Enabled && cfg.Share.TenantID == "" {
		return errs.New("e2ee is enabled but tenantID is empty; refusing to start").Wrap()
	}

	pbe2ee.RegisterE2EEServiceServer(server, &e2eeServer{config: cfg})

	deviceService := "not registered (deployment does not offer E2EE)"
	var store e2eestore.Store
	var policy capabilityPolicy
	if cfg.RpcConfig.Enabled {
		// An unknown capability name, or a policy that requires a capability
		// this phase keeps off, must stop the deployment instead of silently
		// producing a weaker policy.
		parsedPolicy, err := parseCapabilityPolicy(cfg)
		if err != nil {
			return err
		}
		policy = parsedPolicy
		seed, err := base64.StdEncoding.DecodeString(cfg.RpcConfig.DirectorySigningKeySeed)
		if err != nil || len(seed) != ed25519.SeedSize {
			// Without the independent directory signing key the deployment
			// could not sign a checkpoint, and a client could not detect a
			// rolled-back directory. Coming up without it would be a silent
			// downgrade of the directory guarantee.
			return errs.New("e2ee is enabled but directorySigningKeySeed is not a base64 encoded 32 byte Ed25519 seed; refusing to start").Wrap()
		}
		dirKey := ed25519.NewKeyFromSeed(seed)
		keyID := cfg.RpcConfig.DirectorySigningKeyID
		if keyID == "" {
			// A derived identifier still changes when the key changes, so a
			// rotation stays visible instead of silent.
			sum := sha256.Sum256(dirKey.Public().(ed25519.PublicKey))
			keyID = "dir-" + hex.EncodeToString(sum[:8])
		}

		store = cfg.Store
		if store == nil {
			dbb := dbbuild.NewBuilder(&cfg.MongoConfig, &cfg.RedisConfig)
			mgocli, err := dbb.Mongo(ctx)
			if err != nil {
				return err
			}
			mongoStore, err := e2eestore.NewMongo(mgocli.GetDB())
			if err != nil {
				return err
			}
			store = mongoStore
		}

		tokenKicker := cfg.TokenKicker
		pushInvalidator := cfg.PushInvalidator
		if client != nil {
			if tokenKicker == nil && cfg.Discovery.RpcService.Auth != "" {
				conn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Auth)
				if err != nil {
					// The token-level kick is the part that needs the auth
					// domain. A revocation still holds without it: the device
					// token binding is kept, so ParseToken keeps resolving the
					// tokens to the device trust state instead of treating them
					// as unbound. Record the gap instead of claiming the tokens
					// were kicked.
					log.ZWarn(ctx, "auth service unavailable; the tokens cannot be kicked and stay gated by the kept device binding and its trust state", err)
				} else {
					tokenKicker = authTokenKicker{client: rpcli.NewAuthClient(conn)}
				}
			}
			if pushInvalidator == nil && cfg.Discovery.RpcService.Push != "" {
				conn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Push)
				if err != nil {
					log.ZWarn(ctx, "push service unavailable; a trust revocation cannot invalidate its offline push target", err)
				} else {
					pushInvalidator = pushClientInvalidator{client: rpcli.NewPushMsgServiceClient(conn)}
				}
			}
		}

		// One sender serves both triggers of this module, so a deployment
		// that offers them runs one queue and not two.
		var sender *notification.NotificationSender
		if client != nil && cfg.Discovery.RpcService.Msg != "" {
			conn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Msg)
			if err != nil {
				// The revocation still holds without the trigger: the evidence is
				// written and the directory advanced, and the devices learn of
				// the change when they reconnect and on the periodic round.
				log.ZWarn(ctx, "msg service unavailable; the devices of an account learn of a revocation when they reconnect and on the periodic reconciliation", err)
			} else {
				sender = newNotificationSender(rpcli.NewMsgClient(conn))
			}
		}

		notifier := cfg.RevocationNotifier
		if notifier == nil && sender != nil {
			notifier = newNotificationRevocationNotifier(sender)
		}

		// The peers are told only when both services are reachable: without
		// the conversation service the accounts that talk to this one cannot
		// be listed, and telling nobody is not the same as telling the wrong
		// accounts.
		peerNotifier := cfg.PeerDirectoryNotifier
		if peerNotifier == nil && sender != nil && client != nil && cfg.Discovery.RpcService.Conversation != "" {
			conn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Conversation)
			if err != nil {
				log.ZWarn(ctx, "conversation service unavailable; the peers of an account are not told that its directory changed and learn of it from the directory read their devices make for every message", err)
			} else {
				peerNotifier = newNotificationPeerDirectoryNotifier(sender,
					conversationPeerLister{client: rpcli.NewConversationClient(conn)})
			}
		}

		pbdevice.RegisterDeviceServiceServer(server, &deviceServer{
			config:     cfg,
			store:      store,
			now:        cfg.Now,
			kick:       tokenKicker,
			push:       pushInvalidator,
			notify:     notifier,
			peerNotify: peerNotifier,
			dirKey:     dirKey,
			dirKeyID:   keyID,
		})
		deviceService = "registered"
	}

	pbcapability.RegisterCapabilityServiceServer(server, &capabilityServer{
		config:  cfg,
		store:   store,
		now:     cfg.Now,
		policy:  policy,
		members: cfg.Members,
	})

	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(server, healthServer)

	log.ZInfo(ctx, "e2ee rpc registered",
		"enabled", cfg.RpcConfig.Enabled,
		"userVisible", cfg.RpcConfig.UserVisible,
		"securityEnforced", cfg.RpcConfig.SecurityEnforced,
		"minSecureVersion", cfg.RpcConfig.MinSecureVersion,
		"signatureInputVersion", e2eesig.SignatureInputVersion,
		"deviceService", deviceService,
	)
	return nil
}

// authTokenKicker adapts the existing auth service to the E2EE revocation
// token kick. It marks the tokens as kicked; the gateway connection itself
// carries no device identifier.
type authTokenKicker struct {
	client *rpcli.AuthClient
}

func (a authTokenKicker) KickTokens(ctx context.Context, tokens []string) error {
	return a.client.KickTokens(ctx, tokens)
}

// pushClientInvalidator adapts the existing push service to the E2EE module.
//
// The push service removes a token by (account, platform), not by device, so a
// trust revocation can only invalidate the platform target. That is the
// strongest linkage the current push store supports and is recorded as a gap.
type pushClientInvalidator struct {
	client *rpcli.PushMsgServiceClient
}

func (p pushClientInvalidator) InvalidatePushToken(ctx context.Context, userID string, platformID int32) error {
	_, err := p.client.DelUserPushToken(ctx, &pbpush.DelUserPushTokenReq{
		UserID:     userID,
		PlatformID: platformID,
	})
	return err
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
		// A client must learn the tenant and the signature input version
		// before it can produce a device trust signature the server accepts.
		TenantID:              s.config.Share.TenantID,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
	}, nil
}

// GetMinimumSecureVersion returns the lowest client version this deployment
// accepts, together with the minimum capability policy. A client below it must
// be refused, not downgraded.
func (s *capabilityServer) GetMinimumSecureVersion(ctx context.Context, req *pbcapability.GetMinimumSecureVersionReq) (*pbcapability.GetMinimumSecureVersionResp, error) {
	return &pbcapability.GetMinimumSecureVersionResp{
		Minimum: &pbcapability.MinimumSecureVersion{
			RequiredVersion: s.config.RpcConfig.MinSecureVersion,
			EffectiveAt:     0,
			Reason:          "deployment policy",
		},
		Policy: &pbcapability.CapabilityPolicy{
			Required:         s.policy.required,
			SecurityRequired: s.policy.securityRequired,
			PolicyVersion:    s.policy.version,
			EvaluatedAt:      time.Now().UnixMilli(),
		},
	}, nil
}

// protocolVersion is the protocol surface version this build speaks. It is
// bumped when a message or a service in the e2ee, device, capability or
// lifecycle namespaces changes incompatibly.
const protocolVersion = "1"
