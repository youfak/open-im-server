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

package auth

import (
	"context"
	"errors"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/convert"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/open-im-server/v3/pkg/localcache"
	"github.com/openimsdk/open-im-server/v3/pkg/rpccache"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"

	"github.com/redis/go-redis/v9"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	redis2 "github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache/redis"
	"github.com/openimsdk/tools/utils/datautil"

	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/prommetrics"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	pbauth "github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/msggateway"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

type authServer struct {
	pbauth.UnimplementedAuthServer
	authDatabase   controller.AuthDatabase
	AuthLocalCache *rpccache.AuthLocalCache
	RegisterCenter discovery.Conn
	config         *Config
	userClient     *rpcli.UserClient
	adminUserIDs   []string
	// deviceStore backs device bound tokens. When it is nil, a request that
	// asks for a device bound token is refused; it is never silently issued an
	// unbound token instead.
	deviceStore e2eestore.Store
}

type Config struct {
	RpcConfig        config.Auth
	RedisConfig      config.Redis
	MongoConfig      config.Mongo
	Share            config.Share
	LocalCacheConfig config.LocalCache
	Discovery        config.Discovery
}

func Start(ctx context.Context, config *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error {
	dbb := dbbuild.NewBuilder(&config.MongoConfig, &config.RedisConfig)
	rdb, err := dbb.Redis(ctx)
	if err != nil {
		return err
	}
	// A device store that cannot be built must not take the whole auth domain
	// down, but it must also never be papered over: a caller that asks for a
	// device bound token is refused while it is missing.
	var deviceStore e2eestore.Store
	if mgocli, merr := dbb.Mongo(ctx); merr != nil {
		log.ZError(ctx, "device store unavailable; device binding is refused", merr)
	} else if ds, derr := e2eestore.NewMongo(mgocli.GetDB()); derr != nil {
		log.ZError(ctx, "device store unavailable; device binding is refused", derr)
	} else {
		deviceStore = ds
	}
	token := redis2.NewTokenCacheModel(rdb, &config.LocalCacheConfig, config.RpcConfig.TokenPolicy.Expire)
	userConn, err := client.GetConn(ctx, config.Discovery.RpcService.User)
	if err != nil {
		return err
	}
	authConn, err := client.GetConn(ctx, config.Discovery.RpcService.Auth)
	if err != nil {
		return err
	}

	localcache.InitLocalCache(&config.LocalCacheConfig)

	pbauth.RegisterAuthServer(server, &authServer{
		RegisterCenter: client,
		authDatabase: controller.NewAuthDatabase(
			token,
			config.Share.Secret,
			config.RpcConfig.TokenPolicy.Expire,
			config.Share.MultiLogin,
			config.Share.IMAdminUser.UserIDs,
		),
		AuthLocalCache: rpccache.NewAuthLocalCache(rpcli.NewAuthClient(authConn), &config.LocalCacheConfig, rdb),
		config:         config,
		userClient:     rpcli.NewUserClient(userConn),
		adminUserIDs:   config.Share.IMAdminUser.UserIDs,
		deviceStore:    deviceStore,
	})
	return nil
}

func (s *authServer) GetAdminToken(ctx context.Context, req *pbauth.GetAdminTokenReq) (*pbauth.GetAdminTokenResp, error) {
	resp := pbauth.GetAdminTokenResp{}
	if req.Secret != s.config.Share.Secret {
		return nil, errs.ErrNoPermission.WrapMsg("secret invalid")
	}

	if !datautil.Contain(req.UserID, s.adminUserIDs...) {
		return nil, errs.ErrArgs.WrapMsg("userID is error.", "userID", req.UserID, "adminUserID", s.adminUserIDs)

	}

	if err := s.userClient.CheckUser(ctx, []string{req.UserID}); err != nil {
		return nil, err
	}

	token, err := s.authDatabase.CreateToken(ctx, req.UserID, int(constant.AdminPlatformID))
	if err != nil {
		return nil, err
	}

	prommetrics.UserLoginCounter.Inc()

	resp.Token = token
	resp.ExpireTimeSeconds = s.config.RpcConfig.TokenPolicy.Expire * 24 * 60 * 60
	return &resp, nil
}

func (s *authServer) GetUserToken(ctx context.Context, req *pbauth.GetUserTokenReq) (*pbauth.GetUserTokenResp, error) {
	if err := authverify.CheckAdmin(ctx); err != nil {
		return nil, err
	}

	if req.PlatformID == constant.AdminPlatformID {
		return nil, errs.ErrNoPermission.WrapMsg("platformID invalid. platformID must not be adminPlatformID")
	}

	resp := pbauth.GetUserTokenResp{}

	if authverify.CheckUserIsAdmin(ctx, req.UserID) {
		return nil, errs.ErrNoPermission.WrapMsg("don't get Admin token")
	}
	user, err := s.userClient.GetUserInfo(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	if user.AppMangerLevel >= constant.AppNotificationAdmin {
		return nil, errs.ErrArgs.WrapMsg("app account can`t get token")
	}
	// A device bound token is issued only when the caller proves it holds the
	// private half of the device signing key of a device that may act. A
	// missing or invalid proof is refused; it is never downgraded to an
	// unbound token.
	var boundDevice *e2eestore.Device
	if req.DeviceID != "" {
		boundDevice, err = s.verifyDeviceForToken(ctx, req)
		if err != nil {
			return nil, err
		}
	}

	token, err := s.authDatabase.CreateToken(ctx, req.UserID, int(req.PlatformID))
	if err != nil {
		return nil, err
	}

	if boundDevice != nil {
		claims, cerr := authverify.GetClaimFromToken(token, authverify.Secret(s.config.Share.Secret))
		if cerr != nil {
			return nil, cerr
		}
		if claims.ID == "" {
			// The binding is keyed on the token id. A token that carries none
			// would share one key with every other token of the same user and
			// platform that carries none, so a single device would answer for
			// all of them. Refuse instead of writing a key that cannot
			// identify a token. Every issuance path writes a token id, so this
			// refuses nothing that exists today.
			return nil, errs.ErrTokenUnknown.WrapMsg("cannot bind a token that carries no token id")
		}
		if berr := s.deviceStore.BindToken(ctx, &e2eestore.TokenBinding{
			UserID:     req.UserID,
			PlatformID: req.PlatformID,
			TokenID:    claims.ID,
			Token:      token,
			DeviceID:   boundDevice.DeviceID,
			BoundAt:    time.Now().UnixMilli(),
		}); berr != nil {
			return nil, berr
		}
	}

	resp.Token = token
	resp.ExpireTimeSeconds = s.config.RpcConfig.TokenPolicy.Expire * 24 * 60 * 60
	return &resp, nil
}

func (s *authServer) GetExistingToken(ctx context.Context, req *pbauth.GetExistingTokenReq) (*pbauth.GetExistingTokenResp, error) {
	m, err := s.authDatabase.GetTokensWithoutError(ctx, req.UserID, int(req.PlatformID))
	if err != nil {
		return nil, err
	}

	return &pbauth.GetExistingTokenResp{
		TokenStates: convert.TokenMapDB2Pb(m),
	}, nil
}

func (s *authServer) parseToken(ctx context.Context, tokensString string) (claims *authverify.Claims, err error) {
	claims, err = authverify.GetClaimFromToken(tokensString, authverify.Secret(s.config.Share.Secret))
	if err != nil {
		return nil, err
	}

	m, err := s.AuthLocalCache.GetExistingToken(ctx, claims.UserID, claims.PlatformID)
	if err != nil {
		return nil, err
	}

	if len(m) == 0 {
		isAdmin := authverify.CheckUserIsAdmin(ctx, claims.UserID)
		if isAdmin {
			if err = s.authDatabase.GetTemporaryTokensWithoutError(ctx, claims.UserID, claims.PlatformID, tokensString); err == nil {
				return claims, nil
			}
		}
		return nil, servererrs.ErrTokenNotExist.Wrap()
	}
	if v, ok := m[tokensString]; ok {
		switch v {
		case constant.NormalToken:
			return claims, nil
		case constant.KickedToken:
			return nil, servererrs.ErrTokenKicked.Wrap()
		default:
			return nil, errs.Wrap(errs.ErrTokenUnknown)
		}
	} else {
		isAdmin := authverify.CheckUserIsAdmin(ctx, claims.UserID)
		if isAdmin {
			if err = s.authDatabase.GetTemporaryTokensWithoutError(ctx, claims.UserID, claims.PlatformID, tokensString); err == nil {
				return claims, nil
			}
		}
	}
	return nil, servererrs.ErrTokenNotExist.Wrap()
}

func (s *authServer) ParseToken(ctx context.Context, req *pbauth.ParseTokenReq) (resp *pbauth.ParseTokenResp, err error) {
	resp = &pbauth.ParseTokenResp{}
	claims, err := s.parseToken(ctx, req.Token)
	if err != nil {
		return nil, err
	}
	resp.UserID = claims.UserID
	resp.PlatformID = int32(claims.PlatformID)
	if claims.ExpiresAt == nil {
		// The verifier keeps accepting a token without exp, because requiring
		// the claim is a policy decision recorded in DEC-92 section 6.3 and
		// not a migration detail. This method still cannot report an expiry
		// the token does not carry, and it must not invent one: a caller acts
		// on the value it is given.
		return nil, errs.ErrTokenUnknown.WrapMsg("the token carries no expiry")
	}
	resp.ExpireTimeSeconds = claims.ExpiresAt.Unix()

	// A token that was issued to a device stays subject to that device: a
	// device that may no longer act must fail even while its token is
	// unexpired. That is every state other than TRUSTED, ACTIVE and INACTIVE:
	// PENDING and SUSPENDED are not terminal, but they may not hold a session.
	// A token without a token id is never device bound. The binding is keyed
	// on the token id, so a lookup with an empty id would return whatever
	// binding sits under that key, which is not this token. It is reported as
	// unbound, exactly like a token of a deployment that does not bind.
	if s.deviceStore != nil && claims.ID != "" {
		deviceID, derr := s.deviceStore.DeviceForToken(ctx, claims.UserID, int32(claims.PlatformID), claims.ID)
		switch {
		case derr == nil:
			device, gerr := s.deviceStore.GetDevice(ctx, claims.UserID, deviceID)
			if gerr != nil || !device.TrustState.CanAct() {
				return nil, errs.ErrNoPermission.WrapMsg("the device of this token is no longer allowed")
			}
			resp.DeviceID = deviceID
			resp.DeviceBound = true
		case errors.Is(derr, e2eestore.ErrNotFound):
			// Not device bound: an old client, or a deployment that does not
			// bind tokens. The response says so, and a client must refuse to
			// enter an encrypted session on such a token.
		default:
			return nil, derr
		}
	}
	return resp, nil
}

func (s *authServer) ForceLogout(ctx context.Context, req *pbauth.ForceLogoutReq) (*pbauth.ForceLogoutResp, error) {
	if err := authverify.CheckAdmin(ctx); err != nil {
		return nil, err
	}
	if err := s.forceKickOff(ctx, req.UserID, req.PlatformID); err != nil {
		return nil, err
	}
	return &pbauth.ForceLogoutResp{}, nil
}

func (s *authServer) forceKickOff(ctx context.Context, userID string, platformID int32) error {
	conns, err := s.RegisterCenter.GetConns(ctx, s.config.Discovery.RpcService.MessageGateway)
	if err != nil {
		return err
	}
	for _, v := range conns {
		log.ZDebug(ctx, "forceKickOff", "userID", userID, "platformID", platformID)
		client := msggateway.NewMsgGatewayClient(v)
		kickReq := &msggateway.KickUserOfflineReq{KickUserIDList: []string{userID}, PlatformID: platformID}
		_, err := client.KickUserOffline(ctx, kickReq)
		if err != nil {
			log.ZError(ctx, "forceKickOff", err, "kickReq", kickReq)
		}
	}

	m, err := s.authDatabase.GetTokensWithoutError(ctx, userID, int(platformID))
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	for k := range m {
		m[k] = constant.KickedToken
		log.ZDebug(ctx, "set token map is ", "tokenMapCount", len(m), "userID",
			userID, "tokenPresent", k != "")

		err = s.authDatabase.SetTokenMapByUidPid(ctx, userID, int(platformID), m)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *authServer) InvalidateToken(ctx context.Context, req *pbauth.InvalidateTokenReq) (*pbauth.InvalidateTokenResp, error) {
	m, err := s.authDatabase.GetTokensWithoutError(ctx, req.UserID, int(req.PlatformID))
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	if m == nil {
		return nil, errs.New("token map is empty").Wrap()
	}
	log.ZDebug(ctx, "get token from redis", "userID", req.UserID, "platformID",
		req.PlatformID, "tokenMapCount", len(m))

	for k := range m {
		if k != req.GetPreservedToken() {
			m[k] = constant.KickedToken
		}
	}
	log.ZDebug(ctx, "set token map is ", "tokenMapCount", len(m), "userID",
		req.UserID, "tokenPresent", req.GetPreservedToken() != "")
	err = s.authDatabase.SetTokenMapByUidPid(ctx, req.UserID, int(req.PlatformID), m)
	if err != nil {
		return nil, err
	}
	return &pbauth.InvalidateTokenResp{}, nil
}

func (s *authServer) KickTokens(ctx context.Context, req *pbauth.KickTokensReq) (*pbauth.KickTokensResp, error) {
	if err := s.authDatabase.BatchSetTokenMapByUidPid(ctx, req.Tokens); err != nil {
		return nil, err
	}
	return &pbauth.KickTokensResp{}, nil
}
