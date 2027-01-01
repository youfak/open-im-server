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
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/e2ee"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/open-im-server/v3/pkg/rpccache"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	pbauth "github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/protocol/sdkws"
	pbuser "github.com/openimsdk/protocol/user"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// The tests in this file drive the authentication chain end to end across the
// auth and device domains on one in-process gRPC server:
//
//	RegisterDevice / AuthorizeDevice / RevokeDevice  (internal/rpc/e2ee)
//	GetUserToken / ParseToken / KickTokens            (internal/rpc/auth)
//
// The store is the real e2eestore implementation (in-memory by default, Mongo
// when E2EESTORE_MONGO_URI is set for the gated case). The only test doubles
// are the JWT token map (the Redis stand-in that controller.AuthDatabase wraps
// in a deployment) and the user lookup the auth domain calls to check the
// account.
//
// Coverage of the AGENTS.md section 35 acceptance items:
//   - A2 "a revoked device fails to reconnect with an unexpired token": the
//     revocation removes the token bindings, kicks the tokens through the real
//     auth KickTokens path and ParseToken refuses the token while it is still
//     unexpired. The device-state gate is additionally pinned on its own.
//   - A3 "clearing the browser requires re-binding": a client that lost its
//     device key cannot obtain a device-bound token (missing/invalid proof,
//     unknown device, PENDING device) and an existing token cannot be re-bound
//     to another device; a new device must be registered and authorized again.
//     What the server cannot decide alone (a client refusing an unbound token)
//     is recorded as a gap in the deliverable report, not asserted here.
//   - A4 "other devices being offline does not block a revocation": a third
//     device that never interacts is unaffected and the revocation takes effect
//     immediately for the target.

const (
	chainSecret    = "auth-chain-test-secret-not-a-real-credential"
	chainTenant    = "tenant-auth-chain-test"
	chainUserID    = "user-1"
	chainOpHeader  = "x-test-op-user"
	chainBufSize   = 1024 * 1024
	chainTokenTTL  = int64(7)
	chainAuthAdmin = "admin-1"
)

// ---- test doubles -----------------------------------------------------------

// fakeAuthDatabase is the in-process stand-in for controller.AuthDatabase: the
// JWT issuance and the token-state map that Redis holds in a deployment.
type fakeAuthDatabase struct {
	mu         sync.Mutex
	secret     string
	expireDays int64
	// tokens[userID][platformID][token] = constant.NormalToken / KickedToken
	tokens map[string]map[int]map[string]int
	// issueOverride, when set, replaces the claim set the fake mints. It lets
	// a test mint a token the server itself would never mint, which is the only
	// way to reach a guard that exists for a claim set no issuer produces.
	issueOverride func(userID string, platformID int) authverify.Claims
}

func newFakeAuthDatabase(secret string) *fakeAuthDatabase {
	return &fakeAuthDatabase{
		secret:     secret,
		expireDays: chainTokenTTL,
		tokens:     make(map[string]map[int]map[string]int),
	}
}

func (f *fakeAuthDatabase) issueLocked(userID string, platformID int, ttlDays int64) (string, error) {
	claims := authverify.BuildClaims(userID, platformID, ttlDays)
	if f.issueOverride != nil {
		claims = f.issueOverride(userID, platformID)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(f.secret))
	if err != nil {
		return "", err
	}
	if f.tokens[userID] == nil {
		f.tokens[userID] = make(map[int]map[string]int)
	}
	if f.tokens[userID][platformID] == nil {
		f.tokens[userID][platformID] = make(map[string]int)
	}
	f.tokens[userID][platformID][signed] = constant.NormalToken
	return signed, nil
}

func (f *fakeAuthDatabase) CreateToken(_ context.Context, userID string, platformID int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issueLocked(userID, platformID, f.expireDays)
}

func (f *fakeAuthDatabase) GetTokensWithoutError(_ context.Context, userID string, platformID int) (map[string]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]int)
	for token, state := range f.tokens[userID][platformID] {
		out[token] = state
	}
	return out, nil
}

func (f *fakeAuthDatabase) GetTemporaryTokensWithoutError(_ context.Context, _ string, _ int, _ string) error {
	return errors.New("not a temporary token")
}

func (f *fakeAuthDatabase) SetTokenMapByUidPid(_ context.Context, userID string, platformID int, m map[string]int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := make(map[string]int, len(m))
	for token, state := range m {
		copied[token] = state
	}
	if f.tokens[userID] == nil {
		f.tokens[userID] = make(map[int]map[string]int)
	}
	f.tokens[userID][platformID] = copied
	return nil
}

func (f *fakeAuthDatabase) BatchSetTokenMapByUidPid(_ context.Context, tokens []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, token := range tokens {
		claims, err := authverify.GetClaimFromToken(token, authverify.Secret(f.secret))
		if err != nil {
			continue
		}
		if f.tokens[claims.UserID] == nil {
			f.tokens[claims.UserID] = make(map[int]map[string]int)
		}
		if f.tokens[claims.UserID][claims.PlatformID] == nil {
			f.tokens[claims.UserID][claims.PlatformID] = make(map[string]int)
		}
		f.tokens[claims.UserID][claims.PlatformID][token] = constant.KickedToken
	}
	return nil
}

func (f *fakeAuthDatabase) tokenState(userID string, platformID int, token string) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state, ok := f.tokens[userID][platformID][token]
	return state, ok
}

func (f *fakeAuthDatabase) countTokens(userID string, platformID int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokens[userID][platformID])
}

// recordingKicker is the TokenKicker wired into the E2EE device service. It
// records what a revocation asked to kick and applies it through the real auth
// KickTokens handler, which is what a deployment's auth client does.
type recordingKicker struct {
	mu    sync.Mutex
	auth  *authServer
	calls []string
}

func (k *recordingKicker) KickTokens(ctx context.Context, tokens []string) error {
	k.mu.Lock()
	k.calls = append(k.calls, tokens...)
	k.mu.Unlock()
	_, err := k.auth.KickTokens(ctx, &pbauth.KickTokensReq{Tokens: tokens})
	return err
}

func (k *recordingKicker) snapshot() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.calls...)
}

// failingKicker is the TokenKicker of a deployment whose auth domain cannot be
// reached: every kick fails. It counts its calls so a test can assert that no
// retry kicked an already terminal device.
type failingKicker struct {
	mu    sync.Mutex
	calls int
}

func (k *failingKicker) KickTokens(ctx context.Context, tokens []string) error {
	k.mu.Lock()
	k.calls++
	k.mu.Unlock()
	return errors.New("the auth domain is unavailable")
}

func (k *failingKicker) callCount() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

// fakeUserServer answers the account lookup GetUserToken performs. Every
// listed account is an ordinary user (appMangerLevel 0).
type fakeUserServer struct {
	pbuser.UnimplementedUserServer
	levels map[string]int32
}

func (f *fakeUserServer) GetDesignateUsers(_ context.Context, req *pbuser.GetDesignateUsersReq) (*pbuser.GetDesignateUsersResp, error) {
	resp := &pbuser.GetDesignateUsersResp{}
	for _, userID := range req.UserIDs {
		level, ok := f.levels[userID]
		if !ok {
			continue
		}
		resp.UsersInfo = append(resp.UsersInfo, &sdkws.UserInfo{UserID: userID, AppMangerLevel: level})
	}
	return resp, nil
}

// ---- harness ----------------------------------------------------------------

type authChainEnv struct {
	t       *testing.T
	store   e2eestore.Store
	db      *fakeAuthDatabase
	authSrv *authServer
	kicker  *recordingKicker
	conn    *grpc.ClientConn
	devices pbdevice.DeviceServiceClient
	admin   context.Context
}

// testOpUserInterceptor carries the authenticated account into the device RPCs.
// A deployment derives it from the verified token; the tests state it directly
// so the device domain's own authorization rules are what is exercised.
func testOpUserInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if values := md.Get(chainOpHeader); len(values) > 0 && values[0] != "" {
			ctx = mcontext.WithOpUserIDContext(ctx, values[0])
		}
	}
	return handler(ctx, req)
}

func callAs(userID string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), chainOpHeader, userID)
}

// newAuthChainEnv builds the in-process auth + E2EE chain. The optional opts
// adjust the E2EE configuration (for example to unwire or replace the token
// kicker) before the services start.
func newAuthChainEnv(t *testing.T, store e2eestore.Store, opts ...func(*e2ee.Config)) *authChainEnv {
	t.Helper()

	db := newFakeAuthDatabase(chainSecret)
	authCfg := config.Auth{}
	authCfg.TokenPolicy.Expire = chainTokenTTL
	authSrv := &authServer{
		config: &Config{
			RpcConfig: authCfg,
			Share:     config.Share{Secret: chainSecret, TenantID: chainTenant},
		},
		adminUserIDs: []string{chainAuthAdmin},
		deviceStore:  store,
		authDatabase: db,
	}
	kicker := &recordingKicker{auth: authSrv}

	lis := bufconn.Listen(chainBufSize)
	server := grpc.NewServer(grpc.UnaryInterceptor(testOpUserInterceptor))
	pbauth.RegisterAuthServer(server, authSrv)
	pbuser.RegisterUserServer(server, &fakeUserServer{levels: map[string]int32{
		chainUserID: 0,
		"user-2":    0,
		"admin-1":   0,
	}})

	e2eeCfg := &e2ee.Config{
		RpcConfig: config.E2EE{
			Enabled:                 true,
			UserVisible:             true,
			SecurityEnforced:        true,
			MinSecureVersion:        "1",
			SupportedCipherSuites:   []string{"signal-v4", "mls-1.0"},
			MaxEnvelopeBytes:        chainBufSize,
			DirectorySigningKeySeed: base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize)),
			DirectorySigningKeyID:   "dir-auth-chain-test",
			ChallengeTTLMs:          60_000,
		},
		Share:       config.Share{TenantID: chainTenant},
		Store:       store,
		TokenKicker: kicker,
	}
	for _, opt := range opts {
		opt(e2eeCfg)
	}
	if err := e2ee.Start(context.Background(), e2eeCfg, nil, server); err != nil {
		_ = lis.Close()
		t.Fatalf("start the E2EE services on the test server: %v", err)
	}

	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		server.Stop()
		_ = lis.Close()
		<-served
		t.Fatalf("dial the in-process server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop()
		_ = lis.Close()
		<-served
	})

	authSrv.userClient = rpcli.NewUserClient(conn)
	authSrv.AuthLocalCache = rpccache.NewAuthLocalCache(rpcli.NewAuthClient(conn), &config.LocalCache{}, nil)

	return &authChainEnv{
		t:       t,
		store:   store,
		db:      db,
		authSrv: authSrv,
		kicker:  kicker,
		conn:    conn,
		devices: pbdevice.NewDeviceServiceClient(conn),
		admin:   authverify.WithTempAdmin(context.Background()),
	}
}

// ---- device helpers ---------------------------------------------------------

type chainDevice struct {
	userID     string
	deviceID   string
	platform   pbdevice.DevicePlatform
	platformID int32
	key        ed25519.PrivateKey
	identity   []byte
	mls        []byte
	keyVersion int64
}

func chainBytes(value byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = value
	}
	return out
}

func newChainDevice(userID, deviceID string, seed byte, platform pbdevice.DevicePlatform, platformID int32) *chainDevice {
	seedBytes := make([]byte, ed25519.SeedSize)
	for i := range seedBytes {
		seedBytes[i] = seed + byte(i)
	}
	return &chainDevice{
		userID:     userID,
		deviceID:   deviceID,
		platform:   platform,
		platformID: platformID,
		key:        ed25519.NewKeyFromSeed(seedBytes),
		identity:   chainBytes(0x20+seed, 32),
		mls:        chainBytes(0x40+seed, 32),
		keyVersion: 1,
	}
}

func (d *chainDevice) publicKey() []byte {
	return d.key.Public().(ed25519.PublicKey)
}

func chainHeader(userID, operationID string, now int64) e2eesig.Header {
	return e2eesig.Header{
		TenantID:    chainTenant,
		UserID:      userID,
		OperationID: operationID,
		IssuedAt:    now,
		ExpiresAt:   now + 60_000,
	}
}

func (e *authChainEnv) register(dev *chainDevice) (*pbdevice.RegisterDeviceResp, error) {
	now := time.Now().UnixMilli()
	input, err := e2eesig.RegisterSigningInput(chainHeader(dev.userID, "op-register", now),
		dev.deviceID, dev.publicKey(), dev.identity, dev.mls, dev.keyVersion, int32(dev.platform))
	if err != nil {
		return nil, err
	}
	return e.devices.RegisterDevice(callAs(dev.userID), &pbdevice.RegisterDeviceReq{
		DeviceID:              dev.deviceID,
		Platform:              dev.platform,
		IdentityPublicKey:     dev.identity,
		DeviceName:            dev.deviceID + "-name",
		Proof:                 ed25519.Sign(dev.key, input),
		OperationID:           "op-register",
		SigningPublicKey:      dev.publicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: dev.mls,
		KeyVersion:            dev.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              now,
		ExpiresAt:             now + 60_000,
	})
}

func (e *authChainEnv) authorize(authorizer *chainDevice, challenge *pbdevice.DeviceAuthChallenge) (*pbdevice.AuthorizeDeviceResp, error) {
	now := time.Now().UnixMilli()
	input, err := e2eesig.AuthorizeSigningInput(chainHeader(authorizer.userID, "op-authorize", now),
		authorizer.deviceID, challenge.RequestingDeviceID,
		challenge.RequestingSigningPublicKey, challenge.RequestingPublicKey,
		challenge.RequestingMLSSignaturePublicKey, challenge.KeyVersion,
		challenge.ChallengeID, challenge.Nonce, challenge.SessionID, challenge.DirectoryVersion)
	if err != nil {
		return nil, err
	}
	return e.devices.AuthorizeDevice(callAs(authorizer.userID), &pbdevice.AuthorizeDeviceReq{
		Authorization: &pbdevice.DeviceAuthorizationReq{
			ChallengeID:            challenge.ChallengeID,
			AuthorizingDeviceID:    authorizer.deviceID,
			AuthorizationSignature: ed25519.Sign(authorizer.key, input),
			AuthorizedAt:           now,
			Method:                 pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE,
			SignatureAlgorithm:     pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			SignatureInputVersion:  e2eesig.SignatureInputVersion,
			ExpiresAt:              now + 60_000,
		},
		OperationID: "op-authorize",
	})
}

func (e *authChainEnv) revoke(revoker *chainDevice, targetDeviceID string, revokesTrust bool, reason string) (*pbdevice.RevokeDeviceResp, error) {
	now := time.Now().UnixMilli()
	version, err := e.store.DirectoryVersion(context.Background(), revoker.userID)
	if err != nil {
		return nil, err
	}
	input, err := e2eesig.RevokeSigningInput(chainHeader(revoker.userID, "op-revoke", now),
		revoker.deviceID, targetDeviceID, version, revokesTrust, false, reason)
	if err != nil {
		return nil, err
	}
	return e.devices.RevokeDevice(callAs(revoker.userID), &pbdevice.RevokeDeviceReq{
		DeviceID:                 targetDeviceID,
		Reason:                   reason,
		OperationID:              "op-revoke",
		RevocationSignature:      ed25519.Sign(revoker.key, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: version,
		RevokesTrust:             revokesTrust,
		IssuedAt:                 now,
		ExpiresAt:                now + 60_000,
		AuthorizingDeviceID:      revoker.deviceID,
	})
}

// registerFirst makes dev the first device of its account, which the atomic
// first-registration path makes TRUSTED.
func (e *authChainEnv) registerFirst(dev *chainDevice) {
	e.t.Helper()
	resp, err := e.register(dev)
	if err != nil {
		e.t.Fatalf("RegisterDevice for %s: %v", dev.deviceID, err)
	}
	if resp.Device == nil || resp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED {
		e.t.Fatalf("the first device of an account must be TRUSTED: %+v", resp.Device)
	}
}

// registerPending registers a later device and asserts it arrives PENDING with
// a challenge, which is the state a fresh browser starts in.
func (e *authChainEnv) registerPending(dev *chainDevice) *pbdevice.DeviceAuthChallenge {
	e.t.Helper()
	resp, err := e.register(dev)
	if err != nil {
		e.t.Fatalf("RegisterDevice for %s: %v", dev.deviceID, err)
	}
	if resp.Device == nil || resp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_PENDING {
		e.t.Fatalf("a later device must be PENDING: %+v", resp.Device)
	}
	if resp.Challenge == nil || resp.Challenge.ChallengeID == "" {
		e.t.Fatal("a pending device must receive an authorization challenge")
	}
	return resp.Challenge
}

// registerTrusted registers a device and has authorizer approve it, so both are
// trusted devices of the same account.
func (e *authChainEnv) registerTrusted(authorizer *chainDevice, dev *chainDevice) {
	e.t.Helper()
	challenge := e.registerPending(dev)
	resp, err := e.authorize(authorizer, challenge)
	if err != nil {
		e.t.Fatalf("AuthorizeDevice for %s: %v", dev.deviceID, err)
	}
	if resp.Result == nil || !resp.Result.Approved {
		e.t.Fatalf("authorization of %s was not approved: %+v", dev.deviceID, resp.Result)
	}
}

// ---- token helpers ----------------------------------------------------------

func (e *authChainEnv) signedTokenRequest(dev *chainDevice, platformID int32) *pbauth.GetUserTokenReq {
	e.t.Helper()
	now := time.Now().UnixMilli()
	req := &pbauth.GetUserTokenReq{
		UserID:                      dev.userID,
		PlatformID:                  platformID,
		DeviceID:                    dev.deviceID,
		DeviceProofIssuedAt:         now,
		DeviceProofExpiresAt:        now + 60_000,
		DeviceKeyVersion:            dev.keyVersion,
		DeviceSignatureInputVersion: e2eesig.SignatureInputVersion,
		OperationID:                 "op-token",
	}
	input, err := e2eesig.TokenBindingSigningInput(chainHeader(dev.userID, req.OperationID, now),
		dev.deviceID, int64(platformID), dev.keyVersion)
	if err != nil {
		e.t.Fatalf("build token binding input: %v", err)
	}
	req.DeviceProof = ed25519.Sign(dev.key, input)
	return req
}

// getUserTokenRaw returns the handler response and the error unchanged.
func (e *authChainEnv) getUserTokenRaw(req *pbauth.GetUserTokenReq) (*pbauth.GetUserTokenResp, error) {
	return e.authSrv.GetUserToken(e.admin, req)
}

func (e *authChainEnv) getUserToken(dev *chainDevice, platformID int32) string {
	e.t.Helper()
	resp, err := e.getUserTokenRaw(e.signedTokenRequest(dev, platformID))
	if err != nil {
		e.t.Fatalf("GetUserToken for %s was refused with code %d", dev.deviceID, chainErrorCode(err))
	}
	if resp == nil || resp.Token == "" {
		e.t.Fatal("GetUserToken returned no token")
	}
	return resp.Token
}

func (e *authChainEnv) parseToken(token string) (*pbauth.ParseTokenResp, error) {
	return e.authSrv.ParseToken(context.Background(), &pbauth.ParseTokenReq{Token: token})
}

// chainTokenClaims parses a token that is expected to be a valid, unexpired
// JWT. It never reports the token or the wrapped error text.
func (e *authChainEnv) tokenClaims(token string) *authverify.Claims {
	e.t.Helper()
	claims, err := authverify.GetClaimFromToken(token, authverify.Secret(chainSecret))
	if err != nil {
		e.t.Fatalf("token must be a valid JWT, parse failed with code %d", chainErrorCode(err))
	}
	return claims
}

func (e *authChainEnv) signClaims(claims authverify.Claims) string {
	e.t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(chainSecret))
	if err != nil {
		e.t.Fatalf("sign test token: %v", err)
	}
	return signed
}

func (e *authChainEnv) mustParse(token string) *pbauth.ParseTokenResp {
	e.t.Helper()
	resp, err := e.parseToken(token)
	if err != nil {
		e.t.Fatalf("ParseToken refused a token that must be accepted (code %d)", chainErrorCode(err))
	}
	return resp
}

// ---- error assertions -------------------------------------------------------

// chainErrorCode returns the OpenIM error code of a coded error, or -1. It
// deliberately does not format the error text: a token parse error carries the
// token in its detail, and a test log must never contain credential material.
func chainErrorCode(err error) int {
	if err == nil {
		return 0
	}
	if codeErr, ok := errs.Unwrap(err).(errs.CodeError); ok {
		return codeErr.Code()
	}
	return -1
}

func requireChainErrorCode(t *testing.T, err error, wantCode int, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s was accepted, want a refusal with code %d", what, wantCode)
	}
	codeErr, ok := errs.Unwrap(err).(errs.CodeError)
	if !ok {
		t.Fatalf("%s refusal is not a coded error, type %T", what, errs.Unwrap(err))
	}
	if codeErr.Code() != wantCode {
		t.Fatalf("%s refusal code = %d (%s), want %d", what, codeErr.Code(), codeErr.Msg(), wantCode)
	}
}

// ---- tests ------------------------------------------------------------------

// TestParseTokenAcceptsUnexpiredBoundTokenOfTrustedDevice is the reverse
// control for the revocation tests: a device that may act obtains a token, the
// token is bound to that device, and ParseToken reports the binding while the
// token is unexpired. Without this control an always-failing ParseToken would
// satisfy the refusal assertions below.
func TestParseTokenAcceptsUnexpiredBoundTokenOfTrustedDevice(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-a", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)

	token := env.getUserToken(dev, constant.AndroidPlatformID)

	claims := env.tokenClaims(token)
	if !claims.ExpiresAt.Time.After(time.Now()) {
		t.Fatal("the bound token under test must still be unexpired")
	}
	if claims.UserID != chainUserID || claims.PlatformID != int(constant.AndroidPlatformID) {
		t.Fatalf("token claims = (%s, %d), want (%s, %d)", claims.UserID, claims.PlatformID, chainUserID, constant.AndroidPlatformID)
	}

	boundDevice, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID)
	if err != nil || boundDevice != dev.deviceID {
		t.Fatalf("token binding = (%s, %v), want (%s, nil)", boundDevice, err, dev.deviceID)
	}

	resp := env.mustParse(token)
	if resp.UserID != chainUserID || resp.PlatformID != constant.AndroidPlatformID {
		t.Fatalf("ParseToken identity = (%s, %d), want (%s, %d)", resp.UserID, resp.PlatformID, chainUserID, constant.AndroidPlatformID)
	}
	if !resp.DeviceBound || resp.DeviceID != dev.deviceID {
		t.Fatalf("ParseToken binding = (deviceBound=%v, deviceID=%s), want (true, %s)", resp.DeviceBound, resp.DeviceID, dev.deviceID)
	}
	if resp.ExpireTimeSeconds != claims.ExpiresAt.Unix() {
		t.Fatalf("ParseToken expire = %d, want %d", resp.ExpireTimeSeconds, claims.ExpiresAt.Unix())
	}
}

// TestRevokedDeviceCannotReconnectWithUnexpiredToken is the AGENTS.md section
// 35 A2 acceptance test: after a trust revocation the device's token bindings
// are gone, its tokens are kicked through the auth domain, and ParseToken
// refuses the still-unexpired token.
func TestRevokedDeviceCannotReconnectWithUnexpiredToken(t *testing.T) {
	revokedDeviceChain(t, newAuthChainEnv(t, e2eestore.NewMemory()))
}

// revokedDeviceChain is shared by the in-memory and the gated real Mongo run so
// both stores are held to exactly the same acceptance assertions.
func revokedDeviceChain(t *testing.T, env *authChainEnv) {
	t.Helper()
	owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	victim := newChainDevice(chainUserID, "device-victim", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(owner)
	env.registerTrusted(owner, victim)

	ownerToken := env.getUserToken(owner, constant.AndroidPlatformID)
	victimToken := env.getUserToken(victim, constant.AndroidPlatformID)
	victimClaims := env.tokenClaims(victimToken)

	// Reverse control before the revocation: the victim's token works.
	before := env.mustParse(victimToken)
	if !before.DeviceBound || before.DeviceID != victim.deviceID {
		t.Fatalf("pre-revocation ParseToken binding = (deviceBound=%v, deviceID=%s), want (true, %s)", before.DeviceBound, before.DeviceID, victim.deviceID)
	}

	versionBefore, err := env.store.DirectoryVersion(context.Background(), chainUserID)
	if err != nil {
		t.Fatalf("DirectoryVersion: %v", err)
	}
	revokeResp, err := env.revoke(owner, victim.deviceID, true, "lost")
	if err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if revokeResp.Notice == nil || !revokeResp.Notice.RevokesTrust {
		t.Fatalf("revocation notice = %+v, want a trust revocation", revokeResp.Notice)
	}
	if revokeResp.Notice.DirectoryVersion <= versionBefore {
		t.Fatalf("directory version = %d, want > %d", revokeResp.Notice.DirectoryVersion, versionBefore)
	}

	device, err := env.store.GetDevice(context.Background(), chainUserID, victim.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked || !device.TrustState.IsTerminal() || device.TrustState.CanAct() {
		t.Fatalf("revoked device state = %v, want terminal REVOKED", device.TrustState)
	}

	if _, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, victimClaims.ID); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("the token binding of a revoked device must be removed, got %v", err)
	}
	bindings, err := env.store.TokensForDevice(context.Background(), chainUserID, victim.deviceID)
	if err != nil {
		t.Fatalf("TokensForDevice: %v", err)
	}
	if len(bindings) != 0 {
		t.Fatalf("the revoked device still has %d token bindings", len(bindings))
	}

	kicked := env.kicker.snapshot()
	if len(kicked) != 1 || kicked[0] != victimToken {
		t.Fatalf("kicked tokens = %d, want exactly the revoked device token", len(kicked))
	}

	// The token is still cryptographically valid and unexpired after the
	// revocation: only the auth chain can refuse it.
	claimsAfter := env.tokenClaims(victimToken)
	if !claimsAfter.ExpiresAt.Time.After(time.Now()) {
		t.Fatal("the revoked device token must still be unexpired for this test to mean anything")
	}

	// A2: the revoked device must not reconnect with its unexpired token.
	_, err = env.parseToken(victimToken)
	requireChainErrorCode(t, err, servererrs.TokenKickedError, "ParseToken of a revoked device token")

	// The owner's token is untouched by the revocation of another device.
	ownerResp := env.mustParse(ownerToken)
	if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
		t.Fatalf("owner token binding = (deviceBound=%v, deviceID=%s), want (true, %s)", ownerResp.DeviceBound, ownerResp.DeviceID, owner.deviceID)
	}
}

// TestParseTokenRefusesBoundTokenOnceDeviceIsTerminal pins the device-state
// gate of ParseToken independently of the token kick. The token stays in the
// NormalToken state and its binding stays in place, so the only thing that can
// refuse it is the terminal trust state of the device.
func TestParseTokenRefusesBoundTokenOnceDeviceIsTerminal(t *testing.T) {
	cases := []struct {
		name  string
		state e2eestore.TrustState
	}{
		{"revoked", e2eestore.TrustStateRevoked},
		{"expired", e2eestore.TrustStateExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newAuthChainEnv(t, e2eestore.NewMemory())
			owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
			target := newChainDevice(chainUserID, "device-target", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
			env.registerFirst(owner)
			env.registerTrusted(owner, target)

			ownerToken := env.getUserToken(owner, constant.AndroidPlatformID)
			targetToken := env.getUserToken(target, constant.AndroidPlatformID)
			claims := env.tokenClaims(targetToken)
			if before := env.mustParse(targetToken); !before.DeviceBound || before.DeviceID != target.deviceID {
				t.Fatalf("precondition failed: token binding = (deviceBound=%v, deviceID=%s)", before.DeviceBound, before.DeviceID)
			}

			// Move the stored device into the terminal state without touching
			// the token binding or the token state, which is what isolates the
			// device-state gate.
			device, err := env.store.GetDevice(context.Background(), chainUserID, target.deviceID)
			if err != nil {
				t.Fatalf("GetDevice: %v", err)
			}
			device.TrustState = tc.state
			device.TrustVersion++
			device.TrustChangedAt = time.Now().UnixMilli()
			device.TrustReason = "test terminal transition"
			if err := env.store.UpdateDevice(context.Background(), device); err != nil {
				t.Fatalf("UpdateDevice to %v: %v", tc.state, err)
			}

			boundDevice, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID)
			if err != nil || boundDevice != target.deviceID {
				t.Fatalf("precondition failed: the binding must still be present, got (%s, %v)", boundDevice, err)
			}
			if state, ok := env.db.tokenState(chainUserID, int(constant.AndroidPlatformID), targetToken); !ok || state != constant.NormalToken {
				t.Fatalf("precondition failed: token state = (%d, %v), want (NormalToken, true)", state, ok)
			}
			if !claims.ExpiresAt.Time.After(time.Now()) {
				t.Fatal("precondition failed: the token must still be unexpired")
			}

			_, err = env.parseToken(targetToken)
			requireChainErrorCode(t, err, servererrs.NoPermissionError, "ParseToken of a terminal device token")

			ownerResp := env.mustParse(ownerToken)
			if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
				t.Fatalf("another device of the account lost its binding: (deviceBound=%v, deviceID=%s)", ownerResp.DeviceBound, ownerResp.DeviceID)
			}
		})
	}
}

// revocationFailClosedEnv is the shared setup of the fail-closed revocation
// paths: an owner and a second trusted device, each holding an unexpired bound
// token.
func revocationFailClosedEnv(t *testing.T, opts ...func(*e2ee.Config)) (*authChainEnv, *chainDevice, *chainDevice, string, string) {
	t.Helper()
	env := newAuthChainEnv(t, e2eestore.NewMemory(), opts...)
	owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	victim := newChainDevice(chainUserID, "device-victim", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(owner)
	env.registerTrusted(owner, victim)
	ownerToken := env.getUserToken(owner, constant.AndroidPlatformID)
	victimToken := env.getUserToken(victim, constant.AndroidPlatformID)
	if before := env.mustParse(victimToken); !before.DeviceBound || before.DeviceID != victim.deviceID {
		t.Fatalf("precondition failed: token binding = (deviceBound=%v, deviceID=%s)", before.DeviceBound, before.DeviceID)
	}
	return env, owner, victim, ownerToken, victimToken
}

// requireKeptRevokedBinding asserts the fail-safe state after a revocation
// whose tokens were not kicked: the device is terminal, its token binding is
// kept so ParseToken resolves the token to the device, the auth token map
// still holds the token as NormalToken, and ParseToken refuses it through the
// device state instead of treating it as an unbound legacy token.
func requireKeptRevokedBinding(t *testing.T, env *authChainEnv, victim *chainDevice, victimToken string) {
	t.Helper()
	device, err := env.store.GetDevice(context.Background(), chainUserID, victim.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked || !device.TrustState.IsTerminal() {
		t.Fatalf("device state = %v, want terminal REVOKED", device.TrustState)
	}
	bindings, err := env.store.TokensForDevice(context.Background(), chainUserID, victim.deviceID)
	if err != nil {
		t.Fatalf("TokensForDevice: %v", err)
	}
	if len(bindings) != 1 || bindings[0].Token != victimToken {
		t.Fatalf("token bindings = %d, want the single kept binding of the revoked device", len(bindings))
	}
	claims := env.tokenClaims(victimToken)
	if !claims.ExpiresAt.Time.After(time.Now()) {
		t.Fatal("precondition failed: the token must still be unexpired")
	}
	if bound, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID); err != nil || bound != victim.deviceID {
		t.Fatalf("the kept binding must still resolve the token to the device, got (%s, %v)", bound, err)
	}
	if state, ok := env.db.tokenState(chainUserID, int(constant.AndroidPlatformID), victimToken); !ok || state != constant.NormalToken {
		t.Fatalf("auth token map state = (%d, %v), want (NormalToken, true)", state, ok)
	}
	_, err = env.parseToken(victimToken)
	requireChainErrorCode(t, err, servererrs.NoPermissionError, "ParseToken of a revoked device token that was not kicked")
}

// TestRevokedDeviceTokenIsRejectedWithoutTokenKicker pins the fail-closed
// ordering of RevokeDevice when no token kicker is wired (the auth connection
// was unavailable at startup): the binding is kept, so the unexpired token is
// refused through the revoked device state instead of being accepted as an
// unbound legacy token.
func TestRevokedDeviceTokenIsRejectedWithoutTokenKicker(t *testing.T) {
	env, owner, victim, ownerToken, victimToken := revocationFailClosedEnv(t, func(cfg *e2ee.Config) {
		cfg.TokenKicker = nil
	})
	if _, err := env.revoke(owner, victim.deviceID, true, "lost"); err != nil {
		t.Fatalf("RevokeDevice without a token kicker must still apply the revocation (code %d)", chainErrorCode(err))
	}
	requireKeptRevokedBinding(t, env, victim, victimToken)

	// Another device of the account is not affected.
	ownerResp := env.mustParse(ownerToken)
	if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
		t.Fatalf("owner token binding = (deviceBound=%v, deviceID=%s), want (true, %s)", ownerResp.DeviceBound, ownerResp.DeviceID, owner.deviceID)
	}
}

// TestRevokedDeviceTokenIsRejectedWhenTokenKickFails pins the same fail-closed
// state when the kicker is wired but the auth domain rejects the kick: the
// failure is reported, the binding is kept, and the unexpired token is still
// refused by ParseToken.
func TestRevokedDeviceTokenIsRejectedWhenTokenKickFails(t *testing.T) {
	kicker := &failingKicker{}
	env, owner, victim, ownerToken, victimToken := revocationFailClosedEnv(t, func(cfg *e2ee.Config) {
		cfg.TokenKicker = kicker
	})
	if _, err := env.revoke(owner, victim.deviceID, true, "lost"); err == nil {
		t.Fatal("a failed token kick must be reported to the caller")
	}
	if got := kicker.callCount(); got != 1 {
		t.Fatalf("kick calls = %d, want 1", got)
	}
	requireKeptRevokedBinding(t, env, victim, victimToken)

	ownerResp := env.mustParse(ownerToken)
	if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
		t.Fatalf("owner token binding = (deviceBound=%v, deviceID=%s), want (true, %s)", ownerResp.DeviceBound, ownerResp.DeviceID, owner.deviceID)
	}
}

// TestRetriedRevocationOfTerminalDeviceStillRejectsToken pins the retry path:
// after a failed kick the device is already terminal, so a retried
// RevokeDevice skips the terminal target and never kicks again. The kept
// binding keeps the unexpired token refused by ParseToken instead of leaving
// it usable.
func TestRetriedRevocationOfTerminalDeviceStillRejectsToken(t *testing.T) {
	kicker := &failingKicker{}
	env, owner, victim, ownerToken, victimToken := revocationFailClosedEnv(t, func(cfg *e2ee.Config) {
		cfg.TokenKicker = kicker
	})
	if _, err := env.revoke(owner, victim.deviceID, true, "lost"); err == nil {
		t.Fatal("a failed token kick must be reported to the caller")
	}

	// Retry: the revoked state was already persisted, so the target is
	// terminal and skipped; the call succeeds now.
	retryResp, err := env.revoke(owner, victim.deviceID, true, "lost")
	if err != nil {
		t.Fatalf("the retry of an already revoked device must not fail (code %d)", chainErrorCode(err))
	}
	if retryResp.Notice == nil || !retryResp.Notice.RevokesTrust {
		t.Fatalf("retry notice = %+v, want a trust revocation notice", retryResp.Notice)
	}
	if got := kicker.callCount(); got != 1 {
		t.Fatalf("a terminal device must be skipped on retry; kick calls = %d, want 1", got)
	}
	requireKeptRevokedBinding(t, env, victim, victimToken)

	ownerResp := env.mustParse(ownerToken)
	if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
		t.Fatalf("owner token binding = (deviceBound=%v, deviceID=%s), want (true, %s)", ownerResp.DeviceBound, ownerResp.DeviceID, owner.deviceID)
	}
}

// TestParseTokenRefusesKickedTokenOfTrustedDevice pins that kicking is enforced
// by the auth token map itself, independently of the device trust state.
func TestParseTokenRefusesKickedTokenOfTrustedDevice(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-a", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)
	token := env.getUserToken(dev, constant.AndroidPlatformID)
	env.mustParse(token)

	if _, err := env.authSrv.KickTokens(context.Background(), &pbauth.KickTokensReq{Tokens: []string{token}}); err != nil {
		t.Fatalf("KickTokens: %v", err)
	}
	if state, ok := env.db.tokenState(chainUserID, int(constant.AndroidPlatformID), token); !ok || state != constant.KickedToken {
		t.Fatalf("token state after KickTokens = (%d, %v), want (KickedToken, true)", state, ok)
	}
	_, err := env.parseToken(token)
	requireChainErrorCode(t, err, servererrs.TokenKickedError, "ParseToken of a kicked token")
}

// TestGetUserTokenRequiresValidDeviceProof covers the issuing gate: a
// device-bound token is granted only when the caller proves possession of the
// stored device signing key of a device that may act.
func TestGetUserTokenRequiresValidDeviceProof(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	trusted := newChainDevice(chainUserID, "device-trusted", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(trusted)
	pending := newChainDevice(chainUserID, "device-pending", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerPending(pending)
	revoked := newChainDevice(chainUserID, "device-revoked", 3, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerTrusted(trusted, revoked)
	revokedDevice, err := env.store.GetDevice(context.Background(), chainUserID, revoked.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	revokedDevice.TrustState = e2eestore.TrustStateRevoked
	revokedDevice.TrustVersion++
	if err := env.store.UpdateDevice(context.Background(), revokedDevice); err != nil {
		t.Fatalf("UpdateDevice to REVOKED: %v", err)
	}

	t.Run("valid proof issues a bound token", func(t *testing.T) {
		before := env.db.countTokens(chainUserID, int(constant.AndroidPlatformID))
		token := env.getUserToken(trusted, constant.AndroidPlatformID)
		if env.db.countTokens(chainUserID, int(constant.AndroidPlatformID)) != before+1 {
			t.Fatal("a successful token request must create exactly one token")
		}
		claims := env.tokenClaims(token)
		bound, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID)
		if err != nil || bound != trusted.deviceID {
			t.Fatalf("token binding = (%s, %v), want (%s, nil)", bound, err, trusted.deviceID)
		}
		resp := env.mustParse(token)
		if !resp.DeviceBound || resp.DeviceID != trusted.deviceID {
			t.Fatalf("ParseToken binding = (deviceBound=%v, deviceID=%s), want (true, %s)", resp.DeviceBound, resp.DeviceID, trusted.deviceID)
		}
	})

	cases := []struct {
		name     string
		build    func() *pbauth.GetUserTokenReq
		wantCode int
	}{
		{
			name: "missing proof",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				req.DeviceProof = nil
				return req
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "proof by another key",
			build: func() *pbauth.GetUserTokenReq {
				impostor := newChainDevice(chainUserID, trusted.deviceID, 9, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
				return env.signedTokenRequest(impostor, constant.AndroidPlatformID)
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "proof for another operation",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				req.OperationID = "op-other"
				return req
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "proof outside its validity window",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				issued := time.Now().UnixMilli() - 120_000
				input, err := e2eesig.TokenBindingSigningInput(e2eesig.Header{
					TenantID: chainTenant, UserID: chainUserID, OperationID: req.OperationID,
					IssuedAt: issued, ExpiresAt: issued + 60_000,
				}, trusted.deviceID, int64(constant.AndroidPlatformID), trusted.keyVersion)
				if err != nil {
					t.Fatalf("build expired token binding input: %v", err)
				}
				req.DeviceProofIssuedAt = issued
				req.DeviceProofExpiresAt = issued + 60_000
				req.DeviceProof = ed25519.Sign(trusted.key, input)
				return req
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "key version mismatch",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				req.DeviceKeyVersion = trusted.keyVersion + 1
				return req
			},
			wantCode: servererrs.ArgsError,
		},
		{
			name: "unsupported signature input version",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				req.DeviceSignatureInputVersion = "openim.device.sig.v0"
				return req
			},
			wantCode: servererrs.ArgsError,
		},
		{
			name: "unknown device",
			build: func() *pbauth.GetUserTokenReq {
				req := env.signedTokenRequest(trusted, constant.AndroidPlatformID)
				req.DeviceID = "device-unknown"
				return req
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "pending device",
			build: func() *pbauth.GetUserTokenReq {
				return env.signedTokenRequest(pending, constant.AndroidPlatformID)
			},
			wantCode: servererrs.NoPermissionError,
		},
		{
			name: "revoked device",
			build: func() *pbauth.GetUserTokenReq {
				return env.signedTokenRequest(revoked, constant.AndroidPlatformID)
			},
			wantCode: servererrs.NoPermissionError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tokensBefore := env.db.countTokens(chainUserID, int(constant.AndroidPlatformID))
			trustedBindingsBefore, err := env.store.TokensForDevice(context.Background(), chainUserID, trusted.deviceID)
			if err != nil {
				t.Fatalf("TokensForDevice: %v", err)
			}

			resp, err := env.getUserTokenRaw(tc.build())
			requireChainErrorCode(t, err, tc.wantCode, "GetUserToken")
			if resp != nil || (err == nil) {
				t.Fatal("a refused token request must not return a token")
			}
			if got := env.db.countTokens(chainUserID, int(constant.AndroidPlatformID)); got != tokensBefore {
				t.Fatalf("a refused token request created a token: %d -> %d", tokensBefore, got)
			}
			trustedBindingsAfter, err := env.store.TokensForDevice(context.Background(), chainUserID, trusted.deviceID)
			if err != nil {
				t.Fatalf("TokensForDevice: %v", err)
			}
			if len(trustedBindingsAfter) != len(trustedBindingsBefore) {
				t.Fatalf("a refused token request created a binding: %d -> %d", len(trustedBindingsBefore), len(trustedBindingsAfter))
			}
		})
	}
}

// TestRevocationTakesEffectWhileOtherDevicesAreOffline is the AGENTS.md section
// 35 A4 acceptance test: a third trusted device that never participates in the
// revocation neither blocks it nor loses its own binding.
func TestRevocationTakesEffectWhileOtherDevicesAreOffline(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	target := newChainDevice(chainUserID, "device-target", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	offline := newChainDevice(chainUserID, "device-offline", 3, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(owner)
	env.registerTrusted(owner, target)
	env.registerTrusted(owner, offline)

	ownerToken := env.getUserToken(owner, constant.AndroidPlatformID)
	targetToken := env.getUserToken(target, constant.AndroidPlatformID)
	offlineToken := env.getUserToken(offline, constant.AndroidPlatformID)
	offlineClaims := env.tokenClaims(offlineToken)

	// The offline device is only bound; it takes no part in the revocation.
	versionBefore, err := env.store.DirectoryVersion(context.Background(), chainUserID)
	if err != nil {
		t.Fatalf("DirectoryVersion: %v", err)
	}
	revokeResp, err := env.revoke(owner, target.deviceID, true, "lost")
	if err != nil {
		t.Fatalf("RevokeDevice must not depend on the other devices being online: %v", err)
	}
	if revokeResp.Notice == nil || revokeResp.Notice.DirectoryVersion <= versionBefore {
		t.Fatalf("revocation notice = %+v, want an advanced directory version", revokeResp.Notice)
	}

	targetDevice, err := env.store.GetDevice(context.Background(), chainUserID, target.deviceID)
	if err != nil {
		t.Fatalf("GetDevice target: %v", err)
	}
	if targetDevice.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("target state = %v, want REVOKED", targetDevice.TrustState)
	}
	offlineDevice, err := env.store.GetDevice(context.Background(), chainUserID, offline.deviceID)
	if err != nil {
		t.Fatalf("GetDevice offline: %v", err)
	}
	if offlineDevice.TrustState != e2eestore.TrustStateTrusted {
		t.Fatalf("the offline device state changed to %v, want TRUSTED", offlineDevice.TrustState)
	}

	// The revocation is effective immediately for the target and for nobody else.
	_, err = env.parseToken(targetToken)
	requireChainErrorCode(t, err, servererrs.TokenKickedError, "ParseToken of the revoked device token")

	ownerResp := env.mustParse(ownerToken)
	if !ownerResp.DeviceBound || ownerResp.DeviceID != owner.deviceID {
		t.Fatalf("owner token binding = (deviceBound=%v, deviceID=%s)", ownerResp.DeviceBound, ownerResp.DeviceID)
	}
	offlineResp := env.mustParse(offlineToken)
	if !offlineResp.DeviceBound || offlineResp.DeviceID != offline.deviceID {
		t.Fatalf("offline device token binding = (deviceBound=%v, deviceID=%s), want (true, %s)", offlineResp.DeviceBound, offlineResp.DeviceID, offline.deviceID)
	}
	boundOffline, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, offlineClaims.ID)
	if err != nil || boundOffline != offline.deviceID {
		t.Fatalf("offline device binding = (%s, %v), want (%s, nil)", boundOffline, err, offline.deviceID)
	}
	offlineBindings, err := env.store.TokensForDevice(context.Background(), chainUserID, offline.deviceID)
	if err != nil {
		t.Fatalf("TokensForDevice offline: %v", err)
	}
	if len(offlineBindings) != 1 {
		t.Fatalf("offline device bindings = %d, want 1", len(offlineBindings))
	}
	if kicked := env.kicker.snapshot(); len(kicked) != 1 || kicked[0] != targetToken {
		t.Fatalf("kicked tokens = %d, want exactly the revoked device token", len(kicked))
	}
}

// TestClearedBrowserMustReauthorizeBeforeObtainingBoundToken is the server-side
// part of the AGENTS.md section 35 A3 acceptance item. After the browser
// storage is cleared the client no longer holds the registered device signing
// key, so it cannot obtain a device-bound token for the old device, cannot
// attach the old token to a new device, and cannot obtain a token for a newly
// registered device until a trusted device authorizes it.
func TestClearedBrowserMustReauthorizeBeforeObtainingBoundToken(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	owner := newChainDevice(chainUserID, "device-owner", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	web := newChainDevice(chainUserID, "device-web", 2, pbdevice.DevicePlatform_DEVICE_PLATFORM_WEB, constant.WebPlatformID)
	env.registerFirst(owner)
	env.registerTrusted(owner, web)
	webToken := env.getUserToken(web, constant.WebPlatformID)
	webClaims := env.tokenClaims(webToken)

	// A new browser: a fresh device identity with its own signing key.
	fresh := newChainDevice(chainUserID, "device-web-rebound", 3, pbdevice.DevicePlatform_DEVICE_PLATFORM_WEB, constant.WebPlatformID)

	// 1. The cleared client cannot prove possession of the old device key.
	noProof := env.signedTokenRequest(web, constant.WebPlatformID)
	noProof.DeviceProof = nil
	if resp, err := env.getUserTokenRaw(noProof); err == nil || resp != nil {
		t.Fatal("a token request for the old device without a proof must be refused")
	} else {
		requireChainErrorCode(t, err, servererrs.NoPermissionError, "GetUserToken without proof")
	}

	foreignKey := newChainDevice(chainUserID, web.deviceID, 7, pbdevice.DevicePlatform_DEVICE_PLATFORM_WEB, constant.WebPlatformID)
	if resp, err := env.getUserTokenRaw(env.signedTokenRequest(foreignKey, constant.WebPlatformID)); err == nil || resp != nil {
		t.Fatal("a token request for the old device signed by a new key must be refused")
	} else {
		requireChainErrorCode(t, err, servererrs.NoPermissionError, "GetUserToken signed by a foreign key")
	}

	// 2. A freshly registered browser is PENDING and cannot obtain a token yet.
	challenge := env.registerPending(fresh)
	before := env.db.countTokens(chainUserID, int(constant.WebPlatformID))
	if resp, err := env.getUserTokenRaw(env.signedTokenRequest(fresh, constant.WebPlatformID)); err == nil || resp != nil {
		t.Fatal("a pending device must not obtain a token before it is authorized")
	} else {
		requireChainErrorCode(t, err, servererrs.NoPermissionError, "GetUserToken for a pending device")
	}
	if got := env.db.countTokens(chainUserID, int(constant.WebPlatformID)); got != before {
		t.Fatalf("a refused pending token request created a token: %d -> %d", before, got)
	}
	freshBindings, err := env.store.TokensForDevice(context.Background(), chainUserID, fresh.deviceID)
	if err != nil {
		t.Fatalf("TokensForDevice: %v", err)
	}
	if len(freshBindings) != 0 {
		t.Fatalf("a pending device acquired %d token bindings", len(freshBindings))
	}

	// 3. The old token cannot be moved to the new device, and it still reports
	// the device it was issued to.
	if err := env.store.BindToken(context.Background(), &e2eestore.TokenBinding{
		UserID:     chainUserID,
		PlatformID: constant.WebPlatformID,
		TokenID:    webClaims.ID,
		Token:      webToken,
		DeviceID:   fresh.deviceID,
		BoundAt:    time.Now().UnixMilli(),
	}); !errors.Is(err, e2eestore.ErrConflict) {
		t.Fatalf("re-binding an existing token to another device = %v, want ErrConflict", err)
	}
	stillBound, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.WebPlatformID, webClaims.ID)
	if err != nil || stillBound != web.deviceID {
		t.Fatalf("the old token binding moved to (%s, %v), want (%s, nil)", stillBound, err, web.deviceID)
	}
	oldResp := env.mustParse(webToken)
	if !oldResp.DeviceBound || oldResp.DeviceID != web.deviceID {
		t.Fatalf("old token reports (deviceBound=%v, deviceID=%s), want (true, %s)", oldResp.DeviceBound, oldResp.DeviceID, web.deviceID)
	}

	// 4. Only after a trusted device authorizes the new browser can it obtain a
	// bound token, and that token reports the new device.
	authResp, err := env.authorize(owner, challenge)
	if err != nil {
		t.Fatalf("AuthorizeDevice for the new browser: %v", err)
	}
	if authResp.Result == nil || !authResp.Result.Approved {
		t.Fatalf("authorization of the new browser was not approved: %+v", authResp.Result)
	}
	reboundToken := env.getUserToken(fresh, constant.WebPlatformID)
	reboundClaims := env.tokenClaims(reboundToken)
	bound, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.WebPlatformID, reboundClaims.ID)
	if err != nil || bound != fresh.deviceID {
		t.Fatalf("new token binding = (%s, %v), want (%s, nil)", bound, err, fresh.deviceID)
	}
	reboundResp := env.mustParse(reboundToken)
	if !reboundResp.DeviceBound || reboundResp.DeviceID != fresh.deviceID {
		t.Fatalf("new token reports (deviceBound=%v, deviceID=%s), want (true, %s)", reboundResp.DeviceBound, reboundResp.DeviceID, fresh.deviceID)
	}
}

// TestUnboundTokenIsReportedAsNotDeviceBound pins the contract of a token that
// was issued without a device (the legacy path): ParseToken succeeds but marks
// it deviceBound=false and reports no device, which is what a client must use
// to refuse entering an encrypted session. The server does not silently
// rewrite such a token into a bound one.
func TestUnboundTokenIsReportedAsNotDeviceBound(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-legacy", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)

	resp, err := env.getUserTokenRaw(&pbauth.GetUserTokenReq{
		UserID:     chainUserID,
		PlatformID: constant.AndroidPlatformID,
	})
	if err != nil {
		t.Fatalf("GetUserToken without a device was refused with code %d", chainErrorCode(err))
	}
	if resp.Token == "" {
		t.Fatal("the legacy token request returned no token")
	}
	claims := env.tokenClaims(resp.Token)
	if _, err := env.store.DeviceForToken(context.Background(), chainUserID, constant.AndroidPlatformID, claims.ID); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("an unbound token must not have a device binding, got %v", err)
	}
	parsed := env.mustParse(resp.Token)
	if parsed.DeviceBound {
		t.Fatal("an unbound token must be reported with deviceBound=false")
	}
	if parsed.DeviceID != "" {
		t.Fatalf("an unbound token reported deviceID=%s, want empty", parsed.DeviceID)
	}
	if parsed.UserID != chainUserID || parsed.PlatformID != constant.AndroidPlatformID {
		t.Fatalf("ParseToken identity = (%s, %d)", parsed.UserID, parsed.PlatformID)
	}
}

// TestParseTokenRefusesInvalidTokens is the fail-closed matrix: an expired,
// malformed, wrongly signed, kicked or unknown token is always refused with a
// token error, never accepted.
func TestParseTokenRefusesInvalidTokens(t *testing.T) {
	env := newAuthChainEnv(t, e2eestore.NewMemory())
	dev := newChainDevice(chainUserID, "device-a", 1, pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID, constant.AndroidPlatformID)
	env.registerFirst(dev)
	liveToken := env.getUserToken(dev, constant.AndroidPlatformID)
	env.mustParse(liveToken)

	t.Run("expired token", func(t *testing.T) {
		expired := env.signClaims(authverify.BuildClaims(chainUserID, int(constant.AndroidPlatformID), -1))
		_, err := env.parseToken(expired)
		requireChainErrorCode(t, err, servererrs.TokenExpiredError, "ParseToken of an expired token")
	})

	t.Run("malformed token", func(t *testing.T) {
		_, err := env.parseToken("not-a-jwt")
		requireChainErrorCode(t, err, servererrs.TokenMalformedError, "ParseToken of a malformed token")
	})

	t.Run("token signed with another secret", func(t *testing.T) {
		claims := authverify.BuildClaims(chainUserID, int(constant.AndroidPlatformID), 1)
		foreign, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("another-secret"))
		if err != nil {
			t.Fatalf("sign test token: %v", err)
		}
		_, parseErr := env.parseToken(foreign)
		requireChainErrorCode(t, parseErr, servererrs.TokenUnknownError, "ParseToken of a token signed with another secret")
	})

	t.Run("validly signed token that was never issued", func(t *testing.T) {
		unissued := env.signClaims(authverify.BuildClaims(chainUserID, int(constant.AndroidPlatformID), 1))
		_, err := env.parseToken(unissued)
		requireChainErrorCode(t, err, servererrs.TokenNotExistError, "ParseToken of an unissued token")
	})

	t.Run("kicked token", func(t *testing.T) {
		token := env.getUserToken(dev, constant.AndroidPlatformID)
		env.mustParse(token)
		if _, err := env.authSrv.KickTokens(context.Background(), &pbauth.KickTokensReq{Tokens: []string{token}}); err != nil {
			t.Fatalf("KickTokens: %v", err)
		}
		_, err := env.parseToken(token)
		requireChainErrorCode(t, err, servererrs.TokenKickedError, "ParseToken of a kicked token")
	})
}

// ---- gated real Mongo run ---------------------------------------------------

const (
	authMongoURIVar       = "E2EESTORE_MONGO_URI"
	authMongoDatabaseBase = "openim_auth_it"
)

var authMongoDatabaseSequence int64

// authMongoDatabase returns a database owned by exactly one test invocation, so
// a concurrent run can never drop a database another run is asserting on. Only
// this database is ever dropped.
func authMongoDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(authMongoURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo auth chain run", authMongoURIVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect to the test Mongo: %v", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping the test Mongo: %v", err)
	}
	name := authMongoDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&authMongoDatabaseSequence, 1), 10)
	db := client.Database(name)
	t.Logf("auth chain Mongo test database: %s", name)
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dropCancel()
		if err := db.Drop(dropCtx); err != nil {
			t.Errorf("dropping the test database %q failed: %v", name, err)
		}
		names, listErr := client.ListDatabaseNames(dropCtx, bson.D{{Key: "name", Value: name}})
		if listErr != nil {
			t.Errorf("listing databases after drop failed: %v", listErr)
		} else if len(names) != 0 {
			t.Errorf("the test database %q still exists after drop", name)
		}
		_ = client.Disconnect(context.Background())
	})
	return db
}

// TestRevocationChainWithRealMongoStore runs the A2 revocation chain against
// the production Mongo implementation of e2eestore. It is gated on
// E2EESTORE_MONGO_URI; without it the test is skipped, never reported as passed.
func TestRevocationChainWithRealMongoStore(t *testing.T) {
	db := authMongoDatabase(t)
	store, err := e2eestore.NewMongo(db)
	if err != nil {
		t.Fatalf("NewMongo: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("closing the Mongo store failed: %v", err)
		}
	})
	revokedDeviceChain(t, newAuthChainEnv(t, store))
}

// TestMain raises the process log level to Error for the duration of the test
// binary. Production auth code logs the token map at debug level
// (rpccache.AuthLocalCache.GetExistingToken), and a test log must never carry
// credential material. Nothing about the code under test changes: only how
// loudly it reports.
func TestMain(m *testing.M) {
	if err := log.SetTemporaryLevel(log.LevelError, time.Hour); err != nil {
		fmt.Fprintln(os.Stderr, "raise test log level:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}
