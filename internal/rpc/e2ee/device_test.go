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

package e2ee

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/mcontext"
	"google.golang.org/protobuf/proto"
)

const testNow = int64(1700000000000)

type fakeKicker struct {
	mu     sync.Mutex
	tokens []string
}

func (f *fakeKicker) KickTokens(ctx context.Context, tokens []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens = append(f.tokens, tokens...)
	return nil
}

func (f *fakeKicker) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tokens...)
}

type testDevice struct {
	userID     string
	deviceID   string
	signingKey ed25519.PrivateKey
	identity   []byte
	mls        []byte
	keyVersion int64
}

func newTestDevice(t *testing.T, userID, deviceID string, seed byte) *testDevice {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed + byte(i)
	}
	key := ed25519.NewKeyFromSeed(s)
	return &testDevice{
		userID:     userID,
		deviceID:   deviceID,
		signingKey: key,
		identity:   bytesOf(0x20+seed, 32),
		mls:        bytesOf(0x40+seed, 32),
		keyVersion: 1,
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func (d *testDevice) signingPublicKey() []byte {
	return d.signingKey.Public().(ed25519.PublicKey)
}

type testEnv struct {
	server *deviceServer
	store  e2eestore.Store
	kicker *fakeKicker
	push   *fakePushInvalidator
	now    int64
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWithStore(t, e2eestore.NewMemory())
}

// newTestEnvWithStore builds the device service over an injected store, so the
// same acceptance flow can run against the in-memory store and against the
// real Mongo one.
func newTestEnvWithStore(t *testing.T, store e2eestore.Store) *testEnv {
	t.Helper()
	kicker := &fakeKicker{}
	push := &fakePushInvalidator{}
	env := &testEnv{store: store, kicker: kicker, push: push, now: testNow}
	dirSeed := make([]byte, ed25519.SeedSize)
	for i := range dirSeed {
		dirSeed[i] = byte(200 + i)
	}
	env.server = &deviceServer{
		config: &Config{
			RpcConfig: config.E2EE{
				Enabled:               true,
				MaxDevices:            0,
				ChallengeTTLMs:        60000,
				IdleExpiryMs:          0,
				TemporaryGuestAllowed: false,
				SupportedCipherSuites: []string{testSuite},
			},
			Share:           config.Share{TenantID: "tenant-1"},
			Store:           store,
			TokenKicker:     kicker,
			PushInvalidator: push,
			Now:             func() int64 { return env.now },
		},
		store:    store,
		now:      func() int64 { return env.now },
		kick:     kicker,
		push:     push,
		dirKey:   ed25519.NewKeyFromSeed(dirSeed),
		dirKeyID: "dir-test",
	}
	return env
}

func ctxFor(userID string) context.Context {
	return mcontext.WithOpUserIDContext(context.Background(), userID)
}

func (e *testEnv) header(userID, operationID string) e2eesig.Header {
	return e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      userID,
		OperationID: operationID,
		IssuedAt:    e.now,
		ExpiresAt:   e.now + 60000,
	}
}

func (e *testEnv) register(t *testing.T, d *testDevice, operationID string) *pbdevice.RegisterDeviceResp {
	t.Helper()
	input, err := e2eesig.RegisterSigningInput(e.header(d.userID, operationID),
		d.deviceID, d.signingPublicKey(), d.identity, d.mls, d.keyVersion,
		int32(pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID))
	if err != nil {
		t.Fatalf("build registration input: %v", err)
	}
	resp, err := e.server.RegisterDevice(ctxFor(d.userID), &pbdevice.RegisterDeviceReq{
		DeviceID:              d.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     d.identity,
		DeviceName:            d.deviceID + "-name",
		Proof:                 ed25519.Sign(d.signingKey, input),
		OperationID:           operationID,
		SigningPublicKey:      d.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: d.mls,
		KeyVersion:            d.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              e.now,
		ExpiresAt:             e.now + 60000,
	})
	if err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	return resp
}

func (e *testEnv) authorize(t *testing.T, authorizer *testDevice, challenge *pbdevice.DeviceAuthChallenge, operationID string) (*pbdevice.AuthorizeDeviceResp, error) {
	t.Helper()
	input, err := e2eesig.AuthorizeSigningInput(e.header(authorizer.userID, operationID),
		authorizer.deviceID, challenge.RequestingDeviceID,
		challenge.RequestingSigningPublicKey, challenge.RequestingPublicKey,
		challenge.RequestingMLSSignaturePublicKey, challenge.KeyVersion,
		challenge.ChallengeID, challenge.Nonce, challenge.SessionID, challenge.DirectoryVersion)
	if err != nil {
		t.Fatalf("build authorization input: %v", err)
	}
	return e.server.AuthorizeDevice(ctxFor(authorizer.userID), &pbdevice.AuthorizeDeviceReq{
		Authorization: &pbdevice.DeviceAuthorizationReq{
			ChallengeID:            challenge.ChallengeID,
			AuthorizingDeviceID:    authorizer.deviceID,
			AuthorizationSignature: ed25519.Sign(authorizer.signingKey, input),
			AuthorizedAt:           e.now,
			Method:                 pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE,
			SignatureAlgorithm:     pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
			SignatureInputVersion:  e2eesig.SignatureInputVersion,
			ExpiresAt:              e.now + 60000,
		},
		OperationID: operationID,
	})
}

func (e *testEnv) revoke(t *testing.T, revoker *testDevice, targetDeviceID, reason string, revokesTrust bool, operationID string) (*pbdevice.RevokeDeviceResp, error) {
	t.Helper()
	version, err := e.store.DirectoryVersion(context.Background(), revoker.userID)
	if err != nil {
		t.Fatalf("directory version: %v", err)
	}
	input, err := e2eesig.RevokeSigningInput(e.header(revoker.userID, operationID),
		revoker.deviceID, targetDeviceID, version, revokesTrust, false, reason)
	if err != nil {
		t.Fatalf("build revocation input: %v", err)
	}
	return e.server.RevokeDevice(ctxFor(revoker.userID), &pbdevice.RevokeDeviceReq{
		DeviceID:                 targetDeviceID,
		Reason:                   reason,
		OperationID:              operationID,
		RevocationSignature:      ed25519.Sign(revoker.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: version,
		RevokesTrust:             revokesTrust,
		IssuedAt:                 e.now,
		ExpiresAt:                e.now + 60000,
		AuthorizingDeviceID:      revoker.deviceID,
	})
}

// ---- first registration and authorization ----

func TestFirstDeviceIsTrustedAndLaterDevicesArePending(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)

	resp := env.register(t, first, "op-1")
	if resp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED {
		t.Fatalf("the first device must be trusted, got %v", resp.Device.TrustState)
	}
	if resp.Challenge != nil {
		t.Fatal("the first device needs no authorization challenge")
	}

	resp2 := env.register(t, second, "op-2")
	if resp2.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_PENDING {
		t.Fatalf("a later device must be pending, got %v", resp2.Device.TrustState)
	}
	if resp2.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}
	if resp2.Challenge.SessionID == "" || len(resp2.Challenge.Nonce) == 0 {
		t.Fatal("the challenge must carry a server generated session and nonce")
	}
}

func TestRegistrationRejectsInvalidProof(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)

	input, err := e2eesig.RegisterSigningInput(env.header(d.userID, "op-1"),
		d.deviceID, d.signingPublicKey(), d.identity, d.mls, d.keyVersion, 1)
	if err != nil {
		t.Fatalf("build input: %v", err)
	}
	proof := ed25519.Sign(d.signingKey, input)
	proof[0] ^= 0x01

	_, err = env.server.RegisterDevice(ctxFor(d.userID), &pbdevice.RegisterDeviceReq{
		DeviceID:              d.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     d.identity,
		Proof:                 proof,
		OperationID:           "op-1",
		SigningPublicKey:      d.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: d.mls,
		KeyVersion:            d.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              env.now,
		ExpiresAt:             env.now + 60000,
	})
	if err == nil {
		t.Fatal("a tampered registration proof must be refused")
	}
}

func TestRegistrationRejectsUnknownAlgorithmAndVersion(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)

	base := &pbdevice.RegisterDeviceReq{
		DeviceID:              d.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     d.identity,
		Proof:                 make([]byte, ed25519.SignatureSize),
		OperationID:           "op-1",
		SigningPublicKey:      d.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: d.mls,
		KeyVersion:            d.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              env.now,
		ExpiresAt:             env.now + 60000,
	}

	// Protobuf messages must never be copied by value: the generated struct
	// embeds a mutex, so `*base` would copy a lock (go vet: copylocks).
	unknownAlgorithm := proto.Clone(base).(*pbdevice.RegisterDeviceReq)
	unknownAlgorithm.SignatureAlgorithm = pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	if _, err := env.server.RegisterDevice(ctxFor(d.userID), unknownAlgorithm); err == nil {
		t.Fatal("an unspecified signature algorithm must be refused")
	}

	unknownVersion := proto.Clone(base).(*pbdevice.RegisterDeviceReq)
	unknownVersion.SignatureInputVersion = "openim.device.sig.v0"
	if _, err := env.server.RegisterDevice(ctxFor(d.userID), unknownVersion); err == nil {
		t.Fatal("an unknown signature input version must be refused")
	}
}

func TestAuthorizeConsumesChallengeOnce(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")

	resp, err := env.authorize(t, first, pending.Challenge, "op-3")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if !resp.Result.Approved {
		t.Fatalf("the first authorization must be approved: %+v", resp.Result)
	}

	// Replaying the same challenge must not authorize anything again.
	replay, err := env.authorize(t, first, pending.Challenge, "op-4")
	if err != nil {
		t.Fatalf("replay call: %v", err)
	}
	if replay.Result.Approved {
		t.Fatal("a replayed challenge must never authorize a device")
	}
	if replay.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED {
		t.Fatalf("outcome = %v, want ALREADY_USED", replay.Result.Outcome)
	}
}

func TestAuthorizeRejectsExpiredChallenge(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")

	env.now += 120000 // past the challenge TTL

	resp, err := env.authorize(t, first, pending.Challenge, "op-3")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if resp.Result.Approved {
		t.Fatal("an expired challenge must never authorize a device")
	}
	if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_EXPIRED {
		t.Fatalf("outcome = %v, want EXPIRED", resp.Result.Outcome)
	}
}

func TestAuthorizeRejectsSubstitutedKey(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	impostor := newTestDevice(t, "user-1", "device-1", 9)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")

	// The impostor claims to be device-1 but signs with another key.
	resp, err := env.authorize(t, impostor, pending.Challenge, "op-3")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if resp.Result.Approved {
		t.Fatal("a signature made by a substituted key must never authorize a device")
	}
}

func TestAuthorizeRejectsCrossAccountChallenge(t *testing.T) {
	env := newTestEnv(t)
	victim := newTestDevice(t, "user-1", "device-1", 1)
	victimPending := newTestDevice(t, "user-1", "device-2", 2)
	attacker := newTestDevice(t, "user-2", "device-9", 3)

	env.register(t, victim, "op-1")
	pending := env.register(t, victimPending, "op-2")
	env.register(t, attacker, "op-3")

	resp, err := env.authorize(t, attacker, pending.Challenge, "op-4")
	if err != nil {
		t.Fatalf("AuthorizeDevice: %v", err)
	}
	if resp.Result.Approved {
		t.Fatal("a challenge of another account must never authorize a device")
	}
}

func TestAuthorizeRejectsRevokedAuthorizer(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	third := newTestDevice(t, "user-1", "device-3", 3)
	env.register(t, first, "op-1")
	secondPending := env.register(t, second, "op-2")
	if _, err := env.authorize(t, first, secondPending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize second: %v", err)
	}

	// Revoke the second device, then let it try to authorize the third.
	if _, err := env.revoke(t, first, second.deviceID, "lost", true, "op-4"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	thirdPending := env.register(t, third, "op-5")

	resp, err := env.authorize(t, second, thirdPending.Challenge, "op-6")
	if err != nil {
		t.Fatalf("authorize by revoked device: %v", err)
	}
	if resp.Result.Approved {
		t.Fatal("a revoked device must never authorize another device")
	}
	if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE {
		t.Fatalf("outcome = %v, want NOT_AUTHORIZED_TO_APPROVE", resp.Result.Outcome)
	}
}

// ---- concurrency ----

func TestConcurrentFirstRegistrationHasOneWinner(t *testing.T) {
	env := newTestEnv(t)

	const n = 8
	var wg sync.WaitGroup
	results := make([]bool, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			claimed, err := env.store.BootstrapAccount(context.Background(), "user-1", testNow)
			if err != nil {
				t.Errorf("BootstrapAccount: %v", err)
				return
			}
			results[i] = claimed
		}(i)
	}
	wg.Wait()

	winners := 0
	for _, claimed := range results {
		if claimed {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("exactly one caller may claim the first registration, got %d", winners)
	}
}

func TestConcurrentAuthorizeAndRevokeEndsRevoked(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = env.authorize(t, first, pending.Challenge, "op-auth")
	}()
	go func() {
		defer wg.Done()
		_, _ = env.revoke(t, first, second.deviceID, "lost", true, "op-revoke")
	}()
	wg.Wait()

	device, err := env.store.GetDevice(context.Background(), "user-1", second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("a concurrent revocation must win over an authorization, got %v", device.TrustState)
	}
	// A revoked device is terminal: nothing may move it again.
	if err := env.store.UpdateDevice(context.Background(), device); !errors.Is(err, e2eestore.ErrTerminal) {
		t.Fatalf("a terminal device must refuse every write, got %v", err)
	}
}

// ---- revocation, tokens and terminal states ----

func TestRevokeRemovesTokenBindingsAndKicksTokens(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize: %v", err)
	}

	if err := env.store.BindToken(context.Background(), &e2eestore.TokenBinding{
		UserID: "user-1", PlatformID: 1, TokenID: "jti-1", Token: "token-1", DeviceID: second.deviceID, BoundAt: env.now,
	}); err != nil {
		t.Fatalf("BindToken: %v", err)
	}

	notice, err := env.revoke(t, first, second.deviceID, "lost", true, "op-4")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !notice.Notice.RevokesTrust {
		t.Fatal("the notice must report a loss of trust")
	}
	if notice.Notice.DirectoryVersion == 0 {
		t.Fatal("a revocation must advance the directory version")
	}

	bindings, err := env.store.TokensForDevice(context.Background(), "user-1", second.deviceID)
	if err != nil {
		t.Fatalf("TokensForDevice: %v", err)
	}
	if len(bindings) != 0 {
		t.Fatalf("the bindings of a revoked device must be gone, got %d", len(bindings))
	}
	kicked := env.kicker.snapshot()
	if len(kicked) != 1 || kicked[0] != "token-1" {
		t.Fatalf("the tokens of a revoked device must be kicked, got %v", kicked)
	}
}

func TestRevokedDeviceCannotBeReRegisteredOrResurrected(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, first, "op-1")
	if _, err := env.revoke(t, first, first.deviceID, "lost", true, "op-2"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	// Re-registering the same device must fail: a revoked credential must never
	// be re-created.
	if _, err := env.server.RegisterDevice(ctxFor("user-1"), &pbdevice.RegisterDeviceReq{
		DeviceID:              first.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     first.identity,
		Proof:                 make([]byte, ed25519.SignatureSize),
		OperationID:           "op-3",
		SigningPublicKey:      first.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: first.mls,
		KeyVersion:            first.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              env.now,
		ExpiresAt:             env.now + 60000,
	}); err == nil {
		t.Fatal("a revoked device must not be re-registered")
	}

	// A restored snapshot must not resurrect it either.
	stale := &e2eestore.Device{
		UserID: "user-1", DeviceID: first.deviceID, TrustState: e2eestore.TrustStateTrusted,
		TrustVersion: 1, SigningPublicKey: first.signingPublicKey(), KeyVersion: 1,
	}
	if err := env.store.UpdateDevice(context.Background(), stale); !errors.Is(err, e2eestore.ErrTerminal) {
		t.Fatalf("a restored snapshot must not resurrect a revoked device, got %v", err)
	}
}

func TestRevokeRejectsStaleDirectoryVersion(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize: %v", err)
	}

	// The client signs a directory version that is no longer current.
	input, err := e2eesig.RevokeSigningInput(env.header(first.userID, "op-4"),
		first.deviceID, second.deviceID, 0, true, false, "lost")
	if err != nil {
		t.Fatalf("build input: %v", err)
	}
	_, err = env.server.RevokeDevice(ctxFor(first.userID), &pbdevice.RevokeDeviceReq{
		DeviceID:                 second.deviceID,
		Reason:                   "lost",
		OperationID:              "op-4",
		RevocationSignature:      ed25519.Sign(first.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		ExpectedDirectoryVersion: 0,
		RevokesTrust:             true,
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
		AuthorizingDeviceID:      first.deviceID,
	})
	if err == nil {
		t.Fatal("a revocation against a stale directory version must be refused")
	}
}

// ---- key rotation ----

func TestRotateKeysRequiresTheCurrentKeyAndAdvancesTheVersion(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	newSigning := bytesOf(0x77, ed25519.PublicKeySize)
	newIdentity := bytesOf(0x78, 32)
	newMLS := bytesOf(0x79, 32)

	input, err := e2eesig.RotateSigningInput(env.header(d.userID, "op-2"),
		d.deviceID, 1, 2, newSigning, newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build input: %v", err)
	}

	resp, err := env.server.RotateDeviceKeys(ctxFor(d.userID), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 d.deviceID,
		NewSigningPublicKey:      newSigning,
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            1,
		NewKeyVersion:            2,
		RotationSignature:        ed25519.Sign(d.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-2",
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
	})
	if err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}
	if resp.Device.SigningKeyVersion != 2 {
		t.Fatalf("key version = %d, want 2", resp.Device.SigningKeyVersion)
	}

	// A rotation signed with the old key version must now be refused.
	input2, err := e2eesig.RotateSigningInput(env.header(d.userID, "op-3"),
		d.deviceID, 1, 3, newSigning, newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build input: %v", err)
	}
	if _, err := env.server.RotateDeviceKeys(ctxFor(d.userID), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 d.deviceID,
		NewSigningPublicKey:      newSigning,
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            1,
		NewKeyVersion:            3,
		RotationSignature:        ed25519.Sign(d.signingKey, input2),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-3",
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
	}); err == nil {
		t.Fatal("a rotation against a stale key version must be refused")
	}
}

// TestRotateKeysRetiresTheKeyPackagesOfTheRetiredKey pins that a rotation
// takes the key packages of the retired key out of the inventory.
//
// A peer verifies a key package with the signing key of the directory entry of
// the target device. After a rotation that entry carries the new key, so a
// package signed by the retired key can no longer be verified by anyone: it
// must never be handed out, and the device replenishes its inventory with the
// new key instead.
func TestRotateKeysRetiresTheKeyPackagesOfTheRetiredKey(t *testing.T) {
	env := newTestEnv(t)
	owner := newTestDevice(t, "user-1", "device-1", 1)
	peer := newTestDevice(t, "user-2", "device-2", 2)
	env.register(t, owner, "op-1")
	env.register(t, peer, "op-2")

	if _, err := env.upload(t, owner, "op-3",
		env.signedPackage(t, owner, "op-3", "kp-1", true, bytesOf(0x11, 32), env.now+60000),
		env.signedPackage(t, owner, "op-3", "kp-2", true, bytesOf(0x12, 32), env.now+60000),
	); err != nil {
		t.Fatalf("UploadKeyPackages: %v", err)
	}

	newSigning := bytesOf(0x77, ed25519.PublicKeySize)
	newIdentity := bytesOf(0x78, 32)
	newMLS := bytesOf(0x79, 32)
	input, err := e2eesig.RotateSigningInput(env.header(owner.userID, "op-4"),
		owner.deviceID, 1, 2, newSigning, newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build input: %v", err)
	}
	if _, err := env.server.RotateDeviceKeys(ctxFor(owner.userID), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 owner.deviceID,
		NewSigningPublicKey:      newSigning,
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            1,
		NewKeyVersion:            2,
		RotationSignature:        ed25519.Sign(owner.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-4",
		IssuedAt:                 env.now,
		ExpiresAt:                env.now + 60000,
	}); err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}

	fetched, err := env.fetch(t, peer, "user-1", "device-1", "op-5", true)
	if err != nil {
		t.Fatalf("FetchKeyPackage: %v", err)
	}
	if !fetched.Exhausted {
		t.Fatalf("a package of the retired key was handed out: %+v", fetched.KeyPackage)
	}
}

// ---- directory ----

func (e *testEnv) publish(t *testing.T, d *testDevice, operationID string, mutate func(*pbdevice.PublicKeyDirectoryEntry)) (*pbdevice.PublishDirectoryEntryResp, error) {
	t.Helper()
	entry := &pbdevice.PublicKeyDirectoryEntry{
		DeviceID:              d.deviceID,
		UserID:                d.userID,
		IdentityPublicKey:     d.identity,
		SignedPreKey:          bytesOf(0x55, 32),
		SignedPreKeyID:        42,
		ExpiresAt:             e.now + 60000,
		SigningPublicKey:      d.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: d.mls,
		KeyVersion:            d.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		TenantID:              "tenant-1",
		IssuedAt:              e.now,
	}
	input, err := e2eesig.DirectoryEntrySigningInput(e.header(d.userID, operationID),
		entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion)
	if err != nil {
		t.Fatalf("build entry input: %v", err)
	}
	entry.Signature = ed25519.Sign(d.signingKey, input)
	if mutate != nil {
		mutate(entry)
	}
	return e.server.PublishDirectoryEntry(ctxFor(d.userID), &pbdevice.PublishDirectoryEntryReq{
		Entry:       entry,
		OperationID: operationID,
	})
}

func TestPublishDirectoryEntryBindsSignalAndMLSIdentity(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	resp, err := env.publish(t, d, "op-2", nil)
	if err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}
	if resp.DirectoryVersion == 0 || resp.Sequence == 0 {
		t.Fatal("the server must assign a directory version and a sequence")
	}

	// An entry that claims another Signal identity key must be refused: the
	// directory entry is what binds the signing key to the protocol identities.
	if _, err := env.publish(t, d, "op-3", func(e *pbdevice.PublicKeyDirectoryEntry) {
		e.IdentityPublicKey = bytesOf(0x99, 32)
	}); err == nil {
		t.Fatal("an entry with a substituted Signal identity key must be refused")
	}

	// An entry that claims another MLS signature key must be refused too.
	if _, err := env.publish(t, d, "op-4", func(e *pbdevice.PublicKeyDirectoryEntry) {
		e.MlsSignaturePublicKey = bytesOf(0x98, 32)
	}); err == nil {
		t.Fatal("an entry with a substituted MLS signature key must be refused")
	}

	// An entry signed by another key must be refused.
	other := newTestDevice(t, "user-1", "device-1", 7)
	if _, err := env.publish(t, d, "op-5", func(e *pbdevice.PublicKeyDirectoryEntry) {
		e.Signature = ed25519.Sign(other.signingKey, []byte("anything"))
	}); err == nil {
		t.Fatal("an entry with an invalid signature must be refused")
	}
}

func TestDirectoryRollbackIsRejected(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("publish: %v", err)
	}
	current, err := env.store.DirectoryVersion(context.Background(), "user-1")
	if err != nil {
		t.Fatalf("version: %v", err)
	}

	// A rolled back entry must not overwrite a newer one.
	err = env.store.UpsertDirectoryEntry(context.Background(), &e2eestore.DirectoryEntry{
		UserID: "user-1", DeviceID: d.deviceID, DirectoryVersion: current - 1, Sequence: 1,
	})
	if !errors.Is(err, e2eestore.ErrConflict) {
		t.Fatalf("a rolled back directory entry must be refused, got %v", err)
	}
}

func TestDirectoryEntriesAreReadableByAnotherAccount(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("publish: %v", err)
	}

	// A peer needs the public directory to start a session.
	resp, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(resp.Entries))
	}
	if resp.Checkpoint == nil || len(resp.Checkpoint.Signature) != ed25519.SignatureSize {
		t.Fatal("a directory read must carry a signed checkpoint")
	}
	if resp.Checkpoint.Transparency != nil {
		t.Fatal("transparency is not implemented, so no proof may be claimed")
	}

	// Device records, unlike the public directory, stay inside their account.
	if _, err := env.server.ListDevices(ctxFor("user-2"), &pbdevice.ListDevicesReq{UserID: "user-1"}); err == nil {
		t.Fatal("device records of another account must not be readable")
	}
}
