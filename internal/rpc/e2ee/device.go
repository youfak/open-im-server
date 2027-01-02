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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// TokenKicker invalidates the tokens of a device that must lose access.
//
// The auth domain implements it. It is an interface so the E2EE domain does not
// depend on the auth domain, and so a test can observe exactly which tokens
// were invalidated.
type TokenKicker interface {
	KickTokens(ctx context.Context, tokens []string) error
}

// PushInvalidator removes the offline push target of a device whose trust was
// revoked.
//
// The existing offline push store is keyed by (account, platform), not by
// device, so a real implementation can only invalidate a platform target. That
// limitation is recorded rather than hidden: a revocation must never claim
// per-device isolation at the push store. An implementation must return an
// error when it cannot remove the target, so a revocation never succeeds while
// push still reaches the revoked device.
type PushInvalidator interface {
	InvalidatePushToken(ctx context.Context, userID string, platformID int32) error
}

const (
	defaultChallengeTTLMs = int64(5 * 60 * 1000)
	defaultPageLimit      = 100
	maxPageLimit          = 500
	// randomIDBytes is the entropy of a challenge, session or nonce value.
	randomIDBytes = 32
)

// deviceServer implements the device surface of the E2EE module (T2.3).
//
// It never trusts a field of the request for identity: the account always comes
// from the authenticated context, and every authorization decision is taken
// from stored state. An administrator is not an exception (AGENTS.md section
// 11).
//
// The key package handlers live in prekey.go (T2.5).
type deviceServer struct {
	pbdevice.UnimplementedDeviceServiceServer
	config *Config
	store  e2eestore.Store
	// now is injectable so tests can pin time. It returns Unix milliseconds.
	now  func() int64
	kick TokenKicker
	// push invalidates the offline push target of a device that loses trust.
	// It is only called for a trust revocation, never for a plain
	// inactivation, so the two linkages stay at different strengths.
	push PushInvalidator
	// notify tells the devices of the account that its directory changed.
	// It is a trigger only and is never allowed to fail a revocation that was
	// already applied and whose evidence was already written.
	notify RevocationNotifier
	// peerNotify tells the accounts that talk to this account that its
	// directory changed. Like notify it is a trigger only and is never allowed
	// to fail a revocation that was already applied.
	peerNotify PeerDirectoryNotifier
	// dirKey signs directory checkpoints. It is the independent server
	// directory signing key and must never be a user device key, the JWT
	// secret or a TLS key.
	dirKey   ed25519.PrivateKey
	dirKeyID string

	// uploadLimit and fetchLimit are process-local per-device rate limiters for
	// the key package inventory. A multi-instance deployment needs a shared
	// limiter; that gap is recorded rather than assumed away.
	uploadLimit *keyPackageLimiter
	fetchLimit  *keyPackageLimiter
	// limiterMu guards the lazy creation of the two limiters above. Without it
	// two concurrent first calls can each create a limiter and one of them is
	// lost, which both races on the field and multiplies the effective limit.
	limiterMu sync.Mutex
}

func (s *deviceServer) nowMs() int64 {
	if s.now != nil {
		return s.now()
	}
	return time.Now().UnixMilli()
}

func (s *deviceServer) tenantID() string { return s.config.Share.TenantID }

func (s *deviceServer) challengeTTLMs() int64 {
	if s.config.RpcConfig.ChallengeTTLMs > 0 {
		return s.config.RpcConfig.ChallengeTTLMs
	}
	return defaultChallengeTTLMs
}

// caller returns the authenticated account. A request field is never used for
// this, because a caller could then act on any account.
func (s *deviceServer) caller(ctx context.Context) (string, error) {
	userID := mcontext.GetOpUserID(ctx)
	if userID == "" {
		return "", errs.ErrNoPermission.WrapMsg("an authenticated caller is required")
	}
	return userID, nil
}

func requireEd25519(algorithm pbdevice.SignatureAlgorithm, inputVersion string) error {
	if algorithm != pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
		return errs.ErrArgs.WrapMsg("unsupported signature algorithm")
	}
	if err := e2eesig.RequireAlgorithmAndVersion(e2eesig.SignatureAlgorithmEd25519, inputVersion); err != nil {
		return errs.ErrArgs.WrapMsg("unsupported signature input version")
	}
	return nil
}

// pushPlatformID maps a device platform to the platform identifier of the
// existing offline push store. The two enumerations are not the same and must
// never be cast: a cast would invalidate the token of the wrong platform. The
// returned boolean is false when the push store cannot address the platform.
func pushPlatformID(platform pbdevice.DevicePlatform) (int32, bool) {
	switch platform {
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_IOS:
		return constant.IOSPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID:
		return constant.AndroidPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_WEB:
		return constant.WebPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_WINDOWS:
		return constant.WindowsPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_MACOS:
		return constant.OSXPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_LINUX:
		return constant.LinuxPlatformID, true
	case pbdevice.DevicePlatform_DEVICE_PLATFORM_HARMONYOS:
		return constant.HarmonyOSPlatformID, true
	default:
		return 0, false
	}
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", errs.ErrInternalServer.WrapMsg("cannot read from the system random source")
	}
	return hex.EncodeToString(buf), nil
}

func deviceToProto(d *e2eestore.Device) *pbdevice.DeviceIdentity {
	if d == nil {
		return nil
	}
	return &pbdevice.DeviceIdentity{
		DeviceID:              d.DeviceID,
		UserID:                d.UserID,
		Platform:              pbdevice.DevicePlatform(d.Platform),
		IdentityPublicKey:     d.IdentityPublicKey,
		DeviceName:            d.DeviceName,
		RegisteredAt:          d.RegisteredAt,
		TrustState:            pbdevice.DeviceTrustState(d.TrustState),
		TrustLevel:            pbdevice.DeviceTrustLevel(d.TrustLevel),
		LastActiveAt:          d.LastActiveAt,
		IdleExpiresAt:         d.IdleExpiresAt,
		SigningPublicKey:      d.SigningPublicKey,
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm(d.SignatureAlgorithm),
		SigningKeyVersion:     d.KeyVersion,
		MlsSignaturePublicKey: d.MLSSignaturePublicKey,
	}
}

func trustToProto(r *e2eestore.TrustRecord) *pbdevice.DeviceTrustRecord {
	if r == nil {
		return nil
	}
	return &pbdevice.DeviceTrustRecord{
		UserID:                r.UserID,
		DeviceID:              r.DeviceID,
		TrustState:            pbdevice.DeviceTrustState(r.TrustState),
		StateChangedAt:        r.StateChangedAt,
		ChangedByDeviceID:     r.ChangedByDeviceID,
		Reason:                r.Reason,
		Version:               r.Version,
		EvidenceSignature:     r.EvidenceSignature,
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm(r.SignatureAlgorithm),
		SignatureInputVersion: r.SignatureInputVersion,
	}
}

func challengeToProto(c *e2eestore.Challenge) *pbdevice.DeviceAuthChallenge {
	if c == nil {
		return nil
	}
	return &pbdevice.DeviceAuthChallenge{
		ChallengeID:                     c.ChallengeID,
		UserID:                          c.UserID,
		RequestingDeviceID:              c.RequestingDeviceID,
		RequestingPublicKey:             c.RequestingIdentityPublicKey,
		RequestingPlatform:              pbdevice.DevicePlatform(c.RequestingPlatform),
		DeviceName:                      c.DeviceName,
		IssuedAt:                        c.IssuedAt,
		ExpiresAt:                       c.ExpiresAt,
		Nonce:                           c.Nonce,
		SessionID:                       c.SessionID,
		ApproximateRegion:               c.ApproximateRegion,
		RequestingSigningPublicKey:      c.RequestingSigningPublicKey,
		RequestingMLSSignaturePublicKey: c.RequestingMLSSignaturePublicKey,
		SignatureAlgorithm:              pbdevice.SignatureAlgorithm(c.SignatureAlgorithm),
		KeyVersion:                      c.KeyVersion,
		DirectoryVersion:                c.DirectoryVersion,
		TenantID:                        c.TenantID,
		SignatureInputVersion:           c.SignatureInputVersion,
	}
}

func (s *deviceServer) policy() *pbdevice.DeviceAccountPolicy {
	return &pbdevice.DeviceAccountPolicy{
		MaxDevices:            s.config.RpcConfig.MaxDevices,
		IdleExpiryMs:          s.config.RpcConfig.IdleExpiryMs,
		TemporaryGuestAllowed: s.config.RpcConfig.TemporaryGuestAllowed,
		PolicyVersion:         1,
	}
}

// RegisterDevice registers a device.
//
// The first device of an account becomes trusted through an atomic first
// registration. Every later device is created PENDING and needs a signed
// authorization from a device that may authorize. An account that already has a
// device history can never take the first-registration path again.
func (s *deviceServer) RegisterDevice(ctx context.Context, req *pbdevice.RegisterDeviceReq) (*pbdevice.RegisterDeviceResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" || len(req.SigningPublicKey) != ed25519.PublicKeySize ||
		len(req.IdentityPublicKey) == 0 || req.KeyVersion <= 0 {
		return nil, errs.ErrArgs.WrapMsg("deviceID, an Ed25519 signingPublicKey, an identityPublicKey and a positive keyVersion are required")
	}
	if err := requireEd25519(req.SignatureAlgorithm, req.SignatureInputVersion); err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(req.IssuedAt, req.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the registration signature is outside its validity window")
	}

	// A device that already exists must never be re-created, and a revoked one
	// must never be resurrected by registering it again.
	if _, err := s.store.GetDevice(ctx, userID, req.DeviceID); err == nil {
		return nil, errs.ErrArgs.WrapMsg("device is already registered")
	} else if !errors.Is(err, e2eestore.ErrNotFound) {
		return nil, err
	}

	policy := s.policy()
	if policy.MaxDevices > 0 {
		count, err := s.store.CountDevices(ctx, userID)
		if err != nil {
			return nil, err
		}
		if count >= int(policy.MaxDevices) {
			// The limit is surfaced, never resolved by evicting a trusted
			// device (AGENTS.md section 35).
			return &pbdevice.RegisterDeviceResp{
				Policy:             policy,
				DeviceLimitReached: true,
			}, nil
		}
	}

	input, err := e2eesig.RegisterSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    req.IssuedAt,
		ExpiresAt:   req.ExpiresAt,
	}, req.DeviceID, req.SigningPublicKey, req.IdentityPublicKey, req.MlsSignaturePublicKey, req.KeyVersion, int32(req.Platform))
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the registration signing input")
	}
	if err := e2eesig.VerifyEd25519(req.SigningPublicKey, input, req.Proof); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the device registration proof is invalid")
	}

	claimed, err := s.store.BootstrapAccount(ctx, userID, now)
	if err != nil {
		return nil, err
	}

	state := e2eestore.TrustStatePending
	reason := "awaiting authorization by a trusted device"
	if claimed {
		// First trust boundary: the account was authenticated and this is the
		// first device it ever registered. See ADR 0004 section 3.3.
		state = e2eestore.TrustStateTrusted
		reason = "atomic first registration"
	}

	idleExpiresAt := int64(0)
	if s.config.RpcConfig.IdleExpiryMs > 0 {
		idleExpiresAt = now + s.config.RpcConfig.IdleExpiryMs
	}

	device := &e2eestore.Device{
		UserID:                userID,
		DeviceID:              req.DeviceID,
		Platform:              int32(req.Platform),
		IdentityPublicKey:     req.IdentityPublicKey,
		SigningPublicKey:      req.SigningPublicKey,
		MLSSignaturePublicKey: req.MlsSignaturePublicKey,
		KeyVersion:            req.KeyVersion,
		SignatureAlgorithm:    int32(req.SignatureAlgorithm),
		DeviceName:            req.DeviceName,
		RegisteredAt:          now,
		TrustState:            state,
		TrustLevel:            int32(pbdevice.DeviceTrustLevel_DEVICE_TRUST_LEVEL_FULL),
		LastActiveAt:          now,
		IdleExpiresAt:         idleExpiresAt,
		TrustVersion:          1,
		TrustChangedAt:        now,
		TrustReason:           reason,
		EvidenceSignature:     req.Proof,
		EvidenceAlgorithm:     int32(req.SignatureAlgorithm),
		EvidenceInputVersion:  req.SignatureInputVersion,
	}
	if err := s.store.InsertDevice(ctx, device); err != nil {
		if errors.Is(err, e2eestore.ErrDuplicate) {
			return nil, errs.ErrArgs.WrapMsg("device is already registered")
		}
		return nil, err
	}
	if err := s.store.AppendTrustRecord(ctx, &e2eestore.TrustRecord{
		UserID:                userID,
		DeviceID:              req.DeviceID,
		TrustState:            state,
		StateChangedAt:        now,
		Reason:                reason,
		Version:               1,
		EvidenceSignature:     req.Proof,
		SignatureAlgorithm:    int32(req.SignatureAlgorithm),
		SignatureInputVersion: req.SignatureInputVersion,
	}); err != nil {
		return nil, err
	}

	resp := &pbdevice.RegisterDeviceResp{Device: deviceToProto(device), Policy: policy}
	if claimed {
		return resp, nil
	}

	challengeID, err := randomHex(randomIDBytes)
	if err != nil {
		return nil, err
	}
	sessionID, err := randomHex(randomIDBytes)
	if err != nil {
		return nil, err
	}
	nonce, err := randomHex(randomIDBytes)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := hex.DecodeString(nonce)
	if err != nil {
		return nil, errs.ErrInternalServer.WrapMsg("cannot build the challenge nonce")
	}
	directoryVersion, err := s.store.DirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}

	challenge := &e2eestore.Challenge{
		ChallengeID:                     challengeID,
		UserID:                          userID,
		RequestingDeviceID:              req.DeviceID,
		RequestingIdentityPublicKey:     req.IdentityPublicKey,
		RequestingSigningPublicKey:      req.SigningPublicKey,
		RequestingMLSSignaturePublicKey: req.MlsSignaturePublicKey,
		RequestingPlatform:              int32(req.Platform),
		DeviceName:                      req.DeviceName,
		IssuedAt:                        now,
		ExpiresAt:                       now + s.challengeTTLMs(),
		Nonce:                           nonceBytes,
		SessionID:                       sessionID,
		KeyVersion:                      req.KeyVersion,
		SignatureAlgorithm:              int32(req.SignatureAlgorithm),
		SignatureInputVersion:           req.SignatureInputVersion,
		DirectoryVersion:                directoryVersion,
		TenantID:                        s.tenantID(),
	}
	if err := s.store.InsertChallenge(ctx, challenge); err != nil {
		return nil, err
	}
	resp.Challenge = challengeToProto(challenge)
	return resp, nil
}

// AuthorizeDevice approves a pending device.
//
// Only a device of the same account that may act and is not a temporary guest
// can authorize. The challenge is consumed atomically, so a repeated scan, a
// timeout or a rejection can never authorize anything.
func (s *deviceServer) AuthorizeDevice(ctx context.Context, req *pbdevice.AuthorizeDeviceReq) (*pbdevice.AuthorizeDeviceResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	auth := req.GetAuthorization()
	if auth == nil || auth.ChallengeID == "" || auth.AuthorizingDeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("an authorization with a challengeID and an authorizingDeviceID is required")
	}
	if err := requireEd25519(auth.SignatureAlgorithm, auth.SignatureInputVersion); err != nil {
		return nil, err
	}
	if auth.Method != pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE {
		// A recovery path must never be recorded as a trusted-device approval,
		// and this build does not implement recovery authorization.
		return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
			Approved: false,
			Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE,
			Reason:   "only a trusted device may authorize in this build",
		}}, nil
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(auth.AuthorizedAt, auth.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the authorization signature is outside its validity window")
	}

	authorizer, err := s.store.GetDevice(ctx, userID, auth.AuthorizingDeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
				Approved: false,
				Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE,
				Reason:   "the authorizing device does not belong to this account",
			}}, nil
		}
		return nil, err
	}
	if !authorizer.TrustState.CanAct() ||
		authorizer.TrustLevel == int32(pbdevice.DeviceTrustLevel_DEVICE_TRUST_LEVEL_TEMPORARY_GUEST) {
		return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
			Approved: false,
			Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE,
			Reason:   "the authorizing device may not authorize other devices",
		}}, nil
	}

	challenge, err := s.store.ConsumeChallenge(ctx, auth.ChallengeID, auth.AuthorizingDeviceID, now)
	if err != nil {
		switch {
		case errors.Is(err, e2eestore.ErrChallengeUsed):
			return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
				Approved: false,
				Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_ALREADY_USED,
				Reason:   "the challenge was already consumed",
			}}, nil
		case errors.Is(err, e2eestore.ErrChallengeExpired):
			return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
				Approved: false,
				Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_EXPIRED,
				Reason:   "the challenge expired",
			}}, nil
		case errors.Is(err, e2eestore.ErrNotFound):
			return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
				Approved: false,
				Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED,
				Reason:   "unknown challenge",
			}}, nil
		default:
			return nil, err
		}
	}
	if challenge.UserID != userID {
		// A challenge of another account must never authorize anything.
		return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
			Approved: false,
			Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED,
			Reason:   "the challenge belongs to another account",
		}}, nil
	}

	target, err := s.store.GetDevice(ctx, userID, challenge.RequestingDeviceID)
	if err != nil {
		return nil, err
	}
	if target.TrustState != e2eestore.TrustStatePending {
		return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
			Approved: false,
			Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED,
			Reason:   "the device is not awaiting authorization",
		}}, nil
	}

	input, err := e2eesig.AuthorizeSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    auth.AuthorizedAt,
		ExpiresAt:   auth.ExpiresAt,
	}, auth.AuthorizingDeviceID, challenge.RequestingDeviceID,
		challenge.RequestingSigningPublicKey, challenge.RequestingIdentityPublicKey,
		challenge.RequestingMLSSignaturePublicKey, challenge.KeyVersion,
		challenge.ChallengeID, challenge.Nonce, challenge.SessionID, challenge.DirectoryVersion)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the authorization signing input")
	}
	// The key used for verification is the stored one, never a key supplied by
	// the request: that is what makes a substituted public key fail.
	if err := e2eesig.VerifyEd25519(authorizer.SigningPublicKey, input, auth.AuthorizationSignature); err != nil {
		return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
			Approved: false,
			Outcome:  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED,
			Reason:   "the authorization signature is invalid",
		}}, nil
	}

	target.TrustState = e2eestore.TrustStateTrusted
	target.TrustVersion++
	target.TrustChangedAt = now
	target.TrustChangedBy = authorizer.DeviceID
	target.TrustReason = "authorized by a trusted device"
	target.EvidenceSignature = auth.AuthorizationSignature
	target.EvidenceAlgorithm = int32(auth.SignatureAlgorithm)
	target.EvidenceInputVersion = auth.SignatureInputVersion
	if err := s.store.UpdateDevice(ctx, target); err != nil {
		return nil, err
	}
	if err := s.store.AppendTrustRecord(ctx, &e2eestore.TrustRecord{
		UserID:                userID,
		DeviceID:              target.DeviceID,
		TrustState:            target.TrustState,
		StateChangedAt:        now,
		ChangedByDeviceID:     authorizer.DeviceID,
		Reason:                target.TrustReason,
		Version:               target.TrustVersion,
		EvidenceSignature:     auth.AuthorizationSignature,
		SignatureAlgorithm:    int32(auth.SignatureAlgorithm),
		SignatureInputVersion: auth.SignatureInputVersion,
	}); err != nil {
		return nil, err
	}
	if _, err := s.store.NextDirectoryVersion(ctx, userID); err != nil {
		return nil, err
	}

	full := target.TrustLevel == int32(pbdevice.DeviceTrustLevel_DEVICE_TRUST_LEVEL_FULL)
	return &pbdevice.AuthorizeDeviceResp{Result: &pbdevice.DeviceAuthorizationResp{
		Approved:                 true,
		Device:                   deviceToProto(target),
		Reason:                   target.TrustReason,
		TrustVersion:             target.TrustVersion,
		Outcome:                  pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_APPROVED,
		GrantsHistoryAccess:      full,
		CanAuthorizeOtherDevices: full,
	}}, nil
}

// RevokeDevice revokes one device, or every other device of the account.
//
// A revocation is signed by a device that may act. It invalidates the token
// bindings of the affected devices and kicks their tokens, which is what makes
// a revoked device fail even while its token is still unexpired. The gateway
// connection carries no device identifier, so the kick can only be token-level;
// that known gap is recorded and never presented as device-level isolation.
//
// RevokesTrust selects the linkage strength:
//   - false: an ordinary inactivation (sign-out / offline). The device becomes
//     INACTIVE and may act again, and its public key inventory is kept so peers
//     can still reach it when it returns.
//   - true: trust is revoked. REVOKED is terminal, the key package inventory is
//     removed and the offline push target is invalidated. The cached capability
//     declaration is deliberately kept so the monotonic watermark survives;
//     the terminal trust state excludes the device from acting instead.
func (s *deviceServer) RevokeDevice(ctx context.Context, req *pbdevice.RevokeDeviceReq) (*pbdevice.RevokeDeviceResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" || req.AuthorizingDeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("deviceID and authorizingDeviceID are required")
	}
	if len(req.Reason) > maxRevocationReasonBytes {
		// The reason is signed and handed to every reader of the evidence, so
		// it must stay short.
		return nil, errs.ErrArgs.WrapMsg("the revocation reason is too long",
			"bytes", len(req.Reason), "limit", maxRevocationReasonBytes)
	}
	if err := requireEd25519(req.SignatureAlgorithm, req.SignatureInputVersion); err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(req.IssuedAt, req.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the revocation signature is outside its validity window")
	}

	revoker, err := s.store.GetDevice(ctx, userID, req.AuthorizingDeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrNoPermission.WrapMsg("the revoking device does not belong to this account")
		}
		return nil, err
	}
	if !revoker.TrustState.CanAct() ||
		revoker.TrustLevel == int32(pbdevice.DeviceTrustLevel_DEVICE_TRUST_LEVEL_TEMPORARY_GUEST) {
		return nil, errs.ErrNoPermission.WrapMsg("the revoking device may not revoke")
	}

	currentVersion, err := s.store.DirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}
	if req.ExpectedDirectoryVersion != currentVersion {
		// A stale client must refresh instead of applying a revocation against
		// a directory state it does not know.
		return nil, errs.ErrArgs.WrapMsg("the directory version does not match; refresh and retry",
			"expected", req.ExpectedDirectoryVersion, "current", currentVersion)
	}

	input, err := e2eesig.RevokeSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    req.IssuedAt,
		ExpiresAt:   req.ExpiresAt,
	}, req.AuthorizingDeviceID, req.DeviceID, req.ExpectedDirectoryVersion,
		req.RevokesTrust, req.RevokeAllOtherDevices, req.Reason)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the revocation signing input")
	}
	if err := e2eesig.VerifyEd25519(revoker.SigningPublicKey, input, req.RevocationSignature); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the revocation signature is invalid")
	}

	var targets []*e2eestore.Device
	if req.RevokeAllOtherDevices {
		devices, err := s.store.ListDevices(ctx, userID)
		if err != nil {
			return nil, err
		}
		for _, d := range devices {
			if d.DeviceID != revoker.DeviceID {
				targets = append(targets, d)
			}
		}
	} else {
		target, err := s.store.GetDevice(ctx, userID, req.DeviceID)
		if err != nil {
			return nil, err
		}
		targets = append(targets, target)
	}

	newState := e2eestore.TrustStateInactive
	if req.RevokesTrust {
		// REVOKED is terminal: the credential can never be reactivated.
		newState = e2eestore.TrustStateRevoked
	}

	var changed []e2eestore.RevocationTarget
	for _, target := range targets {
		if target.TrustState.IsTerminal() {
			continue
		}
		// A trust revocation must make the offline push target unreachable
		// before the device is reported as revoked. The push store is keyed
		// by (account, platform), so this is a platform-scoped invalidation,
		// not a device-scoped one; the gap is recorded, never hidden behind a
		// claim of per-device isolation.
		if req.RevokesTrust && s.push != nil {
			platformID, ok := pushPlatformID(pbdevice.DevicePlatform(target.Platform))
			if !ok {
				return nil, errs.ErrInternalServer.WrapMsg("cannot map the device platform to an offline push platform; the revocation cannot invalidate its push target")
			}
			if err := s.push.InvalidatePushToken(ctx, userID, platformID); err != nil {
				return nil, err
			}
		}
		target.TrustState = newState
		target.TrustVersion++
		target.TrustChangedAt = now
		target.TrustChangedBy = revoker.DeviceID
		target.TrustReason = req.Reason
		target.EvidenceSignature = req.RevocationSignature
		target.EvidenceAlgorithm = int32(req.SignatureAlgorithm)
		target.EvidenceInputVersion = req.SignatureInputVersion
		if err := s.store.UpdateDevice(ctx, target); err != nil {
			return nil, err
		}
		if err := s.store.AppendTrustRecord(ctx, &e2eestore.TrustRecord{
			UserID:                userID,
			DeviceID:              target.DeviceID,
			TrustState:            target.TrustState,
			StateChangedAt:        now,
			ChangedByDeviceID:     revoker.DeviceID,
			Reason:                req.Reason,
			Version:               target.TrustVersion,
			EvidenceSignature:     req.RevocationSignature,
			SignatureAlgorithm:    int32(req.SignatureAlgorithm),
			SignatureInputVersion: req.SignatureInputVersion,
		}); err != nil {
			return nil, err
		}
		changed = append(changed, e2eestore.RevocationTarget{
			DeviceID:     target.DeviceID,
			TrustVersion: target.TrustVersion,
		})

		// The key material of a revoked device leaves circulation with it: a
		// peer must never be able to start a session with a credential that
		// no longer belongs to a trusted device.
		//
		// Only a loss of trust removes the inventory. A plain inactivation
		// leaves the device trusted enough to act again, so destroying its
		// public key material would apply a revocation effect to an ordinary
		// sign-out.
		if req.RevokesTrust {
			if err := s.store.DeleteKeyPackages(ctx, userID, target.DeviceID); err != nil {
				return nil, err
			}
		}
		// The cached capability declaration of this device is deliberately
		// kept: deleting it would drop the monotonic watermark, and a
		// replayed older declaration would then be accepted as a first one.
		// A device that may no longer act is excluded by its trust state
		// when it reports capabilities and when a negotiation is computed.

		// Access is blocked immediately, and the token binding is the
		// fail-safe: while the binding exists, ParseToken resolves the token
		// to this device and applies its trust state, so an unexpired token
		// of a terminal device is refused instead of being accepted as a
		// legacy unbound token. The binding is therefore only removed after
		// the tokens were actually kicked.
		bindings, err := s.store.TokensForDevice(ctx, userID, target.DeviceID)
		if err != nil {
			return nil, err
		}
		if len(bindings) > 0 {
			tokens := make([]string, 0, len(bindings))
			for _, b := range bindings {
				tokens = append(tokens, b.Token)
			}
			if s.kick == nil {
				// No kicker is wired (the auth connection was unavailable at
				// start): the tokens are not marked as kicked in the auth
				// token map, and the binding is kept so ParseToken keeps
				// resolving them to the device trust state. Record the gap
				// instead of reporting the tokens as invalidated.
				log.ZWarn(ctx, "no token kicker is wired; the token binding is kept so ParseToken keeps resolving the tokens to the device trust state",
					nil, "userID", userID, "deviceID", target.DeviceID, "tokenCount", len(tokens))
			} else if err := s.kick.KickTokens(ctx, tokens); err != nil {
				// The binding is kept on purpose: deleting it after a failed
				// kick would turn the still-live tokens into unbound legacy
				// tokens that ParseToken accepts. Keeping it keeps the device
				// trust state as the gate for these tokens.
				log.ZError(ctx, "kicking the tokens of the device failed; the token binding is kept so ParseToken keeps resolving the tokens to the device trust state",
					err, "userID", userID, "deviceID", target.DeviceID, "tokenCount", len(tokens))
				return nil, err
			} else if err := s.store.DeleteTokenBindings(ctx, userID, target.DeviceID); err != nil {
				return nil, err
			}
		}
	}

	directoryVersion, err := s.store.NextDirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}

	sortRevocationTargets(changed)
	record := &e2eestore.Revocation{
		UserID:                   userID,
		DirectoryVersion:         directoryVersion,
		RevokedByDeviceID:        revoker.DeviceID,
		AuthorizingKeyVersion:    revoker.KeyVersion,
		SignedTargetDeviceID:     req.DeviceID,
		Reason:                   req.Reason,
		RevokedAt:                now,
		RevokeAllOtherDevices:    req.RevokeAllOtherDevices,
		RevokesTrust:             req.RevokesTrust,
		ExpectedDirectoryVersion: req.ExpectedDirectoryVersion,
		Signature:                req.RevocationSignature,
		SignatureAlgorithm:       int32(req.SignatureAlgorithm),
		SignatureInputVersion:    req.SignatureInputVersion,
		TenantID:                 s.tenantID(),
		OperationID:              req.OperationID,
		IssuedAt:                 req.IssuedAt,
		ExpiresAt:                req.ExpiresAt,
		Targets:                  changed,
	}

	// The evidence is written only for devices whose state actually changed,
	// and only after the change: an operation that failed half way must never
	// leave proof of a revocation that did not happen.
	if len(changed) > 0 {
		if err := s.store.AppendRevocation(ctx, record); err != nil {
			return nil, err
		}
	}

	notices := revocationNotices(record)

	// The trigger follows the evidence: it is handed over only after the
	// operation was recorded, so a device that reacts to it always finds the
	// evidence it has to verify. An operation that changed nothing announces
	// nothing.
	//
	// A trigger that cannot be handed over is recorded and never undoes a
	// revocation that already took effect: the devices that did not get it
	// still learn of the change when they reconnect and on the periodic
	// round.
	if len(notices) > 0 && s.notify != nil {
		if err := s.notify.NotifyDeviceRevocation(ctx, userID, notices); err != nil {
			log.ZWarn(ctx, "the devices of the account could not be told that its directory changed; they fall back to the reconnect trigger and the periodic reconciliation",
				err, "userID", userID, "notices", len(notices))
		}
	}

	// The accounts that talk to this one are told after its own devices, for
	// the same reason and with the same rule: the trigger follows the
	// evidence, an operation that changed nothing announces nothing, and a
	// trigger that cannot be handed over never undoes a revocation that
	// already took effect. A peer that is not told still reads the
	// authoritative directory before every message it sends or accepts.
	if len(notices) > 0 && s.peerNotify != nil {
		if err := s.peerNotify.NotifyPeerDirectoryChange(ctx, userID); err != nil {
			log.ZWarn(ctx, "the peers of the account could not be told that its directory changed; their devices fall back to the directory read they make for every message",
				err, "userID", userID)
		}
	}

	log.ZInfo(ctx, "device revocation applied", "userID", userID, "revokedBy", revoker.DeviceID, "targets", len(targets), "revokesTrust", req.RevokesTrust)

	return &pbdevice.RevokeDeviceResp{Notice: operationNotice(record, notices), Notices: notices}, nil
}

// RotateDeviceKeys rotates the caller's own key material.
//
// It is signed by the current signing key and never changes trust.
func (s *deviceServer) RotateDeviceKeys(ctx context.Context, req *pbdevice.RotateDeviceKeysReq) (*pbdevice.RotateDeviceKeysResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" || len(req.NewSigningPublicKey) != ed25519.PublicKeySize ||
		len(req.NewIdentityPublicKey) == 0 || req.NewKeyVersion <= req.OldKeyVersion {
		return nil, errs.ErrArgs.WrapMsg("deviceID, a new Ed25519 signing key, a new identity key and a strictly greater newKeyVersion are required")
	}
	if err := requireEd25519(req.SignatureAlgorithm, req.SignatureInputVersion); err != nil {
		return nil, err
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(req.IssuedAt, req.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the rotation signature is outside its validity window")
	}

	device, err := s.store.GetDevice(ctx, userID, req.DeviceID)
	if err != nil {
		return nil, err
	}
	if !device.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the device may not rotate its keys")
	}
	if device.KeyVersion != req.OldKeyVersion {
		return nil, errs.ErrArgs.WrapMsg("the old key version does not match the stored one")
	}

	input, err := e2eesig.RotateSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    req.IssuedAt,
		ExpiresAt:   req.ExpiresAt,
	}, req.DeviceID, req.OldKeyVersion, req.NewKeyVersion,
		req.NewSigningPublicKey, req.NewIdentityPublicKey, req.NewMLSSignaturePublicKey)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the rotation signing input")
	}
	if err := e2eesig.VerifyEd25519(device.SigningPublicKey, input, req.RotationSignature); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the rotation signature is invalid")
	}

	device.SigningPublicKey = req.NewSigningPublicKey
	device.IdentityPublicKey = req.NewIdentityPublicKey
	device.MLSSignaturePublicKey = req.NewMLSSignaturePublicKey
	device.KeyVersion = req.NewKeyVersion
	device.LastActiveAt = now
	if err := s.store.UpdateDevice(ctx, device); err != nil {
		return nil, err
	}
	// The key packages of this device were signed by the key that is retired
	// now. A peer verifies a package with the signing key of the directory
	// entry of the target device, so material of a retired key can never be
	// verified again: it leaves circulation together with the key, and the
	// device replenishes its inventory with the new one.
	if err := s.store.DeleteKeyPackages(ctx, userID, req.DeviceID); err != nil {
		return nil, err
	}
	directoryVersion, err := s.store.NextDirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &pbdevice.RotateDeviceKeysResp{Device: deviceToProto(device), DirectoryVersion: directoryVersion}, nil
}

// GetDevice returns one device of the caller's own account.
func (s *deviceServer) GetDevice(ctx context.Context, req *pbdevice.GetDeviceReq) (*pbdevice.GetDeviceResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.UserID != "" && req.UserID != userID {
		return nil, errs.ErrNoPermission.WrapMsg("a device record belongs to its own account only")
	}
	device, err := s.store.GetDevice(ctx, userID, req.DeviceID)
	if err != nil {
		return nil, err
	}
	records, err := s.store.ListTrustRecords(ctx, userID)
	if err != nil {
		return nil, err
	}
	resp := &pbdevice.GetDeviceResp{Device: deviceToProto(device)}
	// The trust record of a device is append-only. Return the highest version
	// so an identity change (inactivation, revocation) is always the record a
	// caller sees, never an older state that happens to come first.
	var latest *e2eestore.TrustRecord
	for _, r := range records {
		if r.DeviceID == req.DeviceID && (latest == nil || r.Version > latest.Version) {
			latest = r
		}
	}
	if latest != nil {
		resp.Trust = trustToProto(latest)
	}
	return resp, nil
}

// ListDevices returns the devices and trust history of the caller's account,
// together with a signed directory checkpoint.
func (s *deviceServer) ListDevices(ctx context.Context, req *pbdevice.ListDevicesReq) (*pbdevice.ListDevicesResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.UserID != "" && req.UserID != userID {
		return nil, errs.ErrNoPermission.WrapMsg("device records belong to their own account only")
	}
	devices, err := s.store.ListDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	records, err := s.store.ListTrustRecords(ctx, userID)
	if err != nil {
		return nil, err
	}
	directoryVersion, err := s.store.DirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}

	resp := &pbdevice.ListDevicesResp{DirectoryVersion: directoryVersion}
	for _, d := range devices {
		resp.Devices = append(resp.Devices, deviceToProto(d))
	}
	for _, r := range records {
		resp.Trusts = append(resp.Trusts, trustToProto(r))
	}
	checkpoint, err := s.signCheckpoint(userID, directoryVersion, 0)
	if err != nil {
		return nil, err
	}
	resp.Checkpoint = checkpoint
	return resp, nil
}

// RenameDevice renames a device the caller owns. It never changes trust.
func (s *deviceServer) RenameDevice(ctx context.Context, req *pbdevice.RenameDeviceReq) (*pbdevice.RenameDeviceResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" || req.DeviceName == "" {
		return nil, errs.ErrArgs.WrapMsg("deviceID and deviceName are required")
	}
	device, err := s.store.GetDevice(ctx, userID, req.DeviceID)
	if err != nil {
		return nil, err
	}
	if device.TrustState.IsTerminal() {
		return nil, errs.ErrNoPermission.WrapMsg("a revoked device cannot be renamed")
	}
	device.DeviceName = req.DeviceName
	if err := s.store.UpdateDevice(ctx, device); err != nil {
		return nil, err
	}
	return &pbdevice.RenameDeviceResp{Device: deviceToProto(device)}, nil
}

// ListDeviceLoginRecords returns the sign-in history of one device.
func (s *deviceServer) ListDeviceLoginRecords(ctx context.Context, req *pbdevice.ListDeviceLoginRecordsReq) (*pbdevice.ListDeviceLoginRecordsResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("deviceID is required")
	}
	limit := int(req.Limit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	records, hasMore, err := s.store.LoginRecords(ctx, userID, req.DeviceID, req.Since, limit)
	if err != nil {
		return nil, err
	}
	resp := &pbdevice.ListDeviceLoginRecordsResp{HasMore: hasMore}
	for _, r := range records {
		resp.Records = append(resp.Records, &pbdevice.DeviceLoginRecord{
			DeviceID:          r.DeviceID,
			LoggedInAt:        r.LoggedInAt,
			ApproximateRegion: r.ApproximateRegion,
			Platform:          pbdevice.DevicePlatform(r.Platform),
			Anomaly:           r.Anomaly,
			AnomalyReason:     r.AnomalyReason,
		})
	}
	return resp, nil
}

// GetDevicePolicy returns the account device policy and the current count.
func (s *deviceServer) GetDevicePolicy(ctx context.Context, req *pbdevice.GetDevicePolicyReq) (*pbdevice.GetDevicePolicyResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.UserID != "" && req.UserID != userID {
		return nil, errs.ErrNoPermission.WrapMsg("the device policy belongs to its own account only")
	}
	count, err := s.store.CountDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	return &pbdevice.GetDevicePolicyResp{Policy: s.policy(), CurrentDevices: int32(count)}, nil
}
