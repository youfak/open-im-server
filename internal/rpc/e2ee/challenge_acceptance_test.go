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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// acceptDefaultChallengeTTLMs is the documented fallback of the authorization
// challenge lifetime: five minutes when the deployment configures none.
const acceptDefaultChallengeTTLMs = int64(5 * 60 * 1000)

// TestChallengeTTLFallsBackToTheDefaultWindow pins that a deployment without a
// configured challenge lifetime still issues short lived challenges, and that a
// configured lifetime is honoured exactly.
func TestChallengeTTLFallsBackToTheDefaultWindow(t *testing.T) {
	cases := []struct {
		name       string
		configured int64
		want       int64
	}{
		{name: "unset falls back to five minutes", configured: 0, want: acceptDefaultChallengeTTLMs},
		{name: "configured lifetime is honoured", configured: 60000, want: 60000},
		{name: "a non positive lifetime falls back as well", configured: -1, want: acceptDefaultChallengeTTLMs},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := acceptEnv(t, func(cfg *config.E2EE) { cfg.ChallengeTTLMs = tc.configured })
			first := newTestDevice(t, "user-1", "device-1", 1)
			second := newTestDevice(t, "user-1", "device-2", 2)

			env.register(t, first, "op-1")
			pending := env.register(t, second, "op-2")
			if pending.Challenge == nil {
				t.Fatal("a later device must receive an authorization challenge")
			}
			if pending.Challenge.IssuedAt != env.now {
				t.Fatalf("challenge issuedAt = %d, want %d", pending.Challenge.IssuedAt, env.now)
			}
			if got := pending.Challenge.ExpiresAt - pending.Challenge.IssuedAt; got != tc.want {
				t.Fatalf("challenge lifetime = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestAuthorizeRejectsAnUnknownChallengeID pins that a correctly signed
// authorization for a challenge this deployment never issued is reported as a
// rejection and creates nothing.
func TestAuthorizeRejectsAnUnknownChallengeID(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, first, "op-1")

	unissued := &pbdevice.DeviceAuthChallenge{
		ChallengeID:                     "challenge-that-was-never-issued",
		UserID:                          "user-1",
		RequestingDeviceID:              "device-2",
		RequestingPublicKey:             bytesOf(0x21, 32),
		RequestingSigningPublicKey:      bytesOf(0x22, ed25519.PublicKeySize),
		RequestingMLSSignaturePublicKey: bytesOf(0x23, 32),
		Nonce:                           bytesOf(0x24, 32),
		SessionID:                       "session-that-was-never-issued",
		KeyVersion:                      1,
	}

	resp, err := env.authorize(t, first, unissued, "op-2")
	if err != nil {
		t.Fatalf("an unknown challenge is a rejection, not a transport error: %v", err)
	}
	if resp.Result == nil || resp.Result.Approved {
		t.Fatalf("an unknown challenge must never authorize a device: %+v", resp.Result)
	}
	if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_REJECTED {
		t.Fatalf("outcome = %v, want REJECTED", resp.Result.Outcome)
	}
	if resp.Result.Reason != "unknown challenge" {
		t.Fatalf("reason = %q, want %q", resp.Result.Reason, "unknown challenge")
	}
	if _, err := env.store.GetDevice(context.Background(), "user-1", "device-2"); !errors.Is(err, e2eestore.ErrNotFound) {
		t.Fatalf("an unknown challenge must not create a device, got %v", err)
	}
}

// TestAuthorizeAcceptsAChallengeAtItsExpiryAndRejectsOneMillisecondAfter pins
// the exact boundary of the single-use challenge at the RPC surface: consuming
// it at now == expiresAt succeeds, one millisecond later it is EXPIRED and the
// device stays pending.
func TestAuthorizeAcceptsAChallengeAtItsExpiryAndRejectsOneMillisecondAfter(t *testing.T) {
	t.Run("consumed exactly at the expiry", func(t *testing.T) {
		env := newTestEnv(t)
		first := newTestDevice(t, "user-1", "device-1", 1)
		second := newTestDevice(t, "user-1", "device-2", 2)
		env.register(t, first, "op-1")
		pending := env.register(t, second, "op-2")
		if pending.Challenge == nil {
			t.Fatal("a later device must receive an authorization challenge")
		}

		env.now = pending.Challenge.ExpiresAt
		resp, err := env.authorize(t, first, pending.Challenge, "op-3")
		if err != nil {
			t.Fatalf("AuthorizeDevice: %v", err)
		}
		if resp.Result == nil || !resp.Result.Approved {
			t.Fatalf("a challenge consumed exactly at its expiry must still be accepted: %+v", resp.Result)
		}
		device := acceptDeviceState(t, env, "user-1", second.deviceID)
		if device.TrustState != e2eestore.TrustStateTrusted {
			t.Fatalf("trust state = %v, want TRUSTED", device.TrustState)
		}
	})

	t.Run("one millisecond after the expiry", func(t *testing.T) {
		env := newTestEnv(t)
		first := newTestDevice(t, "user-1", "device-1", 1)
		second := newTestDevice(t, "user-1", "device-2", 2)
		env.register(t, first, "op-1")
		pending := env.register(t, second, "op-2")
		if pending.Challenge == nil {
			t.Fatal("a later device must receive an authorization challenge")
		}

		env.now = pending.Challenge.ExpiresAt + 1
		resp, err := env.authorize(t, first, pending.Challenge, "op-3")
		if err != nil {
			t.Fatalf("AuthorizeDevice: %v", err)
		}
		if resp.Result == nil || resp.Result.Approved {
			t.Fatalf("a challenge expired by one millisecond must never authorize a device: %+v", resp.Result)
		}
		if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_EXPIRED {
			t.Fatalf("outcome = %v, want EXPIRED", resp.Result.Outcome)
		}
		if resp.Result.Reason != "the challenge expired" {
			t.Fatalf("reason = %q, want %q", resp.Result.Reason, "the challenge expired")
		}
		if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
			t.Fatalf("trust state = %v, want PENDING", device.TrustState)
		}
		stored, err := env.store.GetChallenge(context.Background(), pending.Challenge.ChallengeID)
		if err != nil {
			t.Fatalf("GetChallenge: %v", err)
		}
		if stored.Consumed {
			t.Fatal("a challenge refused as expired must not be marked consumed")
		}
	})
}

// TestAuthorizeRejectsAnAuthorizationOutsideItsValidityWindow pins that an
// authorization signature that has expired or that claims an issue time far in
// the future is refused before anything is consumed.
func TestAuthorizeRejectsAnAuthorizationOutsideItsValidityWindow(t *testing.T) {
	cases := []struct {
		name         string
		authorizedAt int64
		expiresAt    int64
	}{
		{name: "the signature has already expired", authorizedAt: testNow - 120000, expiresAt: testNow - 60000},
		{name: "the signature is issued too far in the future", authorizedAt: testNow + 6*60*1000, expiresAt: testNow + 7*60*1000},
		{name: "the signature carries no issue time", authorizedAt: 0, expiresAt: testNow + 60000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			first := newTestDevice(t, "user-1", "device-1", 1)
			second := newTestDevice(t, "user-1", "device-2", 2)
			env.register(t, first, "op-1")
			pending := env.register(t, second, "op-2")
			if pending.Challenge == nil {
				t.Fatal("a later device must receive an authorization challenge")
			}

			const opID = "op-window"
			input, err := e2eesig.AuthorizeSigningInput(e2eesig.Header{
				TenantID:    "tenant-1",
				UserID:      "user-1",
				OperationID: opID,
				IssuedAt:    tc.authorizedAt,
				ExpiresAt:   tc.expiresAt,
			}, first.deviceID, pending.Challenge.RequestingDeviceID,
				pending.Challenge.RequestingSigningPublicKey, pending.Challenge.RequestingPublicKey,
				pending.Challenge.RequestingMLSSignaturePublicKey, pending.Challenge.KeyVersion,
				pending.Challenge.ChallengeID, pending.Challenge.Nonce, pending.Challenge.SessionID,
				pending.Challenge.DirectoryVersion)
			if err != nil {
				t.Fatalf("build authorization input: %v", err)
			}

			resp, err := env.server.AuthorizeDevice(ctxFor("user-1"), &pbdevice.AuthorizeDeviceReq{
				Authorization: &pbdevice.DeviceAuthorizationReq{
					ChallengeID:            pending.Challenge.ChallengeID,
					AuthorizingDeviceID:    first.deviceID,
					AuthorizationSignature: ed25519.Sign(first.signingKey, input),
					AuthorizedAt:           tc.authorizedAt,
					Method:                 pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_TRUSTED_DEVICE,
					SignatureAlgorithm:     pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
					SignatureInputVersion:  e2eesig.SignatureInputVersion,
					ExpiresAt:              tc.expiresAt,
				},
				OperationID: opID,
			})
			acceptRequireCode(t, "an authorization outside its validity window", err, errs.ErrNoPermission,
				"the authorization signature is outside its validity window")
			if resp != nil {
				t.Fatalf("a refused authorization must not report a result: %+v", resp)
			}

			stored, err := env.store.GetChallenge(context.Background(), pending.Challenge.ChallengeID)
			if err != nil {
				t.Fatalf("GetChallenge: %v", err)
			}
			if stored.Consumed {
				t.Fatal("a refused authorization must not consume the challenge")
			}
			if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
				t.Fatalf("trust state = %v, want PENDING", device.TrustState)
			}
		})
	}
}

// TestAuthorizeRefusesAnyMethodOtherThanTrustedDevice pins that this build
// never records a recovery or backup method as a trusted-device approval, and
// that such an attempt consumes nothing.
func TestAuthorizeRefusesAnyMethodOtherThanTrustedDevice(t *testing.T) {
	env := newTestEnv(t)
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	env.register(t, first, "op-1")
	pending := env.register(t, second, "op-2")
	if pending.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}

	methods := []pbdevice.DeviceAuthorizationMethod{
		pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_UNSPECIFIED,
		pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_RECOVERY_KEY,
		pbdevice.DeviceAuthorizationMethod_DEVICE_AUTHORIZATION_METHOD_ENCRYPTED_BACKUP,
	}
	for _, method := range methods {
		resp, err := env.server.AuthorizeDevice(ctxFor("user-1"), &pbdevice.AuthorizeDeviceReq{
			Authorization: &pbdevice.DeviceAuthorizationReq{
				ChallengeID:            pending.Challenge.ChallengeID,
				AuthorizingDeviceID:    first.deviceID,
				AuthorizationSignature: bytesOf(0x01, ed25519.SignatureSize),
				AuthorizedAt:           env.now,
				Method:                 method,
				SignatureAlgorithm:     pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
				SignatureInputVersion:  e2eesig.SignatureInputVersion,
				ExpiresAt:              env.now + 60000,
			},
			OperationID: "op-method",
		})
		if err != nil {
			t.Fatalf("method %v: %v", method, err)
		}
		if resp.Result == nil || resp.Result.Approved {
			t.Fatalf("method %v must never authorize a device: %+v", method, resp.Result)
		}
		if resp.Result.Outcome != pbdevice.DeviceAuthorizationOutcome_DEVICE_AUTHORIZATION_OUTCOME_NOT_AUTHORIZED_TO_APPROVE {
			t.Fatalf("method %v outcome = %v, want NOT_AUTHORIZED_TO_APPROVE", method, resp.Result.Outcome)
		}
		if resp.Result.Reason != "only a trusted device may authorize in this build" {
			t.Fatalf("method %v reason = %q, want %q", method, resp.Result.Reason,
				"only a trusted device may authorize in this build")
		}
	}

	stored, err := env.store.GetChallenge(context.Background(), pending.Challenge.ChallengeID)
	if err != nil {
		t.Fatalf("GetChallenge: %v", err)
	}
	if stored.Consumed {
		t.Fatal("a refused method must not consume the challenge")
	}
	if device := acceptDeviceState(t, env, "user-1", second.deviceID); device.TrustState != e2eestore.TrustStatePending {
		t.Fatalf("trust state = %v, want PENDING", device.TrustState)
	}
}
