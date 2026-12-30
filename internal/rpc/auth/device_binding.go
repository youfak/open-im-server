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
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbauth "github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/tools/errs"
)

// verifyDeviceForToken verifies the device proof of a token request.
//
// The proof is an Ed25519 signature by the device signing key over the
// canonical CBOR token binding input. The verification key is taken from stored
// state, never from the request, so a substituted public key cannot obtain a
// bound token.
func (s *authServer) verifyDeviceForToken(ctx context.Context, req *pbauth.GetUserTokenReq) (*e2eestore.Device, error) {
	if s.deviceStore == nil {
		return nil, errs.ErrNoPermission.WrapMsg("device binding is not available")
	}
	if err := e2eesig.RequireAlgorithmAndVersion(e2eesig.SignatureAlgorithmEd25519, req.DeviceSignatureInputVersion); err != nil {
		return nil, errs.ErrArgs.WrapMsg("unsupported device signature input version")
	}
	device, err := s.deviceStore.GetDevice(ctx, req.UserID, req.DeviceID)
	if err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("unknown device")
	}
	if !device.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the device may not obtain a token")
	}
	if device.KeyVersion != req.DeviceKeyVersion {
		return nil, errs.ErrArgs.WrapMsg("the device key version does not match")
	}

	now := time.Now().UnixMilli()
	if err := e2eesig.ValidateSignatureWindow(req.DeviceProofIssuedAt, req.DeviceProofExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the device proof is outside its validity window")
	}

	input, err := e2eesig.TokenBindingSigningInput(e2eesig.Header{
		TenantID:    s.config.Share.TenantID,
		UserID:      req.UserID,
		OperationID: req.OperationID,
		IssuedAt:    req.DeviceProofIssuedAt,
		ExpiresAt:   req.DeviceProofExpiresAt,
	}, req.DeviceID, int64(req.PlatformID), req.DeviceKeyVersion)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the token binding signing input")
	}
	if err := e2eesig.VerifyEd25519(device.SigningPublicKey, input, req.DeviceProof); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the device proof is invalid")
	}
	return device, nil
}
