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

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// signCheckpoint signs a directory checkpoint with the independent server
// directory signing key.
//
// The checkpoint proves consistency and lets a client detect a rollback. It
// never grants trust in a device: a client must still verify every device
// signature and every authorization evidence itself. The Merkle root and the
// transparency proof stay empty until the key transparency implementation
// lands, and while they are empty the deployment must not claim to defend
// fully against a malicious server substituting public keys.
func (s *deviceServer) signCheckpoint(userID string, directoryVersion, sequence int64) (*pbdevice.DirectoryCheckpoint, error) {
	if len(s.dirKey) != ed25519.PrivateKeySize {
		return nil, errs.ErrInternalServer.WrapMsg("the directory signing key is not configured")
	}
	now := s.nowMs()
	input, err := e2eesig.DirectoryCheckpointSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: "",
		IssuedAt:    now,
		ExpiresAt:   0,
	}, directoryVersion, sequence, nil, s.dirKeyID)
	if err != nil {
		return nil, errs.ErrInternalServer.WrapMsg("cannot build the checkpoint signing input")
	}
	signature := ed25519.Sign(s.dirKey, input)
	return &pbdevice.DirectoryCheckpoint{
		DirectoryVersion:      directoryVersion,
		Sequence:              sequence,
		IssuedAt:              now,
		RootHash:              nil,
		Signature:             signature,
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		KeyID:                 s.dirKeyID,
		Transparency:          nil,
	}, nil
}

// PublishDirectoryEntry stores one public key directory entry.
//
// The entry must be signed by the device signing key that the server already
// holds for that device. The verification key is taken from stored state, never
// from the request, so a substituted public key cannot be published.
func (s *deviceServer) PublishDirectoryEntry(ctx context.Context, req *pbdevice.PublishDirectoryEntryReq) (*pbdevice.PublishDirectoryEntryResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	entry := req.GetEntry()
	if entry == nil || entry.DeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("an entry with a deviceID is required")
	}
	if err := requireEd25519(entry.SignatureAlgorithm, entry.SignatureInputVersion); err != nil {
		return nil, err
	}
	if entry.TenantID != s.tenantID() {
		return nil, errs.ErrNoPermission.WrapMsg("the entry is bound to another tenant")
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(entry.IssuedAt, entry.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the entry signature is outside its validity window")
	}

	device, err := s.store.GetDevice(ctx, userID, entry.DeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrNoPermission.WrapMsg("the device does not belong to this account")
		}
		return nil, err
	}
	if !device.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the device may not publish a directory entry")
	}
	if entry.KeyVersion != device.KeyVersion {
		return nil, errs.ErrArgs.WrapMsg("the entry key version does not match the stored one")
	}
	if !equalBytes(entry.SigningPublicKey, device.SigningPublicKey) {
		return nil, errs.ErrNoPermission.WrapMsg("the entry signing key does not match the stored one")
	}
	if !equalBytes(entry.IdentityPublicKey, device.IdentityPublicKey) {
		return nil, errs.ErrNoPermission.WrapMsg("the entry identity key does not match the stored one")
	}

	input, err := e2eesig.DirectoryEntrySigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    entry.IssuedAt,
		ExpiresAt:   entry.ExpiresAt,
	}, entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the directory entry signing input")
	}
	if err := e2eesig.VerifyEd25519(device.SigningPublicKey, input, entry.Signature); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the directory entry signature is invalid")
	}

	directoryVersion, err := s.store.NextDirectoryVersion(ctx, userID)
	if err != nil {
		return nil, err
	}
	sequence, err := s.store.NextSequence(ctx)
	if err != nil {
		return nil, err
	}

	record := &e2eestore.DirectoryEntry{
		UserID:                userID,
		DeviceID:              entry.DeviceID,
		IdentityPublicKey:     entry.IdentityPublicKey,
		SignedPreKey:          entry.SignedPreKey,
		SignedPreKeyID:        entry.SignedPreKeyID,
		Signature:             entry.Signature,
		ExpiresAt:             entry.ExpiresAt,
		DirectoryVersion:      directoryVersion,
		Sequence:              sequence,
		SigningPublicKey:      entry.SigningPublicKey,
		SignatureAlgorithm:    int32(entry.SignatureAlgorithm),
		MLSSignaturePublicKey: entry.MlsSignaturePublicKey,
		KeyVersion:            entry.KeyVersion,
		SignatureInputVersion: entry.SignatureInputVersion,
		TenantID:              entry.TenantID,
	}
	if err := s.store.UpsertDirectoryEntry(ctx, record); err != nil {
		if errors.Is(err, e2eestore.ErrConflict) {
			return nil, errs.ErrArgs.WrapMsg("a newer directory entry already exists")
		}
		return nil, err
	}
	return &pbdevice.PublishDirectoryEntryResp{DirectoryVersion: directoryVersion, Sequence: sequence}, nil
}

// GetDirectoryEntries returns the public key directory of an account.
//
// The directory holds public material only, so any authenticated caller may
// read it: a peer needs it to start a session. It never exposes trust records
// or login history.
func (s *deviceServer) GetDirectoryEntries(ctx context.Context, req *pbdevice.GetDirectoryEntriesReq) (*pbdevice.GetDirectoryEntriesResp, error) {
	if _, err := s.caller(ctx); err != nil {
		return nil, err
	}
	if req.UserID == "" {
		return nil, errs.ErrArgs.WrapMsg("userID is required")
	}
	limit := int(req.Limit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}

	entries, hasMore, err := s.store.DirectoryEntries(ctx, req.UserID, req.SinceSequence, limit)
	if err != nil {
		return nil, err
	}
	directoryVersion, err := s.store.DirectoryVersion(ctx, req.UserID)
	if err != nil {
		return nil, err
	}

	resp := &pbdevice.GetDirectoryEntriesResp{DirectoryVersion: directoryVersion, HasMore: hasMore}
	var lastSequence int64
	for _, e := range entries {
		resp.Entries = append(resp.Entries, &pbdevice.PublicKeyDirectoryEntry{
			DeviceID:              e.DeviceID,
			UserID:                e.UserID,
			IdentityPublicKey:     e.IdentityPublicKey,
			SignedPreKey:          e.SignedPreKey,
			SignedPreKeyID:        e.SignedPreKeyID,
			Signature:             e.Signature,
			ExpiresAt:             e.ExpiresAt,
			DirectoryVersion:      e.DirectoryVersion,
			Sequence:              e.Sequence,
			SigningPublicKey:      e.SigningPublicKey,
			SignatureAlgorithm:    pbdevice.SignatureAlgorithm(e.SignatureAlgorithm),
			MlsSignaturePublicKey: e.MLSSignaturePublicKey,
			KeyVersion:            e.KeyVersion,
			SignatureInputVersion: e.SignatureInputVersion,
			TenantID:              e.TenantID,
			IssuedAt:              0,
		})
		lastSequence = e.Sequence
	}
	checkpoint, err := s.signCheckpoint(req.UserID, directoryVersion, lastSequence)
	if err != nil {
		return nil, err
	}
	resp.Checkpoint = checkpoint
	return resp, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
