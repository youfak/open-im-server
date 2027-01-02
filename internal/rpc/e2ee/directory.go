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
	"github.com/openimsdk/tools/log"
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

// defaultMaxDirectoryEntryTTLMs is the longest lifetime a published entry may
// claim when the deployment does not configure one. It matches the key package
// default: an entry that would outlive it is refused instead of being kept
// indefinitely.
const defaultMaxDirectoryEntryTTLMs = int64(30 * 24 * 60 * 60 * 1000)

func (s *deviceServer) maxDirectoryEntryTTLMs() int64 {
	if s.config.RpcConfig.MaxDirectoryEntryTTLMs > 0 {
		return s.config.RpcConfig.MaxDirectoryEntryTTLMs
	}
	return defaultMaxDirectoryEntryTTLMs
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
	if entry.OperationID != "" && entry.OperationID != req.OperationID {
		// The signed header carries the operation of the publish request. An
		// entry that names another operation would be handed out with a value
		// the publisher never signed, so it is refused instead of stored.
		return nil, errs.ErrArgs.WrapMsg("the entry operation does not match the publish operation")
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(entry.IssuedAt, entry.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the entry signature is outside its validity window")
	}
	// The entry is handed to every peer that looks this account up, so its
	// lifetime is a deployment decision: a client may not choose a window of
	// its own, and an entry that never expires is refused.
	if entry.ExpiresAt <= 0 || entry.ExpiresAt-entry.IssuedAt > s.maxDirectoryEntryTTLMs() {
		return nil, errs.ErrArgs.WrapMsg("the entry must expire and must not outlive the configured directory entry lifetime")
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

	// What a peer can read for this device right now, before this publish. A
	// publish that only renews the lifetime of an entry which already
	// publishes the same identity changes nothing a peer can see, so the
	// peers are told only when the published view really changed.
	//
	// A read that fails is recorded and the publish goes on: the entry is
	// valid on its own, and the peers that are not told still read the
	// authoritative directory before every message they send or accept.
	publishedIdentity, wasPublished, publishedErr := s.publishedIdentityOf(ctx, userID, entry.DeviceID)
	if publishedErr != nil {
		log.ZWarn(ctx, "the published directory of the account could not be read; whether this publish changed what a peer can see is unknown and no peer is told",
			publishedErr, "userID", userID, "deviceID", entry.DeviceID)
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
		IssuedAt:              entry.IssuedAt,
		OperationID:           req.OperationID,
	}
	if err := s.store.UpsertDirectoryEntry(ctx, record); err != nil {
		if errors.Is(err, e2eestore.ErrConflict) {
			return nil, errs.ErrArgs.WrapMsg("a newer directory entry already exists")
		}
		return nil, err
	}

	// A device that was not published before, and a device that now publishes
	// another identity key, both change what every peer of this account can
	// read. They are told, so that their devices look at the directory
	// instead of waiting for the next message. A trigger that cannot be
	// handed over is recorded and never fails a publish that already took
	// effect.
	if publishedErr == nil && s.peerNotify != nil &&
		(!wasPublished || !equalBytes(publishedIdentity, entry.IdentityPublicKey)) {
		if err := s.peerNotify.NotifyPeerDirectoryChange(ctx, userID); err != nil {
			log.ZWarn(ctx, "the peers of the account could not be told that its directory changed; their devices fall back to the directory read they make for every message",
				err, "userID", userID)
		}
	}

	return &pbdevice.PublishDirectoryEntryResp{DirectoryVersion: directoryVersion, Sequence: sequence}, nil
}

// maxPublishedDirectoryPages bounds the pages one account is read in when the
// published identity of one of its devices is looked up.
const maxPublishedDirectoryPages = 32

// publishedIdentityOf returns the identity public key a peer can read for one
// device of the account right now, and whether the device is published at all.
//
// The store keeps one entry per device, so the entry of a device is found by
// reading the pages of the account.
//
// The trust state is deliberately not consulted: what is compared is what the
// store holds. A device whose entry never left the store but which could not
// act for a while is therefore not announced again when it publishes, and a
// peer that recorded it as gone is not told that it is back. That gap is
// recorded; a peer still reads the authoritative directory before every
// message it sends or accepts.
func (s *deviceServer) publishedIdentityOf(ctx context.Context, userID, deviceID string) ([]byte, bool, error) {
	var since int64
	for page := 0; page < maxPublishedDirectoryPages; page++ {
		entries, hasMore, err := s.store.DirectoryEntries(ctx, userID, since, maxPageLimit)
		if err != nil {
			return nil, false, err
		}
		for _, e := range entries {
			if e == nil {
				continue
			}
			if e.Sequence > since {
				since = e.Sequence
			}
			if e.DeviceID == deviceID {
				return e.IdentityPublicKey, true, nil
			}
		}
		if !hasMore {
			return nil, false, nil
		}
	}
	return nil, false, errs.ErrInternalServer.WrapMsg("the directory of the account does not fit in the page budget")
}

// directoryReadAttempts bounds how often a directory read is repeated while
// the directory keeps changing under it.
const directoryReadAttempts = 3

// GetDirectoryEntries returns the public key directory of an account.
//
// The directory holds public material only, so any authenticated caller may
// read it: a peer needs it to start a session. It never exposes trust records
// or login history.
//
// Only devices that may take part in encrypted communication are handed out.
// A device that may no longer act leaves the directory, and nothing about why
// it left is handed out with it: a reader learns which devices may be reached,
// never what the server thinks of them. The page and the directory version it
// belongs to are read as one view, so a reader never receives a page and a
// checkpoint that never described the same state.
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

	var (
		entries          []*e2eestore.DirectoryEntry
		hasMore          bool
		directoryVersion int64
	)
	for attempt := 0; ; attempt++ {
		before, err := s.store.DirectoryVersion(ctx, req.UserID)
		if err != nil {
			return nil, err
		}
		entries, hasMore, err = s.store.DirectoryEntries(ctx, req.UserID, req.SinceSequence, limit)
		if err != nil {
			return nil, err
		}
		after, err := s.store.DirectoryVersion(ctx, req.UserID)
		if err != nil {
			return nil, err
		}
		if before == after {
			directoryVersion = after
			break
		}
		if attempt+1 >= directoryReadAttempts {
			return nil, errs.ErrArgs.WrapMsg("the directory changed while it was read; retry")
		}
	}

	// A device that may no longer act is not published. The trust state, the
	// reason of a change and the login history stay inside the server.
	devices, err := s.store.ListDevices(ctx, req.UserID)
	if err != nil {
		return nil, err
	}
	eligible := make(map[string]struct{}, len(devices))
	for _, d := range devices {
		if d.TrustState.CanAct() {
			eligible[d.DeviceID] = struct{}{}
		}
	}

	resp := &pbdevice.GetDirectoryEntriesResp{DirectoryVersion: directoryVersion, HasMore: hasMore}
	// The cursor advances over every entry the page was read from, including
	// the ones that left the directory, so a reader never re-reads a page it
	// already consumed and never concludes that it holds the whole directory.
	lastSequence := req.SinceSequence
	for _, e := range entries {
		if e.Sequence > lastSequence {
			lastSequence = e.Sequence
		}
		if _, ok := eligible[e.DeviceID]; !ok {
			continue
		}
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
			IssuedAt:              e.IssuedAt,
			OperationID:           e.OperationID,
		})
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
