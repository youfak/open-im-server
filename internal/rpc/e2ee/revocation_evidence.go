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
	"sort"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
)

// maxRevocationReasonBytes bounds the free text of a revocation.
//
// The reason is inside the signed bytes and is handed to every caller that
// reads the evidence, so an unbounded reason would let a client store and
// publish arbitrary text through the evidence log.
const maxRevocationReasonBytes = 512

// sortRevocationTargets orders the devices of one operation by identifier, so
// the stored evidence and the notices are always in the same order.
func sortRevocationTargets(targets []e2eestore.RevocationTarget) {
	sort.Slice(targets, func(i, j int) bool { return targets[i].DeviceID < targets[j].DeviceID })
}

// revocationNotice builds the evidence of one revoked device.
//
// It carries the signed header as well as the signature, so a verifier can
// rebuild the device.revoke signing input from the notice alone and check it
// against the signing key of the revoking device.
func revocationNotice(r *e2eestore.Revocation, target e2eestore.RevocationTarget) *pbdevice.DeviceRevocationNotice {
	return &pbdevice.DeviceRevocationNotice{
		UserID:                   r.UserID,
		DeviceID:                 r.SignedTargetDeviceID,
		RevokedAt:                r.RevokedAt,
		Reason:                   r.Reason,
		TrustVersion:             target.TrustVersion,
		RevokeAllOtherDevices:    r.RevokeAllOtherDevices,
		RevokesTrust:             r.RevokesTrust,
		DirectoryVersion:         r.DirectoryVersion,
		RevokedByDeviceID:        r.RevokedByDeviceID,
		RevocationSignature:      r.Signature,
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm(r.SignatureAlgorithm),
		SignatureInputVersion:    r.SignatureInputVersion,
		TenantID:                 r.TenantID,
		OperationID:              r.OperationID,
		IssuedAt:                 r.IssuedAt,
		ExpiresAt:                r.ExpiresAt,
		ExpectedDirectoryVersion: r.ExpectedDirectoryVersion,
		AuthorizingKeyVersion:    r.AuthorizingKeyVersion,
		RevokedDeviceID:          target.DeviceID,
	}
}

// revocationNotices returns one notice per device the operation actually
// revoked. An operation that changed nothing returns none: it proves nothing.
func revocationNotices(r *e2eestore.Revocation) []*pbdevice.DeviceRevocationNotice {
	if len(r.Targets) == 0 {
		return nil
	}
	out := make([]*pbdevice.DeviceRevocationNotice, 0, len(r.Targets))
	for _, target := range r.Targets {
		out = append(out, revocationNotice(r, target))
	}
	return out
}

// operationNotice returns the notice of the operation as a whole: the notice
// of the device the request named when that device actually changed, and
// otherwise a notice that names no device, because an operation that left that
// device untouched proves nothing about it.
func operationNotice(r *e2eestore.Revocation, notices []*pbdevice.DeviceRevocationNotice) *pbdevice.DeviceRevocationNotice {
	for _, n := range notices {
		if n.RevokedDeviceID == r.SignedTargetDeviceID {
			return n
		}
	}
	return revocationNotice(r, e2eestore.RevocationTarget{})
}

// ListDeviceRevocations returns the signed revocation evidence of an account.
//
// The evidence is readable by any authenticated caller, exactly like the public
// key directory: a peer needs it to decide whether a device of another account
// may still take part in a conversation. It carries no trust record, no login
// history and no key material.
//
// A notice is only a trigger. Removing a device because the server said so, or
// because the device left the directory, is forbidden: the caller must verify
// the signature of the revoking device first.
//
// The cursor rule matters. A caller advances its cursor to the highest
// directory version present in the notices, never to directoryVersion alone:
// the evidence of a version is written after the version is reserved, so a
// reader can briefly observe a version whose evidence is not there yet.
func (s *deviceServer) ListDeviceRevocations(ctx context.Context, req *pbdevice.ListDeviceRevocationsReq) (*pbdevice.ListDeviceRevocationsResp, error) {
	if _, err := s.caller(ctx); err != nil {
		return nil, err
	}
	if req.UserID == "" {
		return nil, errs.ErrArgs.WrapMsg("userID is required")
	}
	if req.SinceDirectoryVersion < 0 {
		return nil, errs.ErrArgs.WrapMsg("sinceDirectoryVersion must not be negative")
	}
	limit := int(req.Limit)
	if limit <= 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}

	// The page and the directory version it belongs to are read as one view,
	// so a reader never receives evidence and a checkpoint that never
	// described the same state.
	var (
		records          []*e2eestore.Revocation
		hasMore          bool
		directoryVersion int64
	)
	for attempt := 0; ; attempt++ {
		before, err := s.store.DirectoryVersion(ctx, req.UserID)
		if err != nil {
			return nil, err
		}
		records, hasMore, err = s.store.Revocations(ctx, req.UserID, req.SinceDirectoryVersion, limit)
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

	resp := &pbdevice.ListDeviceRevocationsResp{DirectoryVersion: directoryVersion, HasMore: hasMore}
	for _, record := range records {
		resp.Notices = append(resp.Notices, revocationNotices(record)...)
	}
	checkpoint, err := s.signCheckpoint(req.UserID, directoryVersion, 0)
	if err != nil {
		return nil, err
	}
	resp.Checkpoint = checkpoint
	return resp, nil
}
