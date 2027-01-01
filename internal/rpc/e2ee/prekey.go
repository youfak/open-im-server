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
	"errors"
	"sync"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// Key package inventory (T2.5, AGENTS.md section 36).
//
// The server holds only public material and the claim state. It never
// interprets the package bytes, and it never sees a private key.
//
// The rules that matter here:
//   - only a device that may act uploads, and only for itself;
//   - every package is signed by the device signing key that the server
//     already holds, never by a key named in the request;
//   - one-time material is claimed atomically per operation ID: a retry of
//     the same operation returns the same package, two different operations
//     never receive the same package, and a claimed package never returns to
//     the pool;
//   - an unauthorized device never receives key material, so the requester
//     signs as well and must itself be allowed to act;
//   - exhaustion is a recoverable state. It is never a reason to fall back to
//     plaintext.

const (
	defaultMaxKeyPackagesPerDevice = 200
	defaultMaxKeyPackagesPerUpload = 100
	defaultMaxKeyPackageBytes      = 8192
	// defaultMaxKeyPackageTTLMs is 30 days. Material that would outlive it is
	// refused instead of being stored indefinitely.
	defaultMaxKeyPackageTTLMs      = int64(30 * 24 * 60 * 60 * 1000)
	defaultKeyPackageLowWatermark  = 10
	defaultKeyPackageUploadsPerMin = 60
	defaultKeyPackageFetchesPerMin = 120
)

func (s *deviceServer) keyPackageLimits() (perDevice, perUpload, maxBytes int, maxTTLMs int64, lowWatermark int) {
	c := s.config.RpcConfig
	perDevice = c.MaxKeyPackagesPerDevice
	if perDevice <= 0 {
		perDevice = defaultMaxKeyPackagesPerDevice
	}
	perUpload = c.MaxKeyPackagesPerUpload
	if perUpload <= 0 {
		perUpload = defaultMaxKeyPackagesPerUpload
	}
	maxBytes = c.MaxKeyPackageBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxKeyPackageBytes
	}
	maxTTLMs = c.MaxKeyPackageTTLMs
	if maxTTLMs <= 0 {
		maxTTLMs = defaultMaxKeyPackageTTLMs
	}
	lowWatermark = c.KeyPackageLowWatermark
	if lowWatermark <= 0 {
		lowWatermark = defaultKeyPackageLowWatermark
	}
	return perDevice, perUpload, maxBytes, maxTTLMs, lowWatermark
}

// supportedSuite reports whether the deployment speaks a cipher suite. An
// unknown suite is refused; it is never downgraded to another one.
func (s *deviceServer) supportedSuite(suite string) bool {
	for _, known := range s.config.RpcConfig.SupportedCipherSuites {
		if known == suite {
			return true
		}
	}
	return false
}

// keyPackageLimiter is a fixed window per-device limiter.
//
// It exists so one device cannot drain or flood the inventory. It is process
// local: a deployment that runs several instances needs a shared limiter, which
// is recorded as a known gap rather than silently assumed.
type keyPackageLimiter struct {
	mu      sync.Mutex
	window  int64
	limit   int
	counts  map[string]int
	started int64
}

func newKeyPackageLimiter(limit int, nowMs int64) *keyPackageLimiter {
	return &keyPackageLimiter{
		window:  60 * 1000,
		limit:   limit,
		counts:  make(map[string]int),
		started: nowMs,
	}
}

// allow reports whether one more request is permitted for key in the window.
func (l *keyPackageLimiter) allow(key string, nowMs int64) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if nowMs-l.started >= l.window {
		l.counts = make(map[string]int)
		l.started = nowMs
	}
	if l.counts[key] >= l.limit {
		return false
	}
	l.counts[key]++
	return true
}

func (s *deviceServer) uploadLimiter(nowMs int64) *keyPackageLimiter {
	limit := s.config.RpcConfig.KeyPackageUploadsPerMinute
	if limit <= 0 {
		limit = defaultKeyPackageUploadsPerMin
	}
	s.limiterMu.Lock()
	defer s.limiterMu.Unlock()
	if s.uploadLimit == nil {
		s.uploadLimit = newKeyPackageLimiter(limit, nowMs)
	}
	return s.uploadLimit
}

func (s *deviceServer) fetchLimiter(nowMs int64) *keyPackageLimiter {
	limit := s.config.RpcConfig.KeyPackageFetchesPerMinute
	if limit <= 0 {
		limit = defaultKeyPackageFetchesPerMin
	}
	s.limiterMu.Lock()
	defer s.limiterMu.Unlock()
	if s.fetchLimit == nil {
		s.fetchLimit = newKeyPackageLimiter(limit, nowMs)
	}
	return s.fetchLimit
}

// UploadKeyPackages stores public key material for one device.
//
// Only the device itself may upload, and only while it may act. Every package
// is verified against the stored signing key, so a substituted public key or a
// package signed for another device, suite or purpose is refused.
func (s *deviceServer) UploadKeyPackages(ctx context.Context, req *pbdevice.UploadKeyPackagesReq) (*pbdevice.UploadKeyPackagesResp, error) {
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.DeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("deviceID is required")
	}
	if req.OperationID == "" {
		return nil, errs.ErrArgs.WrapMsg("operationID is required")
	}
	perDevice, perUpload, maxBytes, maxTTLMs, _ := s.keyPackageLimits()
	if len(req.KeyPackages) == 0 {
		return nil, errs.ErrArgs.WrapMsg("at least one key package is required")
	}
	if len(req.KeyPackages) > perUpload {
		return nil, errs.ErrArgs.WrapMsg("too many key packages in one upload", "limit", perUpload)
	}

	now := s.nowMs()
	device, err := s.store.GetDevice(ctx, userID, req.DeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrNoPermission.WrapMsg("the device does not belong to this account")
		}
		return nil, err
	}
	if !device.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the device may not upload key material")
	}
	if !s.uploadLimiter(now).allow(userID+"/"+req.DeviceID, now) {
		return nil, errs.ErrNoPermission.WrapMsg("too many uploads from this device; retry later")
	}

	stored, err := s.store.CountAvailableKeyPackages(ctx, userID, req.DeviceID, now)
	if err != nil {
		return nil, err
	}

	resp := &pbdevice.UploadKeyPackagesResp{}
	seen := make(map[string]bool, len(req.KeyPackages))

	for _, pkg := range req.KeyPackages {
		reason := s.validateUploadedPackage(device, req, pkg, now, maxBytes, maxTTLMs, seen)
		if reason == "" && stored >= perDevice {
			reason = "the inventory of this device is full"
		}
		if reason != "" {
			resp.Rejected++
			resp.Rejections = append(resp.Rejections, &pbdevice.KeyPackageRejection{
				KeyPackageID: pkg.GetKeyPackageID(),
				Reason:       reason,
			})
			continue
		}
		seen[pkg.GetKeyPackageID()] = true

		record := &e2eestore.KeyPackage{
			UserID:                userID,
			DeviceID:              req.DeviceID,
			KeyPackageID:          pkg.GetKeyPackageID(),
			Protocol:              pkg.GetProtocol(),
			CipherSuite:           pkg.GetCipherSuite(),
			OneTime:               pkg.GetOneTime(),
			Material:              append([]byte(nil), pkg.GetKeyPackage()...),
			IssuedAt:              pkg.GetIssuedAt(),
			ExpiresAt:             pkg.GetExpiresAt(),
			KeyVersion:            pkg.GetKeyVersion(),
			Signature:             append([]byte(nil), pkg.GetSignature()...),
			SignatureAlgorithm:    int32(pkg.GetSignatureAlgorithm()),
			SignatureInputVersion: pkg.GetSignatureInputVersion(),
			TenantID:              pkg.GetTenantID(),
			UploadOperationID:     req.OperationID,
			UploadedAt:            now,
		}
		if err := s.store.InsertKeyPackage(ctx, record); err != nil {
			if errors.Is(err, e2eestore.ErrDuplicate) {
				resp.Rejected++
				resp.Rejections = append(resp.Rejections, &pbdevice.KeyPackageRejection{
					KeyPackageID: pkg.GetKeyPackageID(),
					Reason:       "a package with this identifier already exists",
				})
				continue
			}
			return nil, err
		}
		stored++
		resp.Accepted++
	}

	remaining, err := s.store.CountAvailableKeyPackages(ctx, userID, req.DeviceID, now)
	if err != nil {
		return nil, err
	}
	resp.Remaining = int32(remaining)

	log.ZInfo(ctx, "key packages uploaded", "userID", userID, "deviceID", req.DeviceID,
		"accepted", resp.Accepted, "rejected", resp.Rejected, "remaining", resp.Remaining)
	return resp, nil
}

// validateUploadedPackage returns an empty string when the package may be
// stored, and a short reason otherwise.
func (s *deviceServer) validateUploadedPackage(device *e2eestore.Device, req *pbdevice.UploadKeyPackagesReq, pkg *pbdevice.KeyPackage, now int64, maxBytes int, maxTTLMs int64, seen map[string]bool) string {
	if pkg == nil {
		return "an empty package"
	}
	if pkg.GetKeyPackageID() == "" {
		return "keyPackageID is required"
	}
	if seen[pkg.GetKeyPackageID()] {
		return "duplicate keyPackageID in this upload"
	}
	if pkg.GetDeviceID() != req.DeviceID {
		return "the package belongs to another device"
	}
	if len(pkg.GetKeyPackage()) == 0 {
		return "the package carries no material"
	}
	if len(pkg.GetKeyPackage()) > maxBytes {
		return "the package is larger than the configured limit"
	}
	if pkg.GetProtocol() == "" {
		return "protocol is required"
	}
	if !s.supportedSuite(pkg.GetCipherSuite()) {
		return "unsupported cipher suite"
	}
	if pkg.GetTenantID() != s.tenantID() {
		return "the package is bound to another tenant"
	}
	if pkg.GetOperationID() != "" && pkg.GetOperationID() != req.OperationID {
		// The signed header carries the operation of the upload request. A
		// package that names another operation would be handed out with a
		// value the uploader never signed.
		return "the package operation does not match the upload operation"
	}
	if pkg.GetKeyVersion() != device.KeyVersion {
		return "the package key version does not match the stored one"
	}
	if pkg.GetExpiresAt() <= now {
		return "the package is already expired"
	}
	if pkg.GetExpiresAt()-pkg.GetIssuedAt() > maxTTLMs {
		return "the package would outlive the configured maximum lifetime"
	}
	if err := requireEd25519(pkg.GetSignatureAlgorithm(), pkg.GetSignatureInputVersion()); err != nil {
		return "unsupported signature algorithm or input version"
	}
	if err := e2eesig.ValidateSignatureWindow(pkg.GetIssuedAt(), pkg.GetExpiresAt(), now); err != nil {
		return "the package signature is outside its validity window"
	}

	input, err := e2eesig.KeyPackageSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      device.UserID,
		OperationID: req.OperationID,
		IssuedAt:    pkg.GetIssuedAt(),
		ExpiresAt:   pkg.GetExpiresAt(),
	}, req.DeviceID, pkg.GetKeyPackageID(), pkg.GetProtocol(), pkg.GetCipherSuite(),
		pkg.GetOneTime(), pkg.GetKeyPackage(), pkg.GetKeyVersion())
	if err != nil {
		return "the package signing input cannot be built"
	}
	// The verification key always comes from stored state.
	if err := e2eesig.VerifyEd25519(device.SigningPublicKey, input, pkg.GetSignature()); err != nil {
		return "the package signature is invalid"
	}
	return ""
}

// FetchKeyPackage consumes one key package of another device.
//
// The requester must be a device of the calling account that may act, and it
// proves that by signing the request. A device that is not authorized never
// receives key material.
func (s *deviceServer) FetchKeyPackage(ctx context.Context, req *pbdevice.FetchKeyPackageReq) (*pbdevice.FetchKeyPackageResp, error) {
	callerID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.UserID == "" || req.DeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("userID and deviceID are required")
	}
	if req.OperationID == "" {
		return nil, errs.ErrArgs.WrapMsg("operationID is required")
	}
	if req.RequesterDeviceID == "" {
		return nil, errs.ErrArgs.WrapMsg("requesterDeviceID is required")
	}
	if req.Protocol == "" {
		return nil, errs.ErrArgs.WrapMsg("protocol is required")
	}
	if !s.supportedSuite(req.CipherSuite) {
		return nil, errs.ErrArgs.WrapMsg("unsupported cipher suite")
	}
	if err := requireEd25519(req.SignatureAlgorithm, req.SignatureInputVersion); err != nil {
		return nil, err
	}

	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(req.IssuedAt, req.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the fetch signature is outside its validity window")
	}

	requester, err := s.store.GetDevice(ctx, callerID, req.RequesterDeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrNoPermission.WrapMsg("the requesting device does not belong to this account")
		}
		return nil, err
	}
	if !requester.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the requesting device may not receive key material")
	}
	if requester.KeyVersion != req.RequesterKeyVersion {
		return nil, errs.ErrArgs.WrapMsg("the requester key version does not match the stored one")
	}

	target, err := s.store.GetDevice(ctx, req.UserID, req.DeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrArgs.WrapMsg("the target device does not exist")
		}
		return nil, err
	}
	if !target.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the target device may not offer key material")
	}

	input, err := e2eesig.KeyPackageFetchSigningInput(e2eesig.Header{
		TenantID:    s.tenantID(),
		UserID:      callerID,
		OperationID: req.OperationID,
		IssuedAt:    req.IssuedAt,
		ExpiresAt:   req.ExpiresAt,
	}, req.RequesterDeviceID, req.UserID, req.DeviceID, req.Protocol, req.CipherSuite,
		req.OneTime, req.RequesterKeyVersion)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the fetch signing input")
	}
	if err := e2eesig.VerifyEd25519(requester.SigningPublicKey, input, req.Signature); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the fetch signature is invalid")
	}

	if !s.fetchLimiter(now).allow(callerID+"/"+req.RequesterDeviceID, now) {
		return nil, errs.ErrNoPermission.WrapMsg("too many fetches from this device; retry later")
	}

	claimed, remaining, err := s.store.ClaimKeyPackage(ctx, e2eestore.KeyPackageClaim{
		TargetUserID:      req.UserID,
		TargetDeviceID:    req.DeviceID,
		RequesterUserID:   callerID,
		RequesterDeviceID: req.RequesterDeviceID,
		OperationID:       req.OperationID,
		Protocol:          req.Protocol,
		CipherSuite:       req.CipherSuite,
		OneTime:           req.OneTime,
		NowMs:             now,
	})
	if err != nil {
		if errors.Is(err, e2eestore.ErrConflict) {
			return nil, errs.ErrArgs.WrapMsg("the operation ID is already bound to another fetch")
		}
		return nil, err
	}
	if claimed == nil {
		// Exhaustion is recoverable: the caller must wait for the peer device
		// to replenish. It must never be turned into a plaintext fallback.
		_, _, _, _, lowWatermark := s.keyPackageLimits()
		log.ZInfo(ctx, "key package inventory exhausted", "userID", req.UserID, "deviceID", req.DeviceID,
			"lowWatermark", lowWatermark)
		return &pbdevice.FetchKeyPackageResp{Exhausted: true}, nil
	}

	// The store binds an operation ID to exactly one request. A package that
	// does not belong to the requested target must never reach the caller.
	if claimed.UserID != req.UserID || claimed.DeviceID != req.DeviceID {
		return nil, errs.ErrInternalServer.WrapMsg("the claimed key package does not belong to the requested target")
	}

	return &pbdevice.FetchKeyPackageResp{
		KeyPackage: &pbdevice.KeyPackage{
			DeviceID:              claimed.DeviceID,
			KeyPackage:            append([]byte(nil), claimed.Material...),
			ExpiresAt:             claimed.ExpiresAt,
			Consumed:              true,
			KeyPackageID:          claimed.KeyPackageID,
			Signature:             append([]byte(nil), claimed.Signature...),
			SignatureAlgorithm:    pbdevice.SignatureAlgorithm(claimed.SignatureAlgorithm),
			SignatureInputVersion: claimed.SignatureInputVersion,
			KeyVersion:            claimed.KeyVersion,
			Protocol:              claimed.Protocol,
			CipherSuite:           claimed.CipherSuite,
			OneTime:               claimed.OneTime,
			IssuedAt:              claimed.IssuedAt,
			TenantID:              claimed.TenantID,
			OperationID:           claimed.UploadOperationID,
		},
		Remaining: int32(remaining),
	}, nil
}
