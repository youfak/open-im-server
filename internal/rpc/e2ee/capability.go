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
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbcapability "github.com/openimsdk/protocol/capability"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

// Capability negotiation (AGENTS.md section 45, task T2.6).
//
// A capability declaration is authenticated: it is signed by the device
// signing key of the reporting device and verified against the public key the
// server already stores for that device. A declaration never grants anything by
// itself and never substitutes for actual protocol verification: it only
// records what a build says it can do, so that the server and the clients can
// compute the intersection with the minimum policy of a conversation.
//
// Three rules are load bearing and must never be relaxed:
//
//   - A missing security-required capability blocks the operation. It is never
//     resolved by falling back to plaintext.
//   - An option nobody understands must never be ignored when it is mandatory.
//   - An older declaration must never replace a newer one.

// defaultCapabilityTTLMs is the lifetime of a capability declaration when the
// deployment does not configure one.
const defaultCapabilityTTLMs = int64(7 * 24 * 60 * 60 * 1000)

// ConversationDevices resolves the devices that take part in a conversation.
//
// It is an interface so the E2EE domain does not depend on the group and
// conversation storage. A deployment wires the existing membership lookup; a
// test injects a fixed set. When it is nil, NegotiateCapabilities answers
// UNIMPLEMENTED instead of a result computed from an unknown member set, which
// would be a false success.
type ConversationDevices interface {
	// Devices returns every device that takes part in the conversation.
	Devices(ctx context.Context, conversationID string) ([]ConversationDevice, error)
}

// ConversationDevice identifies one device of a conversation.
type ConversationDevice struct {
	UserID   string
	DeviceID string
}

// capabilityPolicy is the parsed minimum policy of a deployment.
type capabilityPolicy struct {
	required         []pbcapability.Capability
	securityRequired []pbcapability.Capability
	knownOptions     map[string]struct{}
	// version identifies the policy a negotiation was computed against, so a
	// client can tell that a cached result belongs to an older policy.
	version int64
}

func (p capabilityPolicy) isSecurityRequired(c pbcapability.Capability) bool {
	for _, v := range p.securityRequired {
		if v == c {
			return true
		}
	}
	return false
}

func (p capabilityPolicy) isRequired(c pbcapability.Capability) bool {
	for _, v := range p.required {
		if v == c {
			return true
		}
	}
	return false
}

// parseCapabilityPolicy turns the configuration into a policy.
//
// It fails instead of guessing: an unknown capability name, or a policy that
// requires a capability this phase keeps off, must stop an enabled deployment
// from starting rather than silently produce a weaker policy.
func parseCapabilityPolicy(cfg *Config) (capabilityPolicy, error) {
	policy := capabilityPolicy{knownOptions: make(map[string]struct{}), version: 1}
	parse := func(names []string) ([]pbcapability.Capability, error) {
		out := make([]pbcapability.Capability, 0, len(names))
		for _, name := range names {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				continue
			}
			value, ok := pbcapability.Capability_value[trimmed]
			if !ok {
				return nil, errs.New("e2ee: unknown capability name in the policy: " + trimmed).Wrap()
			}
			c := pbcapability.Capability(value)
			if c == pbcapability.Capability_CAPABILITY_WEBRTC || c == pbcapability.Capability_CAPABILITY_MEDIA_E2EE {
				// Both are off in this phase and are negotiated separately.
				// A policy that requires them could never be satisfied, and
				// silently dropping them would weaken the policy.
				return nil, errs.New("e2ee: the policy must not require " + trimmed + "; it is off in this phase").Wrap()
			}
			out = append(out, c)
		}
		return out, nil
	}
	required, err := parse(cfg.RpcConfig.RequiredCapabilities)
	if err != nil {
		return capabilityPolicy{}, err
	}
	securityRequired, err := parse(cfg.RpcConfig.SecurityRequiredCapabilities)
	if err != nil {
		return capabilityPolicy{}, err
	}
	for _, name := range securityRequired {
		found := false
		for _, r := range required {
			if r == name {
				found = true
				break
			}
		}
		if !found {
			// A security-required capability that is not part of the minimum
			// policy would never be evaluated as missing.
			return capabilityPolicy{}, errs.New("e2ee: a security required capability must also be a required capability: " + name.String()).Wrap()
		}
	}
	for _, name := range cfg.RpcConfig.KnownCapabilityOptions {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		policy.knownOptions[trimmed] = struct{}{}
	}
	policy.required = required
	policy.securityRequired = securityRequired
	return policy, nil
}

func (s *capabilityServer) nowMs() int64 {
	if s.now != nil {
		return s.now()
	}
	return time.Now().UnixMilli()
}

func (s *capabilityServer) caller(ctx context.Context) (string, error) {
	userID := mcontext.GetOpUserID(ctx)
	if userID == "" {
		return "", errs.ErrNoPermission.WrapMsg("an authenticated caller is required")
	}
	return userID, nil
}

func (s *capabilityServer) capabilityTTLMs() int64 {
	if s.config.RpcConfig.CapabilityTTLMs > 0 {
		return s.config.RpcConfig.CapabilityTTLMs
	}
	return defaultCapabilityTTLMs
}

// requireStore refuses to answer when the deployment does not offer E2EE.
//
// UNIMPLEMENTED is deliberate: a client that receives it must block the
// operation and prompt for an update, and must never fall back to plaintext.
func (s *capabilityServer) requireStore() error {
	if !s.config.RpcConfig.Enabled || s.store == nil {
		return status.Error(codes.Unimplemented, "this deployment does not offer capability negotiation")
	}
	return nil
}

// ReportCapabilities stores the authenticated capability declaration of one
// device.
func (s *capabilityServer) ReportCapabilities(ctx context.Context, req *pbcapability.ReportCapabilitiesReq) (*pbcapability.ReportCapabilitiesResp, error) {
	if err := s.requireStore(); err != nil {
		return nil, err
	}
	userID, err := s.caller(ctx)
	if err != nil {
		return nil, err
	}
	decl := req.GetCapabilities()
	if decl == nil {
		return nil, errs.ErrArgs.WrapMsg("capabilities are required")
	}
	// The account always comes from the authenticated context. A request field
	// that names another account is refused instead of being ignored, so a
	// client cannot learn that a foreign declaration was accepted.
	if decl.UserID != "" && decl.UserID != userID {
		return nil, errs.ErrNoPermission.WrapMsg("a capability declaration belongs to its own account only")
	}
	if decl.DeviceID == "" || decl.SdkVersion == "" || decl.ProtocolVersion == "" ||
		decl.MinSecureVersion == "" || decl.MaxSecureVersion == "" || decl.CipherSuite == "" ||
		decl.KeyVersion <= 0 || decl.CapabilityVersion <= 0 {
		return nil, errs.ErrArgs.WrapMsg("deviceID, versions, cipherSuite, a positive keyVersion and a positive capabilityVersion are required")
	}
	if decl.TenantID != s.config.Share.TenantID {
		return nil, errs.ErrNoPermission.WrapMsg("the declaration was made for another tenant")
	}
	if err := e2eesig.RequireAlgorithmAndVersion(decl.SignatureAlgorithm, decl.SignatureInputVersion); err != nil {
		return nil, errs.ErrArgs.WrapMsg("unsupported signature algorithm or signature input version")
	}
	now := s.nowMs()
	if err := e2eesig.ValidateSignatureWindow(decl.IssuedAt, decl.ExpiresAt, now); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the capability declaration is outside its validity window")
	}
	if decl.ExpiresAt <= 0 || decl.ExpiresAt-decl.IssuedAt > s.capabilityTTLMs() {
		return nil, errs.ErrArgs.WrapMsg("the declaration must expire and must not outlive the configured capability lifetime")
	}

	// The minimum secure version gate. A build that cannot reach the version
	// this deployment requires is refused, never downgraded.
	if ok, err := versionAtLeast(decl.MaxSecureVersion, s.config.RpcConfig.MinSecureVersion); err != nil {
		return nil, errs.ErrArgs.WrapMsg("the declared version range cannot be interpreted")
	} else if !ok {
		return &pbcapability.ReportCapabilitiesResp{
			CapabilityVersion: decl.CapabilityVersion,
			Reason:            pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_BELOW_MINIMUM_SECURE_VERSION,
		}, nil
	}

	device, err := s.store.GetDevice(ctx, userID, decl.DeviceID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			return nil, errs.ErrNoPermission.WrapMsg("the reporting device is not registered")
		}
		return nil, err
	}
	if !device.TrustState.CanAct() {
		return nil, errs.ErrNoPermission.WrapMsg("the reporting device may not act")
	}
	// The public key always comes from the stored record of that key version,
	// never from the request.
	if device.KeyVersion != decl.KeyVersion {
		return nil, errs.ErrNoPermission.WrapMsg("the declared key version does not match the stored one")
	}

	// Unknown mandatory options are refused before anything is stored: an
	// option nobody understands must never be silently ignored.
	var unknownMandatory []string
	options := make([]e2eesig.CapabilityOption, 0, len(decl.Options))
	storedOptions := make([]e2eestore.CapabilityOption, 0, len(decl.Options))
	for _, o := range decl.Options {
		if o.GetName() == "" {
			return nil, errs.ErrArgs.WrapMsg("an option name must not be empty")
		}
		options = append(options, e2eesig.CapabilityOption{Name: o.GetName(), Mandatory: o.GetMandatory()})
		if _, known := s.policy.knownOptions[o.GetName()]; !known {
			if o.GetMandatory() {
				unknownMandatory = append(unknownMandatory, o.GetName())
				continue
			}
			// An unknown option that is not mandatory only affects an
			// ordinary feature and may be ignored.
			continue
		}
		storedOptions = append(storedOptions, e2eestore.CapabilityOption{Name: o.GetName(), Mandatory: o.GetMandatory()})
	}
	if len(unknownMandatory) > 0 {
		sort.Strings(unknownMandatory)
		return &pbcapability.ReportCapabilitiesResp{
			CapabilityVersion: decl.CapabilityVersion,
			Reason:            pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_UNKNOWN_MANDATORY_OPTION,
			RejectedOptions:   unknownMandatory,
		}, nil
	}

	declared := make([]int32, 0, len(decl.Capabilities))
	var rejected []pbcapability.Capability
	accepted := make([]int32, 0, len(decl.Capabilities))
	for _, c := range decl.Capabilities {
		declared = append(declared, int32(c))
		if c == pbcapability.Capability_CAPABILITY_WEBRTC || c == pbcapability.Capability_CAPABILITY_MEDIA_E2EE {
			// Both are off in this phase. The server always answers that they
			// are unsupported, whatever a client claims.
			rejected = append(rejected, c)
			continue
		}
		accepted = append(accepted, int32(c))
	}

	// The signature covers the declaration exactly as the device made it,
	// including the capabilities the server does not accept, so the client can
	// reproduce the same bytes.
	input, err := e2eesig.CapabilityReportSigningInput(e2eesig.Header{
		TenantID:    s.config.Share.TenantID,
		UserID:      userID,
		OperationID: req.OperationID,
		IssuedAt:    decl.IssuedAt,
		ExpiresAt:   decl.ExpiresAt,
	}, decl.DeviceID, decl.KeyVersion, decl.CapabilityVersion,
		decl.SdkVersion, decl.ProtocolVersion, decl.MinSecureVersion, decl.MaxSecureVersion,
		decl.CipherSuite, declared, options, decl.Deprecated)
	if err != nil {
		return nil, errs.ErrArgs.WrapMsg("cannot build the capability signing input")
	}
	if err := e2eesig.VerifyEd25519(device.SigningPublicKey, input, decl.Signature); err != nil {
		return nil, errs.ErrNoPermission.WrapMsg("the capability declaration signature is invalid")
	}

	record := &e2eestore.CapabilityRecord{
		UserID:                userID,
		DeviceID:              decl.DeviceID,
		CapabilityVersion:     decl.CapabilityVersion,
		SdkVersion:            decl.SdkVersion,
		ProtocolVersion:       decl.ProtocolVersion,
		MinSecureVersion:      decl.MinSecureVersion,
		MaxSecureVersion:      decl.MaxSecureVersion,
		CipherSuite:           decl.CipherSuite,
		Capabilities:          accepted,
		Options:               storedOptions,
		Deprecated:            decl.Deprecated,
		IssuedAt:              decl.IssuedAt,
		ExpiresAt:             decl.ExpiresAt,
		KeyVersion:            decl.KeyVersion,
		Signature:             decl.Signature,
		SignatureAlgorithm:    int32(pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519),
		SignatureInputVersion: decl.SignatureInputVersion,
		TenantID:              decl.TenantID,
		StoredAt:              now,
	}
	if err := s.store.UpsertCapabilities(ctx, record); err != nil {
		if errors.Is(err, e2eestore.ErrConflict) {
			// An older or repeated declaration is a replay. It must never
			// replace what the server already accepted.
			return &pbcapability.ReportCapabilitiesResp{
				CapabilityVersion: decl.CapabilityVersion,
				Reason:            pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_CAPABILITY_REPLAYED,
			}, nil
		}
		return nil, err
	}

	log.ZInfo(ctx, "capability declaration accepted",
		"userID", userID, "deviceID", decl.DeviceID, "capabilityVersion", decl.CapabilityVersion, "rejected", len(rejected))
	return &pbcapability.ReportCapabilitiesResp{
		CapabilityVersion: decl.CapabilityVersion,
		Rejected:          rejected,
		ExpiresAt:         decl.ExpiresAt,
	}, nil
}

// NegotiateCapabilities intersects the authenticated capabilities of every
// device of a conversation with the minimum policy.
func (s *capabilityServer) NegotiateCapabilities(ctx context.Context, req *pbcapability.NegotiateCapabilitiesReq) (*pbcapability.NegotiateCapabilitiesResp, error) {
	if err := s.requireStore(); err != nil {
		return nil, err
	}
	if _, err := s.caller(ctx); err != nil {
		return nil, err
	}
	if req.ConversationID == "" {
		return nil, errs.ErrArgs.WrapMsg("conversationID is required")
	}
	if s.members == nil {
		// Without the member set the intersection cannot be computed, and a
		// result computed from an unknown member set would be a false success.
		return nil, status.Error(codes.Unimplemented, "this deployment cannot resolve the devices of a conversation")
	}
	now := s.nowMs()
	raw, err := s.members.Devices(ctx, req.ConversationID)
	if err != nil {
		return nil, err
	}
	// The same device may be reported twice by a membership lookup. Counting
	// it once keeps the intersection honest.
	seenParticipants := make(map[string]struct{}, len(raw))
	participants := make([]ConversationDevice, 0, len(raw))
	for _, p := range raw {
		key := p.UserID + "\x00" + p.DeviceID
		if _, dup := seenParticipants[key]; dup {
			continue
		}
		seenParticipants[key] = struct{}{}
		participants = append(participants, p)
	}

	declared := make(map[pbcapability.Capability]int)
	// A device that may not act, or that never reported, declares nothing. It
	// is not skipped: skipping it would make an insecure conversation look
	// agreed.
	for _, participant := range participants {
		device, err := s.store.GetDevice(ctx, participant.UserID, participant.DeviceID)
		if err != nil {
			if errors.Is(err, e2eestore.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if !device.TrustState.CanAct() {
			continue
		}
		record, err := s.store.GetCapabilities(ctx, participant.UserID, participant.DeviceID)
		if err != nil {
			if errors.Is(err, e2eestore.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if record.ExpiresAt > 0 && now > record.ExpiresAt {
			// An expired declaration is treated as no declaration at all.
			continue
		}
		seen := make(map[int32]struct{}, len(record.Capabilities))
		for _, c := range record.Capabilities {
			if _, dup := seen[c]; dup {
				continue
			}
			seen[c] = struct{}{}
			declared[pbcapability.Capability(c)]++
		}
	}

	negotiation := &pbcapability.CapabilityNegotiation{
		ConversationID: req.ConversationID,
		PolicyVersion:  s.policy.version,
		EvaluatedAt:    now,
	}
	for _, c := range s.policy.required {
		if declared[c] == len(participants) && len(participants) > 0 {
			negotiation.Agreed = append(negotiation.Agreed, c)
			continue
		}
		negotiation.Missing = append(negotiation.Missing, c)
		if s.policy.isSecurityRequired(c) {
			negotiation.SecurityRequiredMissing = append(negotiation.SecurityRequiredMissing, c)
		}
	}
	if len(negotiation.Missing) > 0 {
		negotiation.Reason = pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_MISSING_CAPABILITY
	}
	// A missing security-required capability blocks the operation. It is never
	// resolved by falling back to plaintext.
	negotiation.SecurityRequired = len(negotiation.SecurityRequiredMissing) > 0
	return &pbcapability.NegotiateCapabilitiesResp{Negotiation: negotiation}, nil
}

// versionAtLeast compares two dot separated numeric versions.
//
// An unparsable version is an error rather than a guess: a version nobody can
// interpret must never be treated as new enough.
func versionAtLeast(have, want string) (bool, error) {
	if want == "" {
		return true, nil
	}
	haveParts, err := parseVersion(have)
	if err != nil {
		return false, err
	}
	wantParts, err := parseVersion(want)
	if err != nil {
		return false, err
	}
	for i := 0; i < len(haveParts) || i < len(wantParts); i++ {
		h, w := 0, 0
		if i < len(haveParts) {
			h = haveParts[i]
		}
		if i < len(wantParts) {
			w = wantParts[i]
		}
		if h != w {
			return h > w, nil
		}
	}
	return true, nil
}

func parseVersion(v string) ([]int, error) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, errors.New("e2ee: empty version component")
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, errors.New("e2ee: version component is not a non-negative integer")
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("e2ee: empty version")
	}
	return out, nil
}
