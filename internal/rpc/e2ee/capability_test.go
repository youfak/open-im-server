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
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbcapability "github.com/openimsdk/protocol/capability"
)

type fakeMembers struct {
	devices []ConversationDevice
}

func (f *fakeMembers) Devices(ctx context.Context, conversationID string) ([]ConversationDevice, error) {
	return f.devices, nil
}

type capEnv struct {
	server *capabilityServer
	store  *e2eestore.Memory
	now    int64
}

func capTestConfig() *config.E2EE {
	return &config.E2EE{
		Enabled:                 true,
		UserVisible:             true,
		SecurityEnforced:        true,
		MinSecureVersion:        "1",
		SupportedCipherSuites:   []string{testSuite},
		MaxEnvelopeBytes:        1048576,
		DirectorySigningKeySeed: testDirectorySeed,
		DirectorySigningKeyID:   "dir-test",
		CapabilityTTLMs:         86400000,
		RequiredCapabilities:    []string{"CAPABILITY_SINGLE_CHAT_E2EE", "CAPABILITY_GROUP_MLS"},
		SecurityRequiredCapabilities: []string{
			"CAPABILITY_SINGLE_CHAT_E2EE",
		},
		KnownCapabilityOptions: []string{"openim.option.known"},
	}
}

func newCapEnv(t *testing.T, cfg *config.E2EE, members ConversationDevices) *capEnv {
	t.Helper()
	store := e2eestore.NewMemory()
	full := &Config{
		RpcConfig: *cfg,
		Share:     config.Share{TenantID: "tenant-1"},
		Store:     store,
		Members:   members,
	}
	policy, err := parseCapabilityPolicy(full)
	if err != nil {
		t.Fatalf("parseCapabilityPolicy: %v", err)
	}
	env := &capEnv{store: store, now: testNow}
	env.server = &capabilityServer{
		config:  full,
		store:   store,
		now:     func() int64 { return env.now },
		policy:  policy,
		members: members,
	}
	return env
}

// addDevice stores a device directly, so a test can pin its trust state.
func (e *capEnv) addDevice(t *testing.T, d *testDevice, state e2eestore.TrustState) {
	t.Helper()
	if err := e.store.InsertDevice(context.Background(), &e2eestore.Device{
		UserID:            d.userID,
		DeviceID:          d.deviceID,
		IdentityPublicKey: d.identity,
		SigningPublicKey:  d.signingPublicKey(),
		KeyVersion:        d.keyVersion,
		TrustState:        state,
		TrustLevel:        1,
		RegisteredAt:      e.now,
		TrustVersion:      1,
	}); err != nil {
		t.Fatalf("InsertDevice: %v", err)
	}
}

type declaration struct {
	deviceID          string
	keyVersion        int64
	capabilityVersion int64
	sdkVersion        string
	protocolVersion   string
	minSecureVersion  string
	maxSecureVersion  string
	cipherSuite       string
	capabilities      []pbcapability.Capability
	options           []e2eesig.CapabilityOption
	deprecated        bool
	issuedAt          int64
	expiresAt         int64
}

func (e *capEnv) defaultDeclaration(d *testDevice) declaration {
	return declaration{
		deviceID:          d.deviceID,
		keyVersion:        d.keyVersion,
		capabilityVersion: 1,
		sdkVersion:        "3.8.0",
		protocolVersion:   "1",
		minSecureVersion:  "1",
		maxSecureVersion:  "2",
		cipherSuite:       testSuite,
		capabilities: []pbcapability.Capability{
			pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE,
			pbcapability.Capability_CAPABILITY_GROUP_MLS,
		},
		issuedAt:  e.now,
		expiresAt: e.now + 60000,
	}
}

// request builds a signed declaration. signWith lets a test forge a declaration
// with the wrong key.
func (e *capEnv) request(t *testing.T, d *testDevice, operationID string, decl declaration, signWith ed25519.PrivateKey) *pbcapability.ReportCapabilitiesReq {
	t.Helper()
	caps := make([]int32, 0, len(decl.capabilities))
	for _, c := range decl.capabilities {
		caps = append(caps, int32(c))
	}
	input, err := e2eesig.CapabilityReportSigningInput(e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      d.userID,
		OperationID: operationID,
		IssuedAt:    decl.issuedAt,
		ExpiresAt:   decl.expiresAt,
	}, decl.deviceID, decl.keyVersion, decl.capabilityVersion,
		decl.sdkVersion, decl.protocolVersion, decl.minSecureVersion, decl.maxSecureVersion,
		decl.cipherSuite, caps, decl.options, decl.deprecated)
	if err != nil {
		t.Fatalf("build the capability signing input: %v", err)
	}
	options := make([]*pbcapability.CapabilityOption, 0, len(decl.options))
	for _, o := range decl.options {
		options = append(options, &pbcapability.CapabilityOption{Name: o.Name, Mandatory: o.Mandatory})
	}
	return &pbcapability.ReportCapabilitiesReq{
		OperationID: operationID,
		Capabilities: &pbcapability.ClientCapabilities{
			DeviceID:              decl.deviceID,
			UserID:                d.userID,
			SdkVersion:            decl.sdkVersion,
			ProtocolVersion:       decl.protocolVersion,
			MinSecureVersion:      decl.minSecureVersion,
			MaxSecureVersion:      decl.maxSecureVersion,
			CipherSuite:           decl.cipherSuite,
			Capabilities:          decl.capabilities,
			IssuedAt:              decl.issuedAt,
			ExpiresAt:             decl.expiresAt,
			CapabilityVersion:     decl.capabilityVersion,
			Deprecated:            decl.deprecated,
			Signature:             ed25519.Sign(signWith, input),
			SignatureAlgorithm:    e2eesig.SignatureAlgorithmEd25519,
			SignatureInputVersion: e2eesig.SignatureInputVersion,
			KeyVersion:            decl.keyVersion,
			TenantID:              "tenant-1",
			Options:               options,
		},
	}
}

func TestReportCapabilitiesAcceptsASignedDeclaration(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	resp, err := env.server.ReportCapabilities(ctxFor(d.userID),
		env.request(t, d, "op-1", env.defaultDeclaration(d), d.signingKey))
	if err != nil {
		t.Fatalf("ReportCapabilities: %v", err)
	}
	if resp.CapabilityVersion != 1 || resp.ExpiresAt == 0 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(resp.Rejected) != 0 {
		t.Fatalf("nothing should be rejected: %+v", resp.Rejected)
	}
	stored, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID)
	if err != nil {
		t.Fatalf("the declaration must be stored: %v", err)
	}
	if stored.CapabilityVersion != 1 || len(stored.Capabilities) != 2 {
		t.Fatalf("unexpected stored record: %+v", stored)
	}
}

func TestReportCapabilitiesRejectsAReplayedDeclaration(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.capabilityVersion = 5
	if _, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey)); err != nil {
		t.Fatalf("the first declaration must be accepted: %v", err)
	}

	// The same version again is a replay and must never replace what is stored.
	resp, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-2", decl, d.signingKey))
	if err != nil {
		t.Fatalf("a replay must be answered, not crash: %v", err)
	}
	if resp.Reason != pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_CAPABILITY_REPLAYED {
		t.Fatalf("reason = %v, want replayed", resp.Reason)
	}

	older := decl
	older.capabilityVersion = 4
	resp, err = env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-3", older, d.signingKey))
	if err != nil {
		t.Fatalf("an older declaration must be answered: %v", err)
	}
	if resp.Reason != pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_CAPABILITY_REPLAYED {
		t.Fatalf("reason = %v, want replayed for an older version", resp.Reason)
	}
	stored, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID)
	if err != nil || stored.CapabilityVersion != 5 {
		t.Fatalf("the stored declaration must stay the newest one: %+v err=%v", stored, err)
	}
}

func TestReportCapabilitiesRejectsATamperedDeclaration(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	req := env.request(t, d, "op-1", decl, d.signingKey)
	// A declaration that claims more than the device signed must be refused.
	req.Capabilities.Capabilities = append(req.Capabilities.Capabilities,
		pbcapability.Capability_CAPABILITY_ENCRYPTED_BACKUP)

	if _, err := env.server.ReportCapabilities(ctxFor(d.userID), req); err == nil {
		t.Fatal("a declaration whose content does not match its signature must be refused")
	}
	if _, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID); err == nil {
		t.Fatal("nothing may be stored for a refused declaration")
	}
}

func TestReportCapabilitiesRejectsADeclarationSignedByAnotherDevice(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	victim := newTestDevice(t, "user-1", "device-1", 1)
	attacker := newTestDevice(t, "user-1", "device-2", 2)
	env.addDevice(t, victim, e2eestore.TrustStateTrusted)
	env.addDevice(t, attacker, e2eestore.TrustStateTrusted)

	// The declaration claims the victim device but is signed by another key.
	req := env.request(t, victim, "op-1", env.defaultDeclaration(victim), attacker.signingKey)
	if _, err := env.server.ReportCapabilities(ctxFor(victim.userID), req); err == nil {
		t.Fatal("a declaration signed by another device must be refused")
	}
}

func TestReportCapabilitiesRefusesADeviceThatMayNotAct(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateRevoked)

	if _, err := env.server.ReportCapabilities(ctxFor(d.userID),
		env.request(t, d, "op-1", env.defaultDeclaration(d), d.signingKey)); err == nil {
		t.Fatal("a revoked device must not be able to declare capabilities")
	}
}

func TestReportCapabilitiesRefusesAnUnknownMandatoryOption(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.options = []e2eesig.CapabilityOption{{Name: "openim.option.unknown", Mandatory: true}}
	resp, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey))
	if err != nil {
		t.Fatalf("an unknown mandatory option must be answered, not crash: %v", err)
	}
	if resp.Reason != pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_UNKNOWN_MANDATORY_OPTION {
		t.Fatalf("reason = %v, want unknown mandatory option", resp.Reason)
	}
	if len(resp.RejectedOptions) != 1 || resp.RejectedOptions[0] != "openim.option.unknown" {
		t.Fatalf("rejectedOptions = %v", resp.RejectedOptions)
	}
	if _, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID); err == nil {
		t.Fatal("nothing may be stored when a mandatory option is not understood")
	}
}

func TestReportCapabilitiesIgnoresAnUnknownOptionalOption(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.options = []e2eesig.CapabilityOption{
		{Name: "openim.option.known", Mandatory: true},
		{Name: "openim.option.unknown", Mandatory: false},
	}
	if _, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey)); err != nil {
		t.Fatalf("an unknown option that is not mandatory may be ignored: %v", err)
	}
	stored, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID)
	if err != nil {
		t.Fatalf("the declaration must be stored: %v", err)
	}
	if len(stored.Options) != 1 || stored.Options[0].Name != "openim.option.known" {
		t.Fatalf("only understood options may be stored, got %+v", stored.Options)
	}
}

func TestReportCapabilitiesRefusesBelowTheMinimumSecureVersion(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.minSecureVersion = "0"
	decl.maxSecureVersion = "0"
	resp, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey))
	if err != nil {
		t.Fatalf("a build below the minimum must be answered: %v", err)
	}
	if resp.Reason != pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_BELOW_MINIMUM_SECURE_VERSION {
		t.Fatalf("reason = %v, want below minimum secure version", resp.Reason)
	}
	if _, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID); err == nil {
		t.Fatal("a refused build must not be stored")
	}
}

func TestReportCapabilitiesAlwaysAnswersUnsupportedForCallsAndMedia(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.capabilities = append(decl.capabilities,
		pbcapability.Capability_CAPABILITY_WEBRTC,
		pbcapability.Capability_CAPABILITY_MEDIA_E2EE)
	resp, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey))
	if err != nil {
		t.Fatalf("ReportCapabilities: %v", err)
	}
	if len(resp.Rejected) != 2 {
		t.Fatalf("WebRTC and media E2EE must always be answered as unsupported, got %+v", resp.Rejected)
	}
	stored, err := env.store.GetCapabilities(context.Background(), d.userID, d.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range stored.Capabilities {
		if c == int32(pbcapability.Capability_CAPABILITY_WEBRTC) || c == int32(pbcapability.Capability_CAPABILITY_MEDIA_E2EE) {
			t.Fatalf("an off capability must never be stored as supported: %v", stored.Capabilities)
		}
	}
}

func TestReportCapabilitiesRefusesADeclarationForAnotherTenant(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	req := env.request(t, d, "op-1", env.defaultDeclaration(d), d.signingKey)
	req.Capabilities.TenantID = "tenant-2"
	if _, err := env.server.ReportCapabilities(ctxFor(d.userID), req); err == nil {
		t.Fatal("a declaration made for another tenant must be refused")
	}
}

func TestNegotiateCapabilitiesComputesTheIntersection(t *testing.T) {
	full := newTestDevice(t, "user-1", "device-1", 1)
	partial := newTestDevice(t, "user-2", "device-2", 2)
	members := &fakeMembers{devices: []ConversationDevice{
		{UserID: full.userID, DeviceID: full.deviceID},
		{UserID: partial.userID, DeviceID: partial.deviceID},
	}}
	env := newCapEnv(t, capTestConfig(), members)
	env.addDevice(t, full, e2eestore.TrustStateTrusted)
	env.addDevice(t, partial, e2eestore.TrustStateTrusted)

	if _, err := env.server.ReportCapabilities(ctxFor(full.userID),
		env.request(t, full, "op-1", env.defaultDeclaration(full), full.signingKey)); err != nil {
		t.Fatalf("full declaration: %v", err)
	}
	// The second device declares only single chat, so group MLS is missing.
	partialDecl := env.defaultDeclaration(partial)
	partialDecl.capabilities = []pbcapability.Capability{pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE}
	if _, err := env.server.ReportCapabilities(ctxFor(partial.userID),
		env.request(t, partial, "op-2", partialDecl, partial.signingKey)); err != nil {
		t.Fatalf("partial declaration: %v", err)
	}

	resp, err := env.server.NegotiateCapabilities(ctxFor(full.userID),
		&pbcapability.NegotiateCapabilitiesReq{ConversationID: "sg_1", OperationID: "op-3"})
	if err != nil {
		t.Fatalf("NegotiateCapabilities: %v", err)
	}
	n := resp.Negotiation
	if len(n.Agreed) != 1 || n.Agreed[0] != pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE {
		t.Fatalf("agreed = %v, want only single chat", n.Agreed)
	}
	if len(n.Missing) != 1 || n.Missing[0] != pbcapability.Capability_CAPABILITY_GROUP_MLS {
		t.Fatalf("missing = %v, want group MLS", n.Missing)
	}
	// Group MLS is not security required in this policy, so the operation is
	// not blocked by it.
	if n.SecurityRequired {
		t.Fatal("a missing capability that is not security required must not block the operation")
	}
	if n.Reason != pbcapability.CapabilityRejectionReason_CAPABILITY_REJECTION_REASON_MISSING_CAPABILITY {
		t.Fatalf("reason = %v", n.Reason)
	}
}

func TestNegotiateCapabilitiesBlocksOnAMissingSecurityRequiredCapability(t *testing.T) {
	cfg := capTestConfig()
	cfg.SecurityRequiredCapabilities = []string{"CAPABILITY_SINGLE_CHAT_E2EE", "CAPABILITY_GROUP_MLS"}
	d := newTestDevice(t, "user-1", "device-1", 1)
	members := &fakeMembers{devices: []ConversationDevice{{UserID: d.userID, DeviceID: d.deviceID}}}
	env := newCapEnv(t, cfg, members)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	decl := env.defaultDeclaration(d)
	decl.capabilities = []pbcapability.Capability{pbcapability.Capability_CAPABILITY_SINGLE_CHAT_E2EE}
	if _, err := env.server.ReportCapabilities(ctxFor(d.userID), env.request(t, d, "op-1", decl, d.signingKey)); err != nil {
		t.Fatalf("declaration: %v", err)
	}

	resp, err := env.server.NegotiateCapabilities(ctxFor(d.userID),
		&pbcapability.NegotiateCapabilitiesReq{ConversationID: "sg_1", OperationID: "op-2"})
	if err != nil {
		t.Fatalf("NegotiateCapabilities: %v", err)
	}
	n := resp.Negotiation
	if !n.SecurityRequired {
		t.Fatal("a missing security-required capability must block the operation")
	}
	if len(n.SecurityRequiredMissing) != 1 || n.SecurityRequiredMissing[0] != pbcapability.Capability_CAPABILITY_GROUP_MLS {
		t.Fatalf("securityRequiredMissing = %v", n.SecurityRequiredMissing)
	}
}

func TestNegotiateCapabilitiesTreatsAnExpiredDeclarationAsMissing(t *testing.T) {
	d := newTestDevice(t, "user-1", "device-1", 1)
	members := &fakeMembers{devices: []ConversationDevice{{UserID: d.userID, DeviceID: d.deviceID}}}
	env := newCapEnv(t, capTestConfig(), members)
	env.addDevice(t, d, e2eestore.TrustStateTrusted)

	if _, err := env.server.ReportCapabilities(ctxFor(d.userID),
		env.request(t, d, "op-1", env.defaultDeclaration(d), d.signingKey)); err != nil {
		t.Fatalf("declaration: %v", err)
	}
	env.now += 120000

	resp, err := env.server.NegotiateCapabilities(ctxFor(d.userID),
		&pbcapability.NegotiateCapabilitiesReq{ConversationID: "sg_1", OperationID: "op-2"})
	if err != nil {
		t.Fatalf("NegotiateCapabilities: %v", err)
	}
	if len(resp.Negotiation.Agreed) != 0 || len(resp.Negotiation.Missing) != 2 {
		t.Fatalf("an expired declaration must count as no declaration: %+v", resp.Negotiation)
	}
	if !resp.Negotiation.SecurityRequired {
		t.Fatal("an expired declaration must not silently keep a security-required capability")
	}
}

func TestNegotiateCapabilitiesRefusesWithoutAMemberSet(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	_, err := env.server.NegotiateCapabilities(ctxFor("user-1"),
		&pbcapability.NegotiateCapabilitiesReq{ConversationID: "sg_1", OperationID: "op-1"})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("code = %v, want Unimplemented (err: %v)", status.Code(err), err)
	}
}

func TestCapabilityRPCsRefuseWhenTheDeploymentDoesNotOfferE2EE(t *testing.T) {
	env := newCapEnv(t, &config.E2EE{}, nil)
	_, err := env.server.ReportCapabilities(ctxFor("user-1"), &pbcapability.ReportCapabilitiesReq{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("code = %v, want Unimplemented (err: %v)", status.Code(err), err)
	}
}

func TestStartRefusesAPolicyThatRequiresAnOffCapability(t *testing.T) {
	cfg := capTestConfig()
	cfg.RequiredCapabilities = []string{"CAPABILITY_WEBRTC"}
	server := grpc.NewServer()
	err := Start(context.Background(), testServerConfig(cfg), nil, server)
	server.Stop()
	if err == nil {
		t.Fatal("a policy that requires WebRTC must stop the deployment")
	}
}

func TestStartRefusesAnUnknownCapabilityName(t *testing.T) {
	cfg := capTestConfig()
	cfg.RequiredCapabilities = []string{"CAPABILITY_DOES_NOT_EXIST"}
	server := grpc.NewServer()
	err := Start(context.Background(), testServerConfig(cfg), nil, server)
	server.Stop()
	if err == nil {
		t.Fatal("an unknown capability name must stop the deployment")
	}
}

func TestStartRefusesASecurityRequiredCapabilityOutsideThePolicy(t *testing.T) {
	cfg := capTestConfig()
	cfg.SecurityRequiredCapabilities = []string{"CAPABILITY_ENCRYPTED_BACKUP"}
	server := grpc.NewServer()
	err := Start(context.Background(), testServerConfig(cfg), nil, server)
	server.Stop()
	if err == nil {
		t.Fatal("a security-required capability that is not required must stop the deployment")
	}
}

func TestGetMinimumSecureVersionReportsThePolicy(t *testing.T) {
	env := newCapEnv(t, capTestConfig(), nil)
	resp, err := env.server.GetMinimumSecureVersion(context.Background(), &pbcapability.GetMinimumSecureVersionReq{})
	if err != nil {
		t.Fatalf("GetMinimumSecureVersion: %v", err)
	}
	if resp.Minimum == nil || resp.Minimum.RequiredVersion != "1" {
		t.Fatalf("minimum = %+v", resp.Minimum)
	}
	if resp.Policy == nil || len(resp.Policy.Required) != 2 || len(resp.Policy.SecurityRequired) != 1 {
		t.Fatalf("policy = %+v", resp.Policy)
	}
}

func TestVersionComparisonRefusesAnUninterpretableVersion(t *testing.T) {
	if _, err := versionAtLeast("not-a-version", "1"); err == nil {
		t.Fatal("an unparsable version must not be interpreted")
	}
	if ok, err := versionAtLeast("2", "1"); err != nil || !ok {
		t.Fatalf("2 must be at least 1: ok=%v err=%v", ok, err)
	}
	if ok, err := versionAtLeast("1.0", "1.1"); err != nil || ok {
		t.Fatalf("1.0 must be below 1.1: ok=%v err=%v", ok, err)
	}
	if ok, err := versionAtLeast("1.2.0", "1.2"); err != nil || !ok {
		t.Fatalf("1.2.0 must be at least 1.2: ok=%v err=%v", ok, err)
	}
}
