package e2ee

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbcapability "github.com/openimsdk/protocol/capability"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

const bufSize = 1024 * 1024

// newTestServer starts the E2EE services on an in-process gRPC server.
//
// It exercises the real Start function, so the registration path is covered and
// not just the handler bodies.
func newTestServer(t *testing.T, cfg *config.E2EE) (*grpc.ClientConn, func()) {
	t.Helper()

	lis := bufconn.Listen(bufSize)
	server := grpc.NewServer()
	if err := Start(context.Background(), &Config{RpcConfig: *cfg}, nil, server); err != nil {
		t.Fatalf("Start: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(lis)
	}()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	cleanup := func() {
		_ = conn.Close()
		server.Stop()
		_ = lis.Close()
		<-done
	}
	return conn, cleanup
}

func testConfig() *config.E2EE {
	return &config.E2EE{
		Enabled:                true,
		UserVisible:            true,
		SecurityEnforced:       true,
		MinSecureVersion:       "1",
		SupportedCipherSuites:  []string{"mls-1.0", "signal-v4"},
		MaxEnvelopeBytes:       1048576,
	}
}

func TestGetStatusReportsSwitchesAndCapabilities(t *testing.T) {
	conn, cleanup := newTestServer(t, testConfig())
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := pbe2ee.NewE2EEServiceClient(conn).GetStatus(ctx, &pbe2ee.GetStatusReq{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if !resp.Enabled || !resp.UserVisible || !resp.SecurityEnforced {
		t.Fatalf("switches not reported: %+v", resp)
	}
	if resp.MinSecureVersion != "1" {
		t.Fatalf("minSecureVersion = %q, want 1", resp.MinSecureVersion)
	}
	if len(resp.SupportedCipherSuites) != 2 {
		t.Fatalf("supportedCipherSuites = %v, want 2 entries", resp.SupportedCipherSuites)
	}
	if resp.ProtocolVersion == "" {
		t.Fatal("protocolVersion must be reported")
	}
	if resp.ServerTime <= 0 {
		t.Fatalf("serverTime = %d, want a positive value", resp.ServerTime)
	}
}

func TestSwitchOffIsReportedNotHidden(t *testing.T) {
	cfg := testConfig()
	cfg.SecurityEnforced = false
	conn, cleanup := newTestServer(t, cfg)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := pbe2ee.NewE2EEServiceClient(conn).GetStatus(ctx, &pbe2ee.GetStatusReq{})
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if resp.SecurityEnforced {
		t.Fatal("securityEnforced must be reported as configured, not forced on")
	}
	if !resp.Enabled {
		t.Fatal("the other switches must stay independent")
	}
}

func TestGetMinimumSecureVersion(t *testing.T) {
	conn, cleanup := newTestServer(t, testConfig())
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := pbcapability.NewCapabilityServiceClient(conn).GetMinimumSecureVersion(ctx, &pbcapability.GetMinimumSecureVersionReq{})
	if err != nil {
		t.Fatalf("GetMinimumSecureVersion: %v", err)
	}
	if resp.Minimum == nil || resp.Minimum.RequiredVersion != "1" {
		t.Fatalf("minimum = %+v, want requiredVersion 1", resp.Minimum)
	}
}

// TestUnimplementedNeverReportsSuccess is the guard for the rule that an
// unimplemented capability must not look supported.
func TestUnimplementedNeverReportsSuccess(t *testing.T) {
	conn, cleanup := newTestServer(t, testConfig())
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cases := []struct {
		name string
		call func() error
	}{
		{"E2EE.GetConversationSecurityState", func() error {
			_, err := pbe2ee.NewE2EEServiceClient(conn).GetConversationSecurityState(ctx, &pbe2ee.GetConversationSecurityStateReq{ConversationID: "sg_1"})
			return err
		}},
		{"E2EE.UpdateConversationSecurityState", func() error {
			_, err := pbe2ee.NewE2EEServiceClient(conn).UpdateConversationSecurityState(ctx, &pbe2ee.UpdateConversationSecurityStateReq{})
			return err
		}},
		{"Capability.ReportCapabilities", func() error {
			_, err := pbcapability.NewCapabilityServiceClient(conn).ReportCapabilities(ctx, &pbcapability.ReportCapabilitiesReq{})
			return err
		}},
		{"Capability.NegotiateCapabilities", func() error {
			_, err := pbcapability.NewCapabilityServiceClient(conn).NegotiateCapabilities(ctx, &pbcapability.NegotiateCapabilitiesReq{ConversationID: "sg_1"})
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil {
				t.Fatal("an unimplemented RPC must not return success")
			}
			if status.Code(err) != codes.Unimplemented {
				t.Fatalf("code = %v, want Unimplemented (err: %v)", status.Code(err), err)
			}
		})
	}
}

// TestDeviceServiceIsNotRegistered documents the deliberate boundary: the
// device surface belongs to T2.3, so the service must be absent rather than
// present and empty.
func TestDeviceServiceIsNotRegistered(t *testing.T) {
	conn, cleanup := newTestServer(t, testConfig())
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The health service is the cheapest way to confirm the connection is live
	// before asserting that another service is missing.
	if _, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{}); err != nil {
		t.Fatalf("connection is not live: %v", err)
	}

	// A real proto message is required here: an arbitrary Go value would fail
	// in the codec before gRPC ever looks at the service name, and the test
	// would then assert on the wrong failure.
	req := &pbcapability.GetMinimumSecureVersionReq{}
	resp := &pbcapability.GetMinimumSecureVersionResp{}
	err := conn.Invoke(ctx, "/openim.device.DeviceService/ListDevices", req, resp)
	if err == nil {
		t.Fatal("DeviceService must not be registered in T1.7")
	}
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("code = %v, want Unimplemented for an unregistered service (err: %v)", status.Code(err), err)
	}
}

// TestStartRefusesInsecureConfiguration covers the startup guards. A
// deployment that offers E2EE must state the lowest client version it accepts,
// at least one cipher suite and a positive envelope limit; otherwise it would
// come up and quietly admit everyone.
func TestStartRefusesInsecureConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config.E2EE)
	}{
		{"empty minSecureVersion", func(c *config.E2EE) { c.MinSecureVersion = "" }},
		{"no cipher suites", func(c *config.E2EE) { c.SupportedCipherSuites = nil }},
		{"non-positive envelope limit", func(c *config.E2EE) { c.MaxEnvelopeBytes = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			tc.mutate(cfg)

			server := grpc.NewServer()
			err := Start(context.Background(), &Config{RpcConfig: *cfg}, nil, server)
			server.Stop()
			if err == nil {
				t.Fatal("Start must refuse an enabled but insecure configuration")
			}
		})
	}
}

// TestStartAllowsDisabledDeployment documents that a deployment which does not
// offer E2EE at all is not subject to the guards above.
func TestStartAllowsDisabledDeployment(t *testing.T) {
	cfg := &config.E2EE{}
	server := grpc.NewServer()
	if err := Start(context.Background(), &Config{RpcConfig: *cfg}, nil, server); err != nil {
		server.Stop()
		t.Fatalf("a disabled deployment must start: %v", err)
	}
	server.Stop()
}

func TestStandardHealthServiceResponds(t *testing.T) {
	conn, cleanup := newTestServer(t, testConfig())
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	if resp.Status != grpc_health_v1.HealthCheckResponse_SERVING {
		t.Fatalf("status = %v, want SERVING", resp.Status)
	}
}
