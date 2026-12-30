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

// Command e2ee-probe verifies a running openim-rpc-e2ee process over the
// network: the standard gRPC health service, the capability query, and the rule
// that an unimplemented RPC must never report success.
//
// It follows the same convention as tools/check-component: a small standalone
// binary that an operator or a deployment script can run.
//
// Usage:
//
//	e2ee-probe -addr 127.0.0.1:26687
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pbcapability "github.com/openimsdk/protocol/capability"
	"github.com/openimsdk/protocol/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:26687", "address of the openim-rpc-e2ee process")
	timeout := flag.Duration("timeout", 10*time.Second, "per-call timeout")
	flag.Parse()

	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fail("dial %s: %v", *addr, err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// The server's gRPC middleware rejects any call whose metadata does not
	// carry exactly one operationID, so every call below needs it.
	ctx = metadata.AppendToOutgoingContext(ctx, constant.OperationID, "e2ee-probe")

	failures := 0

	// 1. Standard gRPC health service.
	healthResp, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		fail("health check: %v", err)
	}
	if healthResp.Status != grpc_health_v1.HealthCheckResponse_SERVING {
		failures++
		fmt.Printf("FAIL  health status = %v, want SERVING\n", healthResp.Status)
	} else {
		fmt.Println("PASS  health service reports SERVING")
	}

	// 2. Capability query: the three switches, the protocol version, the
	//    minimum secure version and the supported suites.
	statusResp, err := pbe2ee.NewE2EEServiceClient(conn).GetStatus(ctx, &pbe2ee.GetStatusReq{})
	if err != nil {
		fail("GetStatus: %v", err)
	}
	fmt.Printf("INFO  enabled=%t userVisible=%t securityEnforced=%t\n",
		statusResp.Enabled, statusResp.UserVisible, statusResp.SecurityEnforced)
	fmt.Printf("INFO  protocolVersion=%q serverVersion=%q minSecureVersion=%q\n",
		statusResp.ProtocolVersion, statusResp.ServerVersion, statusResp.MinSecureVersion)
	fmt.Printf("INFO  supportedCipherSuites=%v serverTime=%d\n",
		statusResp.SupportedCipherSuites, statusResp.ServerTime)

	if statusResp.ProtocolVersion == "" {
		failures++
		fmt.Println("FAIL  protocolVersion must be reported")
	} else {
		fmt.Println("PASS  protocol version reported")
	}

	// 3. Minimum secure version.
	minResp, err := pbcapability.NewCapabilityServiceClient(conn).GetMinimumSecureVersion(ctx, &pbcapability.GetMinimumSecureVersionReq{})
	if err != nil {
		fail("GetMinimumSecureVersion: %v", err)
	}
	if minResp.Minimum == nil {
		failures++
		fmt.Println("FAIL  minimum secure version missing")
	} else {
		fmt.Printf("PASS  minimum secure version = %q\n", minResp.Minimum.RequiredVersion)
	}

	// 4. An unimplemented RPC must never report success.
	_, err = pbe2ee.NewE2EEServiceClient(conn).GetConversationSecurityState(ctx,
		&pbe2ee.GetConversationSecurityStateReq{ConversationID: "probe"})
	switch {
	case err == nil:
		failures++
		fmt.Println("FAIL  an unimplemented RPC returned success")
	case status.Code(err) != codes.Unimplemented:
		failures++
		fmt.Printf("FAIL  unimplemented RPC returned %v, want Unimplemented (%v)\n", status.Code(err), err)
	default:
		fmt.Println("PASS  unimplemented RPC reports Unimplemented")
	}

	// 5. DeviceService must be absent in this phase.
	probeReq := &pbcapability.GetMinimumSecureVersionReq{}
	probeResp := &pbcapability.GetMinimumSecureVersionResp{}
	err = conn.Invoke(ctx, "/openim.device.DeviceService/ListDevices", probeReq, probeResp)
	switch {
	case err == nil:
		failures++
		fmt.Println("FAIL  DeviceService is registered but must not be in this phase")
	case status.Code(err) != codes.Unimplemented:
		failures++
		fmt.Printf("FAIL  DeviceService probe returned %v, want Unimplemented (%v)\n", status.Code(err), err)
	default:
		fmt.Println("PASS  DeviceService is not registered")
	}

	if failures > 0 {
		fmt.Printf("\n%d check(s) failed\n", failures)
		os.Exit(1)
	}
	fmt.Println("\nall checks passed")
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL  "+format+"\n", args...)
	os.Exit(1)
}
