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

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"

	pbcapability "github.com/openimsdk/protocol/capability"
	pbdevice "github.com/openimsdk/protocol/device"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
)

// recordingRegistrar records the services a domain mounts. The in-process
// registry panics on a repeated registration, so a test must never mount a
// domain on the global one.
type recordingRegistrar struct{ services []string }

func (r *recordingRegistrar) RegisterService(desc *grpc.ServiceDesc, _ any) {
	r.services = append(r.services, desc.ServiceName)
}

func (r *recordingRegistrar) has(name string) bool {
	for _, service := range r.services {
		if service == name {
			return true
		}
	}
	return false
}

// newStandaloneCmds returns the command set of a deployment whose configuration
// directory holds no E2EE document, which is how a deployment that does not
// offer end-to-end encryption looks.
func newStandaloneCmds(t *testing.T, dir string) *cmds {
	t.Helper()
	cmd := newCmds(dir, 0)
	if err := cmd.initAllConfig(); err != nil {
		t.Fatalf("initAllConfig: %v", err)
	}
	return cmd
}

func TestStandaloneResolvesTheE2EEConfiguration(t *testing.T) {
	cmd := newStandaloneCmds(t, t.TempDir())

	var conf e2eeStandaloneConfig
	if err := cmd.parseConf(&conf); err != nil {
		t.Fatalf("parseConf: %v", err)
	}
	if conf.RpcConfig.Enabled {
		t.Fatal("a configuration directory without an E2EE document must not enable E2EE")
	}
	if conf.Discovery.RpcService.E2EE != "E2EE" {
		t.Fatalf("standalone discovery names the E2EE service %q", conf.Discovery.RpcService.E2EE)
	}
}

// TestStandaloneMountsTheKeyDomainWithoutTheDeviceService pins the behaviour a
// deployment that does not offer end-to-end encryption must keep: the status
// and capability services answer, and the device service stays unregistered so
// a caller receives UNIMPLEMENTED instead of a success that would imply a trust
// record was created.
func TestStandaloneMountsTheKeyDomainWithoutTheDeviceService(t *testing.T) {
	cmd := newStandaloneCmds(t, t.TempDir())
	registrar := &recordingRegistrar{}

	if err := startE2EE(cmd, nil, registrar)(context.Background()); err != nil {
		t.Fatalf("startE2EE: %v", err)
	}
	if !registrar.has(pbe2ee.E2EEService_ServiceDesc.ServiceName) {
		t.Fatalf("the E2EE service is not mounted, mounted: %v", registrar.services)
	}
	if !registrar.has(pbcapability.CapabilityService_ServiceDesc.ServiceName) {
		t.Fatalf("the capability service is not mounted, mounted: %v", registrar.services)
	}
	if registrar.has(pbdevice.DeviceService_ServiceDesc.ServiceName) {
		t.Fatalf("a deployment that does not offer E2EE must not mount the device service, mounted: %v", registrar.services)
	}
}

// TestStandaloneRefusesAnEnabledDeploymentItCannotHonour pins that the
// single-process deployment enforces the same start-up guard as the separate
// openim-rpc-e2ee process: an enabled deployment that names no minimum secure
// version must refuse to come up instead of quietly accepting every client.
func TestStandaloneRefusesAnEnabledDeploymentItCannotHonour(t *testing.T) {
	dir := t.TempDir()
	document := filepath.Join(dir, "openim-rpc-e2ee.yml")
	if err := os.WriteFile(document, []byte("enabled: true\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", document, err)
	}
	cmd := newStandaloneCmds(t, dir)
	registrar := &recordingRegistrar{}

	if err := startE2EE(cmd, nil, registrar)(context.Background()); err == nil {
		t.Fatal("an enabled deployment without a minimum secure version must refuse to start")
	}
	if len(registrar.services) != 0 {
		t.Fatalf("a deployment that refused to start must mount nothing, mounted: %v", registrar.services)
	}
}
