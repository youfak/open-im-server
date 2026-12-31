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
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/tools/errs"
)

// acceptEnv returns a fresh environment and applies mutate to its policy, so a
// test can exercise one configured limit without sharing state with another.
func acceptEnv(t *testing.T, mutate func(*config.E2EE)) *testEnv {
	t.Helper()
	env := newTestEnv(t)
	if mutate != nil {
		mutate(&env.server.config.RpcConfig)
	}
	return env
}

// acceptRequireCode asserts that err carries the expected error code and, when
// want is not empty, that its message names want.
func acceptRequireCode(t *testing.T, what string, err error, code errs.CodeError, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s must be refused, got no error", what)
	}
	if !code.Is(err) {
		t.Fatalf("%s must carry the expected error code, got %v", what, err)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("%s must report %q, got %q", what, want, err.Error())
	}
}

// acceptDeviceState reads one stored device and fails the test when it is
// missing, so a test never asserts on a nil record.
func acceptDeviceState(t *testing.T, env *testEnv, userID, deviceID string) *e2eestore.Device {
	t.Helper()
	device, err := env.store.GetDevice(context.Background(), userID, deviceID)
	if err != nil {
		t.Fatalf("GetDevice(%s, %s): %v", userID, deviceID, err)
	}
	return device
}

// acceptDevice returns a device whose key material is derived from index. The
// single byte seed of newTestDevice cannot address more than a handful of
// devices, and the directory pagination guards need hundreds of them.
func acceptDevice(userID, deviceID string, index int) *testDevice {
	signing := sha256.Sum256([]byte(fmt.Sprintf("accept-signing-%d", index)))
	identity := sha256.Sum256([]byte(fmt.Sprintf("accept-identity-%d", index)))
	mls := sha256.Sum256([]byte(fmt.Sprintf("accept-mls-%d", index)))
	return &testDevice{
		userID:     userID,
		deviceID:   deviceID,
		signingKey: ed25519.NewKeyFromSeed(signing[:]),
		identity:   append([]byte(nil), identity[:]...),
		mls:        append([]byte(nil), mls[:]...),
		keyVersion: 1,
	}
}

// acceptThreeTrustedDevices registers and authorizes three devices of one
// account and returns them in registration order.
func acceptThreeTrustedDevices(t *testing.T, env *testEnv) (*testDevice, *testDevice, *testDevice) {
	t.Helper()
	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)
	third := newTestDevice(t, "user-1", "device-3", 3)
	env.register(t, first, "op-1")
	if pending := env.register(t, second, "op-2"); pending.Challenge == nil {
		t.Fatal("the second device must receive an authorization challenge")
	} else if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize the second device: %v", err)
	}
	if pending := env.register(t, third, "op-4"); pending.Challenge == nil {
		t.Fatal("the third device must receive an authorization challenge")
	} else if _, err := env.authorize(t, first, pending.Challenge, "op-5"); err != nil {
		t.Fatalf("authorize the third device: %v", err)
	}
	return first, second, third
}
