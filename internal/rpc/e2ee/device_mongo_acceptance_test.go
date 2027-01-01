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
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

// mongoAcceptanceURIVar gates the real storage run. Without it the test skips,
// exactly like the e2eestore contract suite.
const mongoAcceptanceURIVar = "E2EESTORE_MONGO_URI"

const mongoAcceptanceDatabaseBase = "openim_e2ee_device_it"

var mongoAcceptanceSequence int64

// mongoAcceptanceDatabase returns a database owned by exactly one test
// invocation; only that database is dropped when the test ends.
func mongoAcceptanceDatabase(t *testing.T) *mongo.Database {
	t.Helper()
	uri := os.Getenv(mongoAcceptanceURIVar)
	if uri == "" {
		t.Skipf("%s is not set; skipping the real Mongo device acceptance run", mongoAcceptanceURIVar)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := client.Ping(ctx, nil); err != nil {
		t.Fatalf("ping: %v", err)
	}
	name := mongoAcceptanceDatabaseBase + "_" +
		strconv.FormatInt(time.Now().UnixNano(), 10) + "_" +
		strconv.FormatInt(atomic.AddInt64(&mongoAcceptanceSequence, 1), 10)
	db := client.Database(name)
	t.Cleanup(func() {
		dropCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := db.Drop(dropCtx); err != nil {
			t.Logf("dropping the test database %q failed: %v", name, err)
		}
		_ = client.Disconnect(context.Background())
	})
	return db
}

// rotateKeys rotates the key material of d, signed by the key d currently
// holds, and returns the new signing key.
func (e *testEnv) rotateKeys(t *testing.T, d *testDevice, operationID string) (*pbdevice.RotateDeviceKeysResp, ed25519.PrivateKey) {
	t.Helper()
	resp, key, err := e.rotateKeysErr(d, operationID)
	if err != nil {
		t.Fatalf("RotateDeviceKeys: %v", err)
	}
	return resp, key
}

// rotateKeysErr is rotateKeys without the fatal assertion, so a test can
// assert that a rotation is refused.
func (e *testEnv) rotateKeysErr(d *testDevice, operationID string) (*pbdevice.RotateDeviceKeysResp, ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(90 + i)
	}
	newKey := ed25519.NewKeyFromSeed(seed)
	newIdentity := bytesOf(0x77, 32)
	newMLS := bytesOf(0x78, 32)
	newVersion := d.keyVersion + 1

	input, err := e2eesig.RotateSigningInput(e.header(d.userID, operationID),
		d.deviceID, d.keyVersion, newVersion,
		newKey.Public().(ed25519.PublicKey), newIdentity, newMLS)
	if err != nil {
		return nil, nil, err
	}
	resp, err := e.server.RotateDeviceKeys(ctxFor(d.userID), &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 d.deviceID,
		NewSigningPublicKey:      newKey.Public().(ed25519.PublicKey),
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            d.keyVersion,
		NewKeyVersion:            newVersion,
		RotationSignature:        ed25519.Sign(d.signingKey, input),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              operationID,
		IssuedAt:                 e.now,
		ExpiresAt:                e.now + 60000,
	})
	if err != nil {
		return nil, nil, err
	}
	return resp, newKey, nil
}

// TestDeviceLifecycleAgainstRealMongo drives the device service against the
// real Mongo store: first registration, authorization of a second device, key
// rotation, a process restart over the same database and a trust revocation.
func TestDeviceLifecycleAgainstRealMongo(t *testing.T) {
	db := mongoAcceptanceDatabase(t)
	store, err := e2eestore.NewMongo(db)
	if err != nil {
		t.Fatalf("new mongo store: %v", err)
	}
	env := newTestEnvWithStore(t, store)

	first := newTestDevice(t, "user-1", "device-1", 1)
	second := newTestDevice(t, "user-1", "device-2", 2)

	resp := env.register(t, first, "op-1")
	if resp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED {
		t.Fatalf("the first device must be trusted, got %v", resp.Device.TrustState)
	}
	if resp.Challenge != nil {
		t.Fatal("the first device needs no authorization challenge")
	}

	pending := env.register(t, second, "op-2")
	if pending.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_PENDING {
		t.Fatalf("a later device must be pending, got %v", pending.Device.TrustState)
	}
	if pending.Challenge == nil {
		t.Fatal("a later device must receive an authorization challenge")
	}
	if _, err := env.authorize(t, first, pending.Challenge, "op-3"); err != nil {
		t.Fatalf("authorize the second device: %v", err)
	}

	rotated, newKey := env.rotateKeys(t, second, "op-4")
	if rotated.Device.SigningKeyVersion != second.keyVersion+1 {
		t.Fatalf("key version = %d, want %d", rotated.Device.SigningKeyVersion, second.keyVersion+1)
	}
	if rotated.DirectoryVersion <= 0 {
		t.Fatalf("directory version = %d, want a positive version", rotated.DirectoryVersion)
	}

	// A restart over the same database must preserve every decision above.
	restartedStore, err := e2eestore.NewMongo(db)
	if err != nil {
		t.Fatalf("new mongo store after the restart: %v", err)
	}
	restarted := newTestEnvWithStore(t, restartedStore)

	storedSecond := acceptDeviceState(t, restarted, "user-1", "device-2")
	if storedSecond.KeyVersion != second.keyVersion+1 {
		t.Fatalf("stored key version = %d, want %d", storedSecond.KeyVersion, second.keyVersion+1)
	}
	if string(storedSecond.SigningPublicKey) != string(newKey.Public().(ed25519.PublicKey)) {
		t.Fatal("the rotated signing key must survive a restart")
	}
	if !storedSecond.TrustState.CanAct() {
		t.Fatalf("the authorized device must still be able to act, got %v", storedSecond.TrustState)
	}
	if count, err := restartedStore.CountDevices(context.Background(), "user-1"); err != nil || count != 2 {
		t.Fatalf("CountDevices = %d, %v; want 2", count, err)
	}
	claimed, err := restartedStore.BootstrapAccount(context.Background(), "user-1", testNow)
	if err != nil {
		t.Fatalf("BootstrapAccount: %v", err)
	}
	if claimed {
		t.Fatal("an account that already has devices must never run the first-registration path again")
	}

	// The revocation of the second device is signed by the first one and is
	// terminal: nothing may resurrect it afterwards.
	revoked, err := restarted.revoke(t, first, "device-2", "lost device", true, "op-5")
	if err != nil {
		t.Fatalf("revoke the second device: %v", err)
	}
	if revoked.Notice == nil || revoked.Notice.RevokedByDeviceID != first.deviceID {
		t.Fatalf("the notice must name the revoking device, got %v", revoked.Notice)
	}
	terminal := acceptDeviceState(t, restarted, "user-1", "device-2")
	if terminal.TrustState.CanAct() {
		t.Fatalf("a revoked device must not be able to act, got %v", terminal.TrustState)
	}

	second.keyVersion = second.keyVersion + 1
	second.signingKey = newKey
	if _, _, err := restarted.rotateKeysErr(second, "op-6"); err == nil {
		t.Fatal("a revoked device must not be able to rotate its keys")
	}
}
