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

package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/e2ee"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/mw"
)

// wireEnvelope is the response envelope the SDK transport parses.
type wireEnvelope struct {
	ErrCode int             `json:"errCode"`
	ErrMsg  string          `json:"errMsg"`
	ErrDlt  string          `json:"errDlt"`
	Data    json.RawMessage `json:"data"`
}

// newDeviceWireEngine starts the real E2EE services on an in-process gRPC
// server and mounts the real device routes over them, with the same context
// propagation the production router uses: the operation identifier and the
// authenticated account travel from the HTTP request into the RPC metadata.
//
// Only the token check is replaced: the JWT middleware is exercised elsewhere,
// and this test is about the wire format between the SDK transport and the
// device service.
func newDeviceWireEngine(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)

	lis := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer(mw.GrpcServer())
	cfg := &e2ee.Config{
		RpcConfig: config.E2EE{
			Enabled:                 true,
			UserVisible:             true,
			SecurityEnforced:        true,
			MinSecureVersion:        "1",
			SupportedCipherSuites:   []string{"mls-1.0", "signal-v4"},
			MaxEnvelopeBytes:        1048576,
			DirectorySigningKeySeed: base64.StdEncoding.EncodeToString(make([]byte, 32)),
			DirectorySigningKeyID:   "dir-test",
			ChallengeTTLMs:          60000,
		},
		Share: config.Share{TenantID: "tenant-1"},
		Store: e2eestore.NewMemory(),
	}
	if err := e2ee.Start(context.Background(), cfg, nil, server); err != nil {
		t.Fatalf("e2ee.Start: %v", err)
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
		mw.GrpcClient(),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop()
		_ = lis.Close()
		<-done
	})

	r := gin.New()
	r.Use(mw.GinParseOperationID(), func(c *gin.Context) {
		if userID := c.Request.Header.Get("X-Test-User"); userID != "" {
			c.Set(constant.OpUserID, userID)
		}
		c.Next()
	})
	d := NewDeviceApi(pbdevice.NewDeviceServiceClient(conn))
	g := r.Group("/device")
	g.POST("/register_device", d.RegisterDevice)
	g.POST("/get_device", d.GetDevice)
	g.POST("/rotate_device_keys", d.RotateDeviceKeys)
	return r
}

// postWire sends req exactly the way the SDK transport does: a JSON body
// produced by encoding/json over the protobuf struct, and parses the response
// the same way.
func postWire(t *testing.T, r *gin.Engine, path, operationID, userID string, req any, resp any) wireEnvelope {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal the request: %v", err)
	}
	httpReq := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set(constant.OperationID, operationID)
	httpReq.Header.Set("X-Test-User", userID)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httpReq)

	var envelope wireEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("the response is not the envelope the SDK parses: %v; body %s", err, w.Body.String())
	}
	if envelope.ErrCode == 0 && resp != nil {
		if err := json.Unmarshal(envelope.Data, resp); err != nil {
			t.Fatalf("the SDK cannot parse the data of %s: %v; data %s", path, err, string(envelope.Data))
		}
	}
	return envelope
}

type wireDevice struct {
	userID     string
	deviceID   string
	signingKey ed25519.PrivateKey
	identity   []byte
	mls        []byte
	keyVersion int64
}

func newWireDevice(userID, deviceID string, seed byte) *wireDevice {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed + byte(i)
	}
	identity := make([]byte, 32)
	mls := make([]byte, 32)
	for i := range identity {
		identity[i] = 0x20 + seed
		mls[i] = 0x40 + seed
	}
	return &wireDevice{
		userID:     userID,
		deviceID:   deviceID,
		signingKey: ed25519.NewKeyFromSeed(s),
		identity:   identity,
		mls:        mls,
		keyVersion: 1,
	}
}

func (d *wireDevice) signingPublicKey() []byte { return d.signingKey.Public().(ed25519.PublicKey) }

func (d *wireDevice) header(operationID string) e2eesig.Header {
	now := time.Now().UnixMilli()
	return e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      d.userID,
		OperationID: operationID,
		IssuedAt:    now,
		ExpiresAt:   now + 60000,
	}
}

// TestDeviceRoutesSpeakTheSDKWireFormat drives the real device routes over
// HTTP with the exact encoding the SDK transport uses, and parses the answers
// the way the SDK does. A field the SDK cannot read, or a number the server
// sends in another shape, fails here instead of in an application.
func TestDeviceRoutesSpeakTheSDKWireFormat(t *testing.T) {
	r := newDeviceWireEngine(t)
	device := newWireDevice("user-1", "device-1", 1)

	input, err := e2eesig.RegisterSigningInput(device.header("op-1"),
		device.deviceID, device.signingPublicKey(), device.identity, device.mls,
		device.keyVersion, int32(pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID))
	if err != nil {
		t.Fatalf("build the registration input: %v", err)
	}
	now := time.Now().UnixMilli()
	registerResp := &pbdevice.RegisterDeviceResp{}
	envelope := postWire(t, r, "/device/register_device", "op-1", device.userID, &pbdevice.RegisterDeviceReq{
		DeviceID:              device.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     device.identity,
		DeviceName:            "device-1-name",
		Proof:                 ed25519.Sign(device.signingKey, input),
		OperationID:           "op-1",
		SigningPublicKey:      device.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: device.mls,
		KeyVersion:            device.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              now,
		ExpiresAt:             now + 60000,
	}, registerResp)
	if envelope.ErrCode != 0 {
		t.Fatalf("registration failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
	if registerResp.Device == nil {
		t.Fatal("the parsed response carries no device")
	}
	if registerResp.Device.TrustState != pbdevice.DeviceTrustState_DEVICE_TRUST_STATE_TRUSTED {
		t.Fatalf("the first device must be trusted, got %v", registerResp.Device.TrustState)
	}
	if registerResp.Device.SigningKeyVersion != device.keyVersion {
		t.Fatalf("signingKeyVersion = %d, want %d", registerResp.Device.SigningKeyVersion, device.keyVersion)
	}
	if !bytes.Equal(registerResp.Device.SigningPublicKey, device.signingPublicKey()) {
		t.Fatal("the parsed signing key is not the one that was published")
	}

	getResp := &pbdevice.GetDeviceResp{}
	envelope = postWire(t, r, "/device/get_device", "op-2", device.userID, &pbdevice.GetDeviceReq{
		UserID:   device.userID,
		DeviceID: device.deviceID,
	}, getResp)
	if envelope.ErrCode != 0 {
		t.Fatalf("get_device failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
	if getResp.Device == nil || getResp.Device.DeviceID != device.deviceID {
		t.Fatalf("the parsed device is %v", getResp.Device)
	}

	newSeed := make([]byte, ed25519.SeedSize)
	for i := range newSeed {
		newSeed[i] = byte(70 + i)
	}
	newKey := ed25519.NewKeyFromSeed(newSeed)
	newIdentity := make([]byte, 32)
	newMLS := make([]byte, 32)
	for i := range newIdentity {
		newIdentity[i] = 0x51
		newMLS[i] = 0x52
	}
	newVersion := device.keyVersion + 1
	rotateInput, err := e2eesig.RotateSigningInput(device.header("op-3"),
		device.deviceID, device.keyVersion, newVersion,
		newKey.Public().(ed25519.PublicKey), newIdentity, newMLS)
	if err != nil {
		t.Fatalf("build the rotation input: %v", err)
	}
	rotateNow := time.Now().UnixMilli()
	rotateResp := &pbdevice.RotateDeviceKeysResp{}
	envelope = postWire(t, r, "/device/rotate_device_keys", "op-3", device.userID, &pbdevice.RotateDeviceKeysReq{
		DeviceID:                 device.deviceID,
		NewSigningPublicKey:      newKey.Public().(ed25519.PublicKey),
		NewIdentityPublicKey:     newIdentity,
		NewMLSSignaturePublicKey: newMLS,
		OldKeyVersion:            device.keyVersion,
		NewKeyVersion:            newVersion,
		RotationSignature:        ed25519.Sign(device.signingKey, rotateInput),
		SignatureAlgorithm:       pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		SignatureInputVersion:    e2eesig.SignatureInputVersion,
		OperationID:              "op-3",
		IssuedAt:                 rotateNow,
		ExpiresAt:                rotateNow + 60000,
	}, rotateResp)
	if envelope.ErrCode != 0 {
		t.Fatalf("rotation failed: %d %s %s", envelope.ErrCode, envelope.ErrMsg, envelope.ErrDlt)
	}
	if rotateResp.Device == nil || rotateResp.Device.SigningKeyVersion != newVersion {
		t.Fatalf("the parsed rotation is %v", rotateResp.Device)
	}
	if rotateResp.DirectoryVersion <= 0 {
		t.Fatalf("directoryVersion = %d, want a positive version", rotateResp.DirectoryVersion)
	}
	if !bytes.Equal(rotateResp.Device.SigningPublicKey, newKey.Public().(ed25519.PublicKey)) {
		t.Fatal("the parsed signing key is not the rotated one")
	}
}

// TestDeviceRoutesRefuseAnInvalidSignatureOverHTTP checks that a refusal
// reaches the SDK as an error code it can read, not as a success.
func TestDeviceRoutesRefuseAnInvalidSignatureOverHTTP(t *testing.T) {
	r := newDeviceWireEngine(t)
	device := newWireDevice("user-1", "device-1", 1)

	input, err := e2eesig.RegisterSigningInput(device.header("op-1"),
		device.deviceID, device.signingPublicKey(), device.identity, device.mls,
		device.keyVersion, int32(pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID))
	if err != nil {
		t.Fatalf("build the registration input: %v", err)
	}
	proof := ed25519.Sign(device.signingKey, input)
	proof[0] ^= 0xFF
	now := time.Now().UnixMilli()
	envelope := postWire(t, r, "/device/register_device", "op-1", device.userID, &pbdevice.RegisterDeviceReq{
		DeviceID:              device.deviceID,
		Platform:              pbdevice.DevicePlatform_DEVICE_PLATFORM_ANDROID,
		IdentityPublicKey:     device.identity,
		DeviceName:            "device-1-name",
		Proof:                 proof,
		OperationID:           "op-1",
		SigningPublicKey:      device.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: device.mls,
		KeyVersion:            device.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		IssuedAt:              now,
		ExpiresAt:             now + 60000,
	}, nil)
	if envelope.ErrCode == 0 {
		t.Fatal("a tampered proof must never be accepted")
	}
	if envelope.ErrMsg == "" {
		t.Fatal("a refusal must carry a message the SDK can show")
	}
}
