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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"

	pbdevice "github.com/openimsdk/protocol/device"
)

// deviceConn records what the device routes actually invoked.
type deviceConn struct {
	calls  int
	method string
}

func (c *deviceConn) Invoke(_ context.Context, method string, _ any, _ any, _ ...grpc.CallOption) error {
	c.calls++
	c.method = method
	return nil
}

func (c *deviceConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("stream is not implemented")
}

type deviceRoute struct {
	path   string
	method string
}

// deviceRoutes is the whole device surface: one HTTP path per RPC of the
// device service.
func deviceRoutes() []deviceRoute {
	return []deviceRoute{
		{"/device/register_device", "/openim.device.DeviceService/RegisterDevice"},
		{"/device/authorize_device", "/openim.device.DeviceService/AuthorizeDevice"},
		{"/device/revoke_device", "/openim.device.DeviceService/RevokeDevice"},
		{"/device/get_device", "/openim.device.DeviceService/GetDevice"},
		{"/device/list_devices", "/openim.device.DeviceService/ListDevices"},
		{"/device/publish_directory_entry", "/openim.device.DeviceService/PublishDirectoryEntry"},
		{"/device/get_directory_entries", "/openim.device.DeviceService/GetDirectoryEntries"},
		{"/device/upload_key_packages", "/openim.device.DeviceService/UploadKeyPackages"},
		{"/device/fetch_key_package", "/openim.device.DeviceService/FetchKeyPackage"},
		{"/device/rotate_device_keys", "/openim.device.DeviceService/RotateDeviceKeys"},
		{"/device/rename_device", "/openim.device.DeviceService/RenameDevice"},
		{"/device/list_device_login_records", "/openim.device.DeviceService/ListDeviceLoginRecords"},
		{"/device/get_device_policy", "/openim.device.DeviceService/GetDevicePolicy"},
		{"/device/list_device_revocations", "/openim.device.DeviceService/ListDeviceRevocations"},
	}
}

func newDeviceEngine(conn *deviceConn) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	d := NewDeviceApi(pbdevice.NewDeviceServiceClient(conn))
	g := r.Group("/device")
	g.POST("/register_device", d.RegisterDevice)
	g.POST("/authorize_device", d.AuthorizeDevice)
	g.POST("/revoke_device", d.RevokeDevice)
	g.POST("/get_device", d.GetDevice)
	g.POST("/list_devices", d.ListDevices)
	g.POST("/publish_directory_entry", d.PublishDirectoryEntry)
	g.POST("/get_directory_entries", d.GetDirectoryEntries)
	g.POST("/upload_key_packages", d.UploadKeyPackages)
	g.POST("/fetch_key_package", d.FetchKeyPackage)
	g.POST("/rotate_device_keys", d.RotateDeviceKeys)
	g.POST("/rename_device", d.RenameDevice)
	g.POST("/list_device_login_records", d.ListDeviceLoginRecords)
	g.POST("/get_device_policy", d.GetDevicePolicy)
	g.POST("/list_device_revocations", d.ListDeviceRevocations)
	return r
}

func TestDeviceRoutesReachTheDeviceService(t *testing.T) {
	conn := &deviceConn{}
	r := newDeviceEngine(conn)
	for _, route := range deviceRoutes() {
		t.Run(route.path, func(t *testing.T) {
			conn.calls = 0
			conn.method = ""
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, route.path, bytes.NewReader([]byte("{}")))
			req.Header.Set("Content-Type", "application/json")
			r.ServeHTTP(w, req)
			if conn.calls != 1 {
				t.Fatalf("the route invoked the device service %d times, want 1; body %s", conn.calls, w.Body.String())
			}
			if conn.method != route.method {
				t.Fatalf("invoked %q, want %q", conn.method, route.method)
			}
			var resp struct {
				ErrCode int `json:"errCode"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response %q: %v", w.Body.String(), err)
			}
			if resp.ErrCode != 0 {
				t.Fatalf("errCode = %d, want 0; body %s", resp.ErrCode, w.Body.String())
			}
		})
	}
}

// TestDeviceRoutesAreWiredInTheRouter keeps the production router and the
// surface above in step: the E2EE connection, the device API and every path.
func TestDeviceRoutesAreWiredInTheRouter(t *testing.T) {
	raw, err := os.ReadFile("router.go")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	src := string(raw)
	if !strings.Contains(src, "cfg.Discovery.RpcService.E2EE") {
		t.Fatal("the router does not open a connection to the E2EE service")
	}
	if !strings.Contains(src, "NewDeviceApi(pbdevice.NewDeviceServiceClient(e2eeConn))") {
		t.Fatal("the router does not build the device API over the E2EE connection")
	}
	for _, route := range deviceRoutes() {
		short := strings.TrimPrefix(route.path, "/device/")
		if !strings.Contains(src, "deviceRouterGroup.POST(\"/"+short+"\"") {
			t.Fatalf("the router does not register %s", route.path)
		}
	}
}

// TestDeviceRoutesRequireAToken refuses a device route that would be reachable
// without an account token: the whitelist is matched by prefix, so an entry
// such as "/device" would open the whole group.
func TestDeviceRoutesRequireAToken(t *testing.T) {
	raw, err := os.ReadFile("router.go")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "var Whitelist = []string{")
	if start < 0 {
		t.Fatal("the router has no whitelist to check")
	}
	rest := src[start:]
	end := strings.Index(rest, "}")
	if end < 0 {
		t.Fatal("the whitelist is not terminated")
	}
	entries := regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(rest[:end], -1)
	for _, route := range deviceRoutes() {
		for _, entry := range entries {
			if entry[1] != "" && strings.HasPrefix(route.path, entry[1]) {
				t.Fatalf("%s is reachable without a token through the whitelist entry %q", route.path, entry[1])
			}
		}
	}
}
