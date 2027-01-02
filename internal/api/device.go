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
	"github.com/gin-gonic/gin"

	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/a2r"
)

// DeviceApi exposes the device trust service over HTTP.
//
// The routes carry no authority of their own: the global token middleware
// authenticates the account, and the device service decides whether the calling
// device may act. Nothing here interprets a signature, a key package or a trust
// state, and every route requires a token, so none of them is whitelisted.
type DeviceApi struct {
	Client pbdevice.DeviceServiceClient
}

func NewDeviceApi(client pbdevice.DeviceServiceClient) DeviceApi {
	return DeviceApi{client}
}

func (o *DeviceApi) RegisterDevice(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.RegisterDevice, o.Client)
}

func (o *DeviceApi) AuthorizeDevice(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.AuthorizeDevice, o.Client)
}

func (o *DeviceApi) RevokeDevice(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.RevokeDevice, o.Client)
}

func (o *DeviceApi) GetDevice(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.GetDevice, o.Client)
}

func (o *DeviceApi) ListDevices(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.ListDevices, o.Client)
}

func (o *DeviceApi) PublishDirectoryEntry(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.PublishDirectoryEntry, o.Client)
}

func (o *DeviceApi) GetDirectoryEntries(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.GetDirectoryEntries, o.Client)
}

func (o *DeviceApi) UploadKeyPackages(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.UploadKeyPackages, o.Client)
}

func (o *DeviceApi) FetchKeyPackage(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.FetchKeyPackage, o.Client)
}

func (o *DeviceApi) RotateDeviceKeys(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.RotateDeviceKeys, o.Client)
}

func (o *DeviceApi) RenameDevice(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.RenameDevice, o.Client)
}

func (o *DeviceApi) ListDeviceLoginRecords(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.ListDeviceLoginRecords, o.Client)
}

func (o *DeviceApi) GetDevicePolicy(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.GetDevicePolicy, o.Client)
}

func (o *DeviceApi) ListDeviceRevocations(c *gin.Context) {
	a2r.Call(c, pbdevice.DeviceServiceClient.ListDeviceRevocations, o.Client)
}
