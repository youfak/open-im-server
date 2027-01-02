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

	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/a2r"
)

// AttachmentApi exposes the encrypted attachment service over HTTP.
//
// The routes carry no authority of their own: the global token middleware
// authenticates the account, and the attachment domain decides what that
// account may do with an object. Nothing here reads or writes a container, a
// key or a transfer, and no route is whitelisted, so every one of them
// requires a token.
//
// The domain is mounted inside the E2EE process. A deployment that does not
// offer encrypted attachments registers nothing, so a call then fails with
// UNIMPLEMENTED instead of a success that would imply the operation happened.
type AttachmentApi struct {
	Client pbattachment.AttachmentServiceClient
}

func NewAttachmentApi(client pbattachment.AttachmentServiceClient) AttachmentApi {
	return AttachmentApi{Client: client}
}

func (o *AttachmentApi) InitiateE2EEUpload(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.InitiateE2EEUpload, o.Client)
}

func (o *AttachmentApi) SignE2EEUploadParts(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.SignE2EEUploadParts, o.Client)
}

func (o *AttachmentApi) CompleteE2EEUpload(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.CompleteE2EEUpload, o.Client)
}

func (o *AttachmentApi) AbortE2EEUpload(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.AbortE2EEUpload, o.Client)
}

func (o *AttachmentApi) GetE2EEAttachmentURL(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.GetE2EEAttachmentURL, o.Client)
}

func (o *AttachmentApi) ListAttachmentLifecycleEvents(c *gin.Context) {
	a2r.Call(c, pbattachment.AttachmentServiceClient.ListAttachmentLifecycleEvents, o.Client)
}
