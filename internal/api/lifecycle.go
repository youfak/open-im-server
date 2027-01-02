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

	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/tools/a2r"
)

// LifecycleApi exposes the deletion tombstone stream over HTTP.
//
// The routes carry no authority of their own: the global token middleware
// authenticates the caller, and the message service takes the caller identity
// from the request context and resolves conversation membership from server
// side state. No route is whitelisted, so every one of them requires a token.
//
// The domain is mounted inside the message process, which registers the
// LifecycleService. A deployment that does not offer it fails with
// UNIMPLEMENTED instead of a success that would imply the operation happened.
type LifecycleApi struct {
	Client pblifecycle.LifecycleServiceClient
}

func NewLifecycleApi(client pblifecycle.LifecycleServiceClient) LifecycleApi {
	return LifecycleApi{Client: client}
}

func (o *LifecycleApi) ListTombstones(c *gin.Context) {
	a2r.Call(c, pblifecycle.LifecycleServiceClient.ListTombstones, o.Client)
}
