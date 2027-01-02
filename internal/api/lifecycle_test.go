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
	"context"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"

	"github.com/openimsdk/protocol/constant"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/tools/mcontext"
	"github.com/openimsdk/tools/mw"
)

// fakeLifecycleClient records the request and the caller identity the API
// layer forwarded to the message service.
type fakeLifecycleClient struct {
	calls  int
	userID string
	req    *pblifecycle.ListTombstonesReq
	resp   *pblifecycle.ListTombstonesResp
}

func (f *fakeLifecycleClient) ListTombstones(ctx context.Context, in *pblifecycle.ListTombstonesReq, _ ...grpc.CallOption) (*pblifecycle.ListTombstonesResp, error) {
	f.calls++
	f.userID = mcontext.GetOpUserID(ctx)
	f.req = in
	if f.resp == nil {
		return &pblifecycle.ListTombstonesResp{}, nil
	}
	return f.resp, nil
}

func TestLifecycleListTombstonesRouteForwardsCallerAndRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	client := &fakeLifecycleClient{resp: &pblifecycle.ListTombstonesResp{
		DeleteVersion: 4,
		HasMore:       true,
		NextPageToken: "4",
		Tombstones: []*pblifecycle.MessageTombstone{{
			ConversationID: "si_alice_bob",
			Seq:            2,
			Scope:          pblifecycle.DeleteScope_DELETE_SCOPE_FOR_ME,
			Reason:         pblifecycle.DeleteReason_DELETE_REASON_USER_DELETED,
			DeleteVersion:  4,
		}},
	}}
	r := gin.New()
	r.Use(mw.GinParseOperationID(), func(c *gin.Context) {
		if userID := c.Request.Header.Get("X-Test-User"); userID != "" {
			c.Set(constant.OpUserID, userID)
		}
		c.Next()
	})
	a := NewLifecycleApi(client)
	r.POST("/lifecycle/list_tombstones", a.ListTombstones)

	var resp pblifecycle.ListTombstonesResp
	envelope := postWire(t, r, "/lifecycle/list_tombstones", "op-1", "alice", &pblifecycle.ListTombstonesReq{
		ConversationID:     "si_alice_bob",
		SinceDeleteVersion: 1,
		Limit:              10,
	}, &resp)
	if envelope.ErrCode != 0 {
		t.Fatalf("list_tombstones failed: %d %s", envelope.ErrCode, envelope.ErrMsg)
	}
	if client.calls != 1 {
		t.Fatalf("the route called the service %d times, want 1", client.calls)
	}
	if client.userID != "alice" {
		t.Fatalf("the forwarded caller is %q, want alice", client.userID)
	}
	if client.req == nil || client.req.ConversationID != "si_alice_bob" || client.req.SinceDeleteVersion != 1 || client.req.Limit != 10 {
		t.Fatalf("the forwarded request is %+v", client.req)
	}
	if resp.DeleteVersion != 4 || !resp.HasMore || resp.NextPageToken != "4" || len(resp.Tombstones) != 1 || resp.Tombstones[0].Seq != 2 {
		t.Fatalf("the response did not survive the wire: version=%d hasMore=%v token=%q tombstones=%d",
			resp.DeleteVersion, resp.HasMore, resp.NextPageToken, len(resp.Tombstones))
	}
}

// TestLifecycleRoutesAreWiredInTheRouter keeps the production router and this
// surface in step: the msg connection, the lifecycle API and the route path.
func TestLifecycleRoutesAreWiredInTheRouter(t *testing.T) {
	raw, err := os.ReadFile("router.go")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		"NewLifecycleApi(pblifecycle.NewLifecycleServiceClient(msgConn))",
		"r.Group(\"/lifecycle\")",
		".POST(\"/list_tombstones\", lifecycleApi.ListTombstones)",
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("the router does not contain %s", want)
		}
	}
}

// TestLifecycleRouteIsNotWhitelisted checks that the tombstone pull requires a
// token: the global middleware must authenticate it.
func TestLifecycleRouteIsNotWhitelisted(t *testing.T) {
	for _, entry := range Whitelist {
		if strings.HasPrefix(entry, "/lifecycle") {
			t.Fatalf("the lifecycle route %q must never skip token authentication", entry)
		}
	}
}
