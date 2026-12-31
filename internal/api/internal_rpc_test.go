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
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/internal/internalrpc"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/discovery/inprocess"
	"github.com/openimsdk/tools/mcontext"
)

const (
	entrySecret  = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
	entryMethod  = "/openim.msggateway.msgGateway/GetUsersOnlineStatus"
	entryOther   = "/openim.msggateway.msgGateway/SuperGroupOnlineBatchPushOneMsg"
	entryService = "messagegateway-rpc-service"
)

// recordingConn records what the entry actually invoked and under which identity.
type recordingConn struct {
	calls       int
	method      string
	opUserID    string
	admin       bool
	deadlineSet bool
	deadlineIn  time.Duration
}

func (c *recordingConn) Invoke(ctx context.Context, method string, _ any, _ any, _ ...grpc.CallOption) error {
	c.calls++
	c.method = method
	c.opUserID = mcontext.GetOpUserID(ctx)
	c.admin = authverify.IsAdmin(ctx)
	if deadline, ok := ctx.Deadline(); ok {
		c.deadlineSet = true
		c.deadlineIn = time.Until(deadline)
	}
	return nil
}

func (c *recordingConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("stream is not implemented")
}

type fakeRegistry struct{ conn *recordingConn }

func (f *fakeRegistry) GetConn(context.Context, string, ...grpc.DialOption) (grpc.ClientConnInterface, error) {
	return f.conn, nil
}

func (f *fakeRegistry) GetConns(context.Context, string, ...grpc.DialOption) ([]grpc.ClientConnInterface, error) {
	return []grpc.ClientConnInterface{f.conn}, nil
}

func (f *fakeRegistry) IsSelfNode(grpc.ClientConnInterface) bool { return false }

func (f *fakeRegistry) SetKey(context.Context, string, []byte) error { return nil }

func (f *fakeRegistry) SetWithLease(context.Context, string, []byte, int64) error { return nil }

func (f *fakeRegistry) GetKey(context.Context, string) ([]byte, error) { return nil, nil }

func (f *fakeRegistry) GetKeyWithPrefix(context.Context, string) ([][]byte, error) { return nil, nil }

func (f *fakeRegistry) WatchKey(context.Context, string, discovery.WatchKeyHandler) error { return nil }

func (f *fakeRegistry) AddOption(...grpc.DialOption) {}

func (f *fakeRegistry) Register(context.Context, string, string, int, ...grpc.DialOption) error {
	return nil
}

func (f *fakeRegistry) Close() {}

func entryShare(cred config.InternalRPCCredential) config.Share {
	share := config.Share{Secret: "share-secret-is-not-a-credential"}
	share.InternalRPC = config.InternalRPC{
		Enabled:     true,
		Self:        cred.ID,
		Credentials: []config.InternalRPCCredential{cred},
		// httptest.NewRequest reports the peer as 192.0.2.1:1234.
		AllowSourceCIDRs:   []string{"192.0.2.0/24"},
		RateLimitPerSecond: 100,
		RateLimitBurst:     10,
		InvokeTimeoutMs:    5000,
	}
	return share
}

func newEntryEngine(t *testing.T, share config.Share) (*gin.Engine, *recordingConn) {
	t.Helper()
	guard, err := internalrpc.New(share)
	if err != nil {
		t.Fatalf("internalrpc.New returned %v", err)
	}
	conn := &recordingConn{}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerInternalRPCEntry(context.Background(), r, guard, &fakeRegistry{conn: conn})
	return r, conn
}

func postInvoke(t *testing.T, r *gin.Engine, req inprocess.InvokeRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	w := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, inprocess.BroadcastPath, bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, httpReq)
	return w
}

func responseErrCode(t *testing.T, w *httptest.ResponseRecorder) int {
	t.Helper()
	var resp struct {
		ErrCode int `json:"errCode"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", w.Body.String(), err)
	}
	return resp.ErrCode
}

func TestEntryAllowsAllowlistedMethod(t *testing.T) {
	r, conn := newEntryEngine(t, entryShare(config.InternalRPCCredential{
		ID:                  "node-a",
		Secret:              entrySecret,
		AllowMethods:        []string{entryMethod},
		AllowAssertOpUserID: true,
	}))
	w := postInvoke(t, r, inprocess.InvokeRequest{
		Service:  entryService,
		Method:   entryMethod,
		Secret:   entrySecret,
		OpUserID: "user-1",
	})
	if code := responseErrCode(t, w); code != 0 {
		t.Fatalf("errCode = %d, want 0; body %s", code, w.Body.String())
	}
	if conn.calls != 1 {
		t.Fatalf("handler invoked %d times, want 1", conn.calls)
	}
	if conn.method != entryMethod {
		t.Fatalf("invoked method = %q, want %q", conn.method, entryMethod)
	}
	if conn.opUserID != "user-1" {
		t.Fatalf("operating user = %q, want user-1", conn.opUserID)
	}
	if conn.admin {
		t.Fatal("administrator authority was granted without allowAssertAdmin")
	}
	if strings.Contains(w.Body.String(), entrySecret) {
		t.Fatal("the response leaked the credential secret")
	}
}

func TestEntryRefusesUnauthorizedCalls(t *testing.T) {
	r, conn := newEntryEngine(t, entryShare(config.InternalRPCCredential{
		ID:           "node-a",
		Secret:       entrySecret,
		AllowMethods: []string{entryMethod},
	}))
	cases := []struct {
		name string
		req  inprocess.InvokeRequest
	}{
		{"unknown secret", inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: "another-secret-that-is-long-enough"}},
		{"method outside the allowlist", inprocess.InvokeRequest{Service: entryService, Method: entryOther, Secret: entrySecret}},
		{"forbidden method", inprocess.InvokeRequest{Service: entryService, Method: "/openim.msg.msg/RevokeMsg", Secret: entrySecret}},
		{"operating user assertion", inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret, OpUserID: "user-1"}},
		{"administrator assertion", inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret, Admin: true}},
		{"empty method", inprocess.InvokeRequest{Service: entryService, Secret: entrySecret}},
		{"empty secret", inprocess.InvokeRequest{Service: entryService, Method: entryMethod}},
		{"empty service", inprocess.InvokeRequest{Method: entryMethod, Secret: entrySecret}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn.calls = 0
			w := postInvoke(t, r, tc.req)
			if code := responseErrCode(t, w); code == 0 {
				t.Fatalf("the call was allowed; body %s", w.Body.String())
			}
			if conn.calls != 0 {
				t.Fatalf("handler invoked %d times, want 0", conn.calls)
			}
			if strings.Contains(w.Body.String(), entrySecret) {
				t.Fatal("the response leaked the credential secret")
			}
		})
	}
}

func TestEntryAppliesAdministratorAssertionOnlyWhenAllowed(t *testing.T) {
	r, conn := newEntryEngine(t, entryShare(config.InternalRPCCredential{
		ID:               "node-a",
		Secret:           entrySecret,
		AllowMethods:     []string{entryMethod},
		AllowAssertAdmin: true,
	}))
	w := postInvoke(t, r, inprocess.InvokeRequest{
		Service: entryService,
		Method:  entryMethod,
		Secret:  entrySecret,
		Admin:   true,
	})
	if code := responseErrCode(t, w); code != 0 {
		t.Fatalf("errCode = %d, want 0; body %s", code, w.Body.String())
	}
	if !conn.admin {
		t.Fatal("the administrator assertion was not applied")
	}
}

func TestDisabledEntryIsNotRegistered(t *testing.T) {
	r, conn := newEntryEngine(t, config.Share{})
	w := postInvoke(t, r, inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret})
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusNotFound)
	}
	if conn.calls != 0 {
		t.Fatalf("handler invoked %d times, want 0", conn.calls)
	}
}

func TestEntryRefusesASourceOutsideTheAllowlist(t *testing.T) {
	share := entryShare(config.InternalRPCCredential{
		ID:           "node-a",
		Secret:       entrySecret,
		AllowMethods: []string{entryMethod},
	})
	share.InternalRPC.AllowSourceCIDRs = []string{"198.51.100.0/24"}
	r, conn := newEntryEngine(t, share)
	w := postInvoke(t, r, inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret})
	if code := responseErrCode(t, w); code == 0 {
		t.Fatalf("the call from a source outside the allowlist was allowed; body %s", w.Body.String())
	}
	if conn.calls != 0 {
		t.Fatalf("handler invoked %d times, want 0", conn.calls)
	}
	if strings.Contains(w.Body.String(), entrySecret) {
		t.Fatal("the response leaked the credential secret")
	}
}

func TestEntryRefusesWhenTheCredentialBudgetIsSpent(t *testing.T) {
	share := entryShare(config.InternalRPCCredential{
		ID:           "node-a",
		Secret:       entrySecret,
		AllowMethods: []string{entryMethod},
	})
	share.InternalRPC.RateLimitBurst = 1
	r, conn := newEntryEngine(t, share)
	req := inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret}
	first := postInvoke(t, r, req)
	if code := responseErrCode(t, first); code != 0 {
		t.Fatalf("the first call was refused; body %s", first.Body.String())
	}
	second := postInvoke(t, r, req)
	if code := responseErrCode(t, second); code == 0 {
		t.Fatalf("the second call was allowed; body %s", second.Body.String())
	}
	if conn.calls != 1 {
		t.Fatalf("handler invoked %d times, want 1", conn.calls)
	}
}

func TestEntryBoundsTheRelayedCall(t *testing.T) {
	share := entryShare(config.InternalRPCCredential{
		ID:           "node-a",
		Secret:       entrySecret,
		AllowMethods: []string{entryMethod},
	})
	share.InternalRPC.InvokeTimeoutMs = 3000
	r, conn := newEntryEngine(t, share)
	w := postInvoke(t, r, inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret})
	if code := responseErrCode(t, w); code != 0 {
		t.Fatalf("errCode = %d, want 0; body %s", code, w.Body.String())
	}
	if conn.calls != 1 {
		t.Fatalf("handler invoked %d times, want 1", conn.calls)
	}
	if !conn.deadlineSet {
		t.Fatal("the relayed call carried no deadline")
	}
	if conn.deadlineIn <= 0 || conn.deadlineIn > 3*time.Second {
		t.Fatalf("deadline in %v, want (0, 3s]", conn.deadlineIn)
	}
}

func TestHandlerRefusesWithoutAnEnabledGuard(t *testing.T) {
	disabled, err := internalrpc.New(config.Share{})
	if err != nil {
		t.Fatalf("internalrpc.New returned %v", err)
	}
	cases := []struct {
		name  string
		guard *internalrpc.Guard
	}{
		{"disabled guard", disabled},
		{"nil guard", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &recordingConn{}
			gin.SetMode(gin.TestMode)
			r := gin.New()
			r.POST(inprocess.BroadcastPath, (&internalApi{guard: tc.guard, client: &fakeRegistry{conn: conn}}).RpcInvoke)
			w := postInvoke(t, r, inprocess.InvokeRequest{Service: entryService, Method: entryMethod, Secret: entrySecret})
			if code := responseErrCode(t, w); code == 0 {
				t.Fatalf("the call was allowed; body %s", w.Body.String())
			}
			if conn.calls != 0 {
				t.Fatalf("handler invoked %d times, want 0", conn.calls)
			}
		})
	}
}
