// Copyright © 2024 OpenIM. All rights reserved.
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

package rpccache_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/rpccache"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/tools/log"
)

// tokenStateAuthServer answers GetExistingToken with a real token state map,
// whose keys are the live session tokens.
type tokenStateAuthServer struct {
	auth.UnimplementedAuthServer
	tokenStates map[string]int32
}

func (s *tokenStateAuthServer) GetExistingToken(context.Context, *auth.GetExistingTokenReq) (*auth.GetExistingTokenResp, error) {
	return &auth.GetExistingTokenResp{TokenStates: s.tokenStates}, nil
}

// TestAuthLocalCacheLogDoesNotCarryTheTokenMap guards the debug log of the
// auth local cache: the response it logs carries the live session tokens as
// the keys of its token state map. The log may report how many states there
// are, but the token map must never reach a log record.
func TestAuthLocalCacheLogDoesNotCarryTheTokenMap(t *testing.T) {
	const tokenSentinel = "SENTINEL-SESSION-TOKEN-7f3b1c"

	// Capture the debug log into a fresh file under the git-ignored ./logs
	// directory, where the default logger writes too. A unique prefix keeps
	// the record of an earlier run out of the assertion. The file handle of a
	// Zap logger cannot be closed, so nothing here attempts to delete it.
	if err := os.MkdirAll("logs", 0o755); err != nil {
		t.Fatalf("create the capture directory: %v", err)
	}
	prefix := fmt.Sprintf("rpccache-auth-log-guard-%d", time.Now().UnixNano())
	if err := log.InitLoggerFromConfig(
		prefix, "rpccache-auth-log-guard", "", "",
		log.LevelDebug, false, false, "./logs/", 1, 24, "test", false); err != nil {
		t.Fatalf("initialize the capturing logger: %v", err)
	}
	t.Cleanup(func() {
		_ = log.InitLoggerFromConfig(
			"DefaultLogger", "DefaultLoggerModule", "", "",
			log.LevelError, true, false, "./logs/", 1, 24, "undefined version", false)
	})

	server := grpc.NewServer()
	auth.RegisterAuthServer(server, &tokenStateAuthServer{tokenStates: map[string]int32{tokenSentinel: 1}})
	lis := bufconn.Listen(1024 * 1024)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		server.Stop()
		_ = lis.Close()
		<-served
		t.Fatalf("dial the stub auth server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		server.Stop()
		<-served
		_ = lis.Close()
	})

	cache := rpccache.NewAuthLocalCache(rpcli.NewAuthClient(conn), &config.LocalCache{}, nil)
	states, err := cache.GetExistingToken(context.Background(), "user-1", 1)
	if err != nil {
		t.Fatalf("GetExistingToken: %v", err)
	}
	if len(states) != 1 {
		t.Fatalf("GetExistingToken returned %d states, want the single stub token", len(states))
	}
	if _, ok := states[tokenSentinel]; !ok {
		t.Fatal("GetExistingToken lost the stub token state")
	}

	log.Flush()
	matches, err := filepath.Glob(filepath.Join("logs", prefix+".*"))
	if err != nil {
		t.Fatalf("locate the captured log file: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("the debug log file was not created; the assertion would be vacuous")
	}
	var captured strings.Builder
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read the captured log file: %v", err)
		}
		captured.Write(data)
	}
	logged := captured.String()
	if !strings.Contains(logged, "AuthLocalCache GetExistingToken resp") {
		t.Fatal("the response debug log was not captured; the assertion would be vacuous")
	}
	if strings.Contains(logged, tokenSentinel) {
		t.Fatal("the response debug log leaked a session token")
	}
	if !strings.Contains(logged, "tokenCount") {
		t.Fatal("the response debug log lost the non-sensitive token count")
	}
}
