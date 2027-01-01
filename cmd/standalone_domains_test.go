// Copyright © 2023 OpenIM. All rights reserved.
// Licensed under the Apache License, version 2.0 (the "License");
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

package main

import (
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/api"
	"github.com/openimsdk/open-im-server/v3/internal/msggateway"
	"github.com/openimsdk/open-im-server/v3/internal/msgtransfer"
	"github.com/openimsdk/open-im-server/v3/internal/push"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/auth"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/conversation"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/group"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/msg"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/relation"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/third"
	"github.com/openimsdk/open-im-server/v3/internal/rpc/user"
	"github.com/openimsdk/open-im-server/v3/internal/tools/cron"
)

// TestStandaloneCanConfigureEveryDomainItMounts pins that the single-process
// entry can supply every configuration field of every domain it mounts.
//
// The entry resolves a domain's configuration by looking the type of each field
// up in the documents of AllConfig. A domain that asks for a document AllConfig
// does not carry therefore cannot be configured at all, and the process refuses
// to start with "config field ... not found". That is not a configuration
// mistake an operator can fix: it is a build that cannot come up, so it is
// pinned here instead of being discovered by a deployment.
func TestStandaloneCanConfigureEveryDomainItMounts(t *testing.T) {
	cmd := newStandaloneCmds(t, t.TempDir())

	domains := []struct {
		name string
		conf any
	}{
		{"auth", &auth.Config{}},
		{"conversation", &conversation.Config{}},
		{"relation", &relation.Config{}},
		{"group", &group.Config{}},
		{"msg", &msg.Config{}},
		{"third", &third.Config{}},
		{"user", &user.Config{}},
		{"e2ee", &e2eeStandaloneConfig{}},
		{"push", &push.Config{}},
		{"msggateway", &msggateway.Config{}},
		{"msgtransfer", &msgtransfer.Config{}},
		{"api", &api.Config{}},
		{"cron", &cron.Config{}},
	}

	for _, domain := range domains {
		t.Run(domain.name, func(t *testing.T) {
			if err := cmd.parseConf(domain.conf); err != nil {
				t.Fatalf("the standalone entry cannot configure the %s domain: %v", domain.name, err)
			}
		})
	}
}
