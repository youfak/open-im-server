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

package cmd

import (
	"context"

	"github.com/openimsdk/open-im-server/v3/internal/rpc/e2ee"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/startrpc"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/tools/system/program"
	"github.com/spf13/cobra"
)

type E2EERpcCmd struct {
	*RootCmd
	ctx        context.Context
	configMap  map[string]any
	e2eeConfig *e2ee.Config
}

func NewE2EERpcCmd() *E2EERpcCmd {
	var e2eeConfig e2ee.Config
	ret := &E2EERpcCmd{e2eeConfig: &e2eeConfig}
	ret.configMap = map[string]any{
		config.OpenIMRPCE2EECfgFileName: &e2eeConfig.RpcConfig,
		config.ShareFileName:            &e2eeConfig.Share,
		config.LocalCacheConfigFileName: &e2eeConfig.LocalCacheConfig,
		config.DiscoveryConfigFilename:  &e2eeConfig.Discovery,
		config.MongodbConfigFileName:    &e2eeConfig.MongoConfig,
		config.RedisConfigFileName:      &e2eeConfig.RedisConfig,
	}
	ret.RootCmd = NewRootCmd(program.GetProcessName(), WithConfigMap(ret.configMap))
	ret.ctx = context.WithValue(context.Background(), "version", version.Version)
	ret.Command.RunE = func(cmd *cobra.Command, args []string) error {
		return ret.runE()
	}

	return ret
}

func (e *E2EERpcCmd) Exec() error {
	return e.Execute()
}

func (e *E2EERpcCmd) runE() error {
	return startrpc.Start(e.ctx, &e.e2eeConfig.Discovery, &e.e2eeConfig.RpcConfig.CircuitBreaker, &e.e2eeConfig.RpcConfig.RateLimiter, &e.e2eeConfig.RpcConfig.Prometheus, e.e2eeConfig.RpcConfig.RPC.ListenIP,
		e.e2eeConfig.RpcConfig.RPC.RegisterIP, e.e2eeConfig.RpcConfig.RPC.AutoSetPorts, e.e2eeConfig.RpcConfig.RPC.Ports,
		e.Index(), e.e2eeConfig.Discovery.RpcService.E2EE, nil, e.e2eeConfig,
		[]string{
			e.e2eeConfig.RpcConfig.GetConfigFileName(),
			e.e2eeConfig.Share.GetConfigFileName(),
			e.e2eeConfig.Discovery.GetConfigFileName(),
		},
		[]string{
			e.e2eeConfig.Discovery.RpcService.MessageGateway,
		},
		e2ee.Start)
}
