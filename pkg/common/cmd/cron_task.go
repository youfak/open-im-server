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

	"github.com/spf13/cobra"

	"github.com/openimsdk/open-im-server/v3/internal/tools/cron"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/startrpc"
	"github.com/openimsdk/open-im-server/v3/version"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/system/program"
)

type CronTaskCmd struct {
	*RootCmd
	ctx            context.Context
	configMap      map[string]any
	cronTaskConfig *cron.Config
}

func NewCronTaskCmd() *CronTaskCmd {
	var cronTaskConfig cron.Config
	ret := &CronTaskCmd{cronTaskConfig: &cronTaskConfig}
	ret.configMap = map[string]any{
		config.OpenIMCronTaskCfgFileName: &cronTaskConfig.CronTask,
		config.ShareFileName:             &cronTaskConfig.Share,
		config.DiscoveryConfigFilename:   &cronTaskConfig.Discovery,
		config.RedisConfigFileName:       &cronTaskConfig.RedisConfig,
		config.MongodbConfigFileName:     &cronTaskConfig.MongoConfig,
	}
	ret.RootCmd = NewRootCmd(program.GetProcessName(), WithConfigMap(ret.configMap))
	ret.ctx = context.WithValue(context.Background(), "version", version.Version)
	ret.Command.RunE = func(cmd *cobra.Command, args []string) error {
		return ret.runE()
	}
	return ret
}

func (a *CronTaskCmd) Exec() error {
	return a.Execute()
}

func (a *CronTaskCmd) runE() error {
	var prometheus config.Prometheus
	// The collector's endpoints and credentials live in the attachment domain's
	// own configuration file, so that the uploader and the collector cannot
	// drift apart. It is loaded only when the collector is enabled: a
	// deployment that never enabled it must not start failing because a file it
	// does not use is missing, and a deployment that enabled it must not run
	// without it.
	if a.cronTaskConfig.CronTask.AttachmentGC.Enable {
		if err := config.Load(
			a.ConfigPath(),
			config.OpenIMRPCAttachmentCfgFileName,
			config.EnvPrefixMap[config.OpenIMRPCAttachmentCfgFileName],
			&a.cronTaskConfig.AttachmentConfig,
		); err != nil {
			return errs.WrapMsg(err, "the attachment collector is enabled but its storage configuration could not be loaded")
		}
	}
	return startrpc.Start(
		a.ctx, &a.cronTaskConfig.Discovery,
		nil,
		nil,
		&prometheus,
		"", "",
		true,
		nil, 0,
		"",
		nil,
		a.cronTaskConfig,
		[]string{},
		[]string{},
		cron.Start,
	)
}
