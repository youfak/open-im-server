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

package prommetrics

import "github.com/prometheus/client_golang/prometheus"

// The blocked-cleanup metrics exist because a refused cleanup task must never
// look like a task that simply had nothing to do.
//
// A cleanup task that is refused (fail closed) is not running, and the data it
// would have removed keeps ageing past its threshold. An operator has to be
// able to see that the task is blocked, since when, and which age threshold is
// now overdue, without reading a log line.
var (
	CronCleanupBlockedGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "cron_cleanup_blocked",
			Help: "1 while a cleanup task is refused (fail closed) because its execution path is not authorized",
		},
		[]string{"task"},
	)
	CronCleanupBlockedSinceGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "cron_cleanup_blocked_since_timestamp_seconds",
			Help: "Unix time at which this process started refusing the cleanup task; it resets when the process restarts",
		},
		[]string{"task"},
	)
	CronCleanupBlockedDurationGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "cron_cleanup_blocked_duration_seconds",
			Help: "Seconds this process has been refusing the cleanup task",
		},
		[]string{"task"},
	)
	CronCleanupPolicyDaysGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "cron_cleanup_policy_days",
			Help: "Configured retention in days of the refused cleanup task",
		},
		[]string{"task"},
	)
	CronCleanupCutoffTimestampGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "cron_cleanup_cutoff_timestamp_seconds",
			Help: "Unix time of the age threshold currently in force; everything older than it is overdue and is not being cleaned",
		},
		[]string{"task"},
	)
	CronCleanupAlarmCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "cron_cleanup_alarm_total",
			Help: "Number of blocked-cleanup alarms raised",
		},
		[]string{"task"},
	)
)

func RegistryCron() {
	registry.MustRegister(
		CronCleanupBlockedGauge,
		CronCleanupBlockedSinceGauge,
		CronCleanupBlockedDurationGauge,
		CronCleanupPolicyDaysGauge,
		CronCleanupCutoffTimestampGauge,
		CronCleanupAlarmCounter,
	)
}
