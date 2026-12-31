package cron

import (
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/prommetrics"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

const (
	blockedTaskDeleteMsg = "deleteMsg"
	blockedTaskClearS3   = "clearS3"
)

// blockedCleanupReason is carried by every alarm, so that an operator reading a
// log line or a metric never has to guess why a cleanup task is silent.
//
// The two legacy tasks ran under an IM administrator account this process
// impersonated, over a cross-process call whose only authorization was that the
// caller is an IM admin. Neither wrote a tombstone, kept an idempotency record
// or produced an audit trail, and the object task deleted by age without
// checking whether anything still referenced the object. Both are refused until
// they run inside the service that owns the data, under a dedicated restricted
// system principal (KI-137, KI-150).
const blockedCleanupReason = "the legacy execution path runs under an IM administrator account this process impersonated, over a cross-process call whose only authorization is that the caller is an IM admin; it writes no tombstone, keeps no idempotency record, produces no audit, and for objects it deletes by age without checking references (KI-137, KI-150). The task is refused until it runs inside the service that owns the data, under a dedicated restricted system principal"

// blockedCleanupTask describes one legacy cleanup task whose execution path is
// refused.
type blockedCleanupTask struct {
	name string
	// requested reports whether the deployment asked for this cleanup at all.
	// A task nobody enabled is not blocked: nothing is expected of it, so it
	// must not raise an alarm that would train operators to ignore alarms.
	requested bool
	// policyDays is the configured retention in days, which is the age
	// threshold the task would have applied.
	policyDays int
	// objectGroups is the configured object scope; it is empty for chat
	// records.
	objectGroups []string
}

// cutoff returns the age threshold currently in force. Everything older than it
// is overdue and is not being cleaned while the task stays refused.
func (t blockedCleanupTask) cutoff(now time.Time) time.Time {
	return now.Add(-time.Hour * 24 * time.Duration(t.policyDays))
}

// blockedCleanupReport is what one alarm observed. It is returned so that the
// alarm is observable without scraping a metric.
type blockedCleanupReport struct {
	task           string
	policyDays     int
	objectGroups   []string
	cutoff         time.Time
	blockedSince   time.Time
	blockedSeconds int64
}

func (c *cronServer) deleteMsgTask() blockedCleanupTask {
	return blockedCleanupTask{
		name:       blockedTaskDeleteMsg,
		requested:  c.config.CronTask.RetainChatRecords > 0,
		policyDays: c.config.CronTask.RetainChatRecords,
	}
}

func (c *cronServer) clearS3Task() blockedCleanupTask {
	return blockedCleanupTask{
		name:         blockedTaskClearS3,
		requested:    c.config.CronTask.FileExpireTime > 0 && len(c.config.CronTask.DeleteObjectType) > 0,
		policyDays:   c.config.CronTask.FileExpireTime,
		objectGroups: c.config.CronTask.DeleteObjectType,
	}
}

// registerBlockedCleanup schedules the alarm of a refused cleanup task.
//
// It deliberately takes no distributed lock. Every instance has to raise the
// alarm: an instance that silently skipped its turn would make a blocked task
// look healthy.
//
// A requested task without a usable schedule makes registration fail, so that
// the process does not start in a state where nothing would ever raise the
// alarm.
func (c *cronServer) registerBlockedCleanup(task blockedCleanupTask) error {
	if !task.requested {
		log.ZInfo(c.ctx, "cleanup task is not requested by the configuration; nothing is blocked", "task", task.name)
		return nil
	}
	c.reportBlockedCleanup(task)
	_, err := c.cron.AddFunc(c.config.CronTask.CronExecuteTime, func() {
		c.reportBlockedCleanup(task)
	})
	return errs.WrapMsg(err, "failed to register the blocked cleanup alarm of "+task.name)
}

// blockedSince reports when this process started refusing the cleanup tasks.
//
// The value resets with the process, which is stated on the metric: the age
// threshold, not this timestamp, is what determines how much data is overdue.
func (c *cronServer) blockedSince(now time.Time) time.Time {
	if c.startedAt.IsZero() {
		return now
	}
	return c.startedAt
}

// reportBlockedCleanup raises the alarm and refreshes the metrics. It performs
// no deletion of any kind.
func (c *cronServer) reportBlockedCleanup(task blockedCleanupTask) blockedCleanupReport {
	now := time.Now()
	cutoff := task.cutoff(now)
	blockedSince := c.blockedSince(now)
	report := blockedCleanupReport{
		task:           task.name,
		policyDays:     task.policyDays,
		objectGroups:   task.objectGroups,
		cutoff:         cutoff,
		blockedSince:   blockedSince,
		blockedSeconds: int64(now.Sub(blockedSince).Seconds()),
	}

	prommetrics.CronCleanupBlockedGauge.WithLabelValues(task.name).Set(1)
	prommetrics.CronCleanupBlockedSinceGauge.WithLabelValues(task.name).Set(float64(blockedSince.Unix()))
	prommetrics.CronCleanupBlockedDurationGauge.WithLabelValues(task.name).Set(now.Sub(blockedSince).Seconds())
	prommetrics.CronCleanupPolicyDaysGauge.WithLabelValues(task.name).Set(float64(task.policyDays))
	prommetrics.CronCleanupCutoffTimestampGauge.WithLabelValues(task.name).Set(float64(cutoff.Unix()))
	prommetrics.CronCleanupAlarmCounter.WithLabelValues(task.name).Inc()

	log.ZError(c.ctx, "cleanup task is refused (fail closed) and is not running", nil,
		"task", report.task,
		"reason", blockedCleanupReason,
		"policyDays", report.policyDays,
		"objectGroups", report.objectGroups,
		"cutoff", cutoff.UTC().Format(time.RFC3339),
		"blockedSince", blockedSince.UTC().Format(time.RFC3339),
		"blockedSeconds", report.blockedSeconds,
	)
	return report
}
