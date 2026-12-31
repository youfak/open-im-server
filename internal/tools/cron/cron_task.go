package cron

import (
	"context"
	"time"

	"github.com/robfig/cron/v3"
	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	disetcd "github.com/openimsdk/open-im-server/v3/pkg/common/discovery/etcd"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/discovery/etcd"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/utils/runtimeenv"
)

type Config struct {
	CronTask    config.CronTask
	Share       config.Share
	Discovery   config.Discovery
	RedisConfig config.Redis
	// MongoConfig is only needed by the attachment collector, which reads the
	// persisted delete tasks and the authoritative references.
	MongoConfig config.Mongo
	// AttachmentConfig carries the attachment domain's storage configuration.
	//
	// The collector reads its endpoints and credentials from there, next to the
	// upload and download credential, so that the engine and bucket names the
	// two sides use can never drift apart (ADR 0010 constraint 4).
	AttachmentConfig config.Attachment
}

func Start(ctx context.Context, conf *Config, client discovery.SvcDiscoveryRegistry, service grpc.ServiceRegistrar) error {
	log.CInfo(ctx, "CRON-TASK server is initializing", "runTimeEnv", runtimeenv.RuntimeEnvironment(), "chatRecordsClearTime", conf.CronTask.CronExecuteTime, "msgDestructTime", conf.CronTask.RetainChatRecords)

	// The chat-record and object-storage tasks are refused (fail closed), but a
	// deployment that asked for them still has to be told that they are not
	// running: a requested task that is silently absent would look healthy. The
	// attachment collector is independent and must not be disabled by an
	// unrelated retention setting.
	chatRecords := conf.CronTask.RetainChatRecords > 0
	clearS3 := conf.CronTask.FileExpireTime > 0 && len(conf.CronTask.DeleteObjectType) > 0
	attachmentGC := conf.CronTask.AttachmentGC.Enable
	if !chatRecords && !clearS3 && !attachmentGC {
		log.ZInfo(ctx, "disable cron", "retainChatRecords", conf.CronTask.RetainChatRecords, "fileExpireTime", conf.CronTask.FileExpireTime, "attachmentGC", false)
		<-ctx.Done()
		return nil
	}

	// This process must not impersonate an IM administrator. The legacy tasks
	// ran under conf.Share.IMAdminUser.UserIDs[0], which made an unauthorized
	// destructive call indistinguishable from an administrator's own action.
	// The process holds no client to the message service or to the third
	// service at all, so it cannot make those calls any more; see
	// blocked_cleanup.go for why the tasks are refused.

	var (
		err    error
		locker Locker
	)
	if conf.Discovery.Enable == config.ETCD {
		cm := disetcd.NewConfigManager(client.(*etcd.SvcDiscoveryRegistryImpl).GetClient(), []string{
			conf.CronTask.GetConfigFileName(),
			conf.Share.GetConfigFileName(),
			conf.Discovery.GetConfigFileName(),
		})
		cm.Watch(ctx)
	}
	// Only the attachment collector needs a distributed lock. The blocked
	// cleanup alarms must not take one: every instance has to raise them.
	if attachmentGC {
		if conf.Discovery.Enable == config.ETCD {
			locker, err = NewEtcdLocker(client.(*etcd.SvcDiscoveryRegistryImpl).GetClient())
			if err != nil {
				return err
			}
		} else {
			builder := dbbuild.NewBuilder(nil, &conf.RedisConfig)
			rdb, err := builder.Redis(ctx)
			if err != nil {
				return err
			}
			locker = NewRedisLocker(rdb)
		}
	}

	srv := &cronServer{
		ctx:       ctx,
		config:    conf,
		cron:      cron.New(),
		locker:    locker,
		startedAt: time.Now(),
	}

	if err := srv.registerAttachmentGC(ctx, defaultAttachmentGCAssembler(conf)); err != nil {
		return err
	}
	if err := srv.registerBlockedCleanup(srv.deleteMsgTask()); err != nil {
		return err
	}
	if err := srv.registerBlockedCleanup(srv.clearS3Task()); err != nil {
		return err
	}
	if err := srv.registerClearUserMsg(); err != nil {
		return err
	}
	log.ZDebug(ctx, "start cron task", "CronExecuteTime", conf.CronTask.CronExecuteTime)
	srv.cron.Start()
	log.ZDebug(ctx, "cron task server is running")
	<-ctx.Done()
	log.ZDebug(ctx, "cron task server is shutting down")
	srv.cron.Stop()

	return nil
}

type cronServer struct {
	ctx       context.Context
	config    *Config
	cron      *cron.Cron
	locker    Locker
	startedAt time.Time
}

// registerClearUserMsg no longer schedules the legacy task, and the cron
// server no longer holds a conversation client at all.
//
// The task cleared conversations through ClearUserConversationMsg, which had
// no authorization, wrote no tombstone, kept no idempotency record and
// produced no audit, and it ran under an IM administrator account this job
// impersonated (KI-117). An unauthorized clear can remove messages that are
// still inside their retention window, so the capability is removed here
// instead of being left unused.
//
// Scheduled expiry moves into the message service, where the deletion ledger,
// the ActionAutoExpire policy and the ActorSystem principal already live
// (maintainer decision 2026-12-31, ADR 0021 §18). Until that path exists
// message auto-expiry stays paused, which is why this is logged at warning
// level: the absence of the task must not be read as "expiry runs".
func (c *cronServer) registerClearUserMsg() error {
	log.ZWarn(c.ctx, "message auto-expiry is paused: the legacy clear user msg task is not scheduled and its entry is refused; scheduled expiry runs in the message service once that path exists", nil)
	return nil
}
