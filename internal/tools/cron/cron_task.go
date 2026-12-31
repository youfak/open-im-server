package cron

import (
	"context"

	"github.com/robfig/cron/v3"
	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	disetcd "github.com/openimsdk/open-im-server/v3/pkg/common/discovery/etcd"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/third"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/discovery/etcd"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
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
	// The chat-record tasks and the attachment collector are independent. The
	// collector must not be silently disabled by an unrelated retention
	// setting, and a deployment that turned both off must not open connections
	// it will never use.
	chatRecords := conf.CronTask.RetainChatRecords >= 1
	attachmentGC := conf.CronTask.AttachmentGC.Enable
	if !chatRecords && !attachmentGC {
		log.ZInfo(ctx, "disable cron", "retainChatRecords", conf.CronTask.RetainChatRecords, "attachmentGC", false)
		<-ctx.Done()
		return nil
	}
	ctx = mcontext.SetOpUserID(ctx, conf.Share.IMAdminUser.UserIDs[0])

	var (
		err         error
		msgClient   msg.MsgClient
		thirdClient third.ThirdClient
	)
	if chatRecords {
		msgConn, err := client.GetConn(ctx, conf.Discovery.RpcService.Msg)
		if err != nil {
			return err
		}
		thirdConn, err := client.GetConn(ctx, conf.Discovery.RpcService.Third)
		if err != nil {
			return err
		}
		msgClient = msg.NewMsgClient(msgConn)
		thirdClient = third.NewThirdClient(thirdConn)
	}

	var locker Locker
	if conf.Discovery.Enable == config.ETCD {
		cm := disetcd.NewConfigManager(client.(*etcd.SvcDiscoveryRegistryImpl).GetClient(), []string{
			conf.CronTask.GetConfigFileName(),
			conf.Share.GetConfigFileName(),
			conf.Discovery.GetConfigFileName(),
		})
		cm.Watch(ctx)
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

	srv := &cronServer{
		ctx:         ctx,
		config:      conf,
		cron:        cron.New(),
		msgClient:   msgClient,
		thirdClient: thirdClient,
		locker:      locker,
	}

	if err := srv.registerAttachmentGC(ctx, defaultAttachmentGCAssembler(conf)); err != nil {
		return err
	}
	if chatRecords {
		if err := srv.registerClearS3(); err != nil {
			return err
		}
		if err := srv.registerDeleteMsg(); err != nil {
			return err
		}
		if err := srv.registerClearUserMsg(); err != nil {
			return err
		}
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
	ctx         context.Context
	config      *Config
	cron        *cron.Cron
	msgClient   msg.MsgClient
	thirdClient third.ThirdClient
	locker      Locker
}

func (c *cronServer) registerClearS3() error {
	if c.config.CronTask.FileExpireTime <= 0 || len(c.config.CronTask.DeleteObjectType) == 0 {
		log.ZInfo(c.ctx, "disable scheduled cleanup of s3", "fileExpireTime", c.config.CronTask.FileExpireTime, "deleteObjectType", c.config.CronTask.DeleteObjectType)
		return nil
	}
	_, err := c.cron.AddFunc(c.config.CronTask.CronExecuteTime, func() {
		c.locker.ExecuteWithLock(c.ctx, "clearS3", c.clearS3)
	})
	return errs.WrapMsg(err, "failed to register clear s3 cron task")
}

func (c *cronServer) registerDeleteMsg() error {
	if c.config.CronTask.RetainChatRecords <= 0 {
		log.ZInfo(c.ctx, "disable scheduled cleanup of chat records", "retainChatRecords", c.config.CronTask.RetainChatRecords)
		return nil
	}
	_, err := c.cron.AddFunc(c.config.CronTask.CronExecuteTime, func() {
		c.locker.ExecuteWithLock(c.ctx, "deleteMsg", c.deleteMsg)
	})
	return errs.WrapMsg(err, "failed to register delete msg cron task")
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
