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

package msg

import (
	"context"
	"time"

	"google.golang.org/grpc"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/open-im-server/v3/pkg/mqbuild"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache/redis"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/database/mgo"
	"github.com/openimsdk/open-im-server/v3/pkg/common/webhook"
	"github.com/openimsdk/open-im-server/v3/pkg/notification"
	"github.com/openimsdk/open-im-server/v3/pkg/rpccache"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/conversation"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/log"
)

type MessageInterceptorFunc func(ctx context.Context, globalConfig *Config, req *msg.SendMsgReq) (*sdkws.MsgData, error)

// MessageInterceptorChain defines a chain of message interceptor functions.
type MessageInterceptorChain []MessageInterceptorFunc

type Config struct {
	RpcConfig          config.Msg
	RedisConfig        config.Redis
	MongodbConfig      config.Mongo
	KafkaConfig        config.Kafka
	NotificationConfig config.Notification
	Share              config.Share
	WebhooksConfig     config.Webhooks
	LocalCacheConfig   config.LocalCache
	Discovery          config.Discovery
}

// MsgServer encapsulates dependencies required for message handling.
type msgServer struct {
	msg.UnimplementedMsgServer
	pblifecycle.UnimplementedLifecycleServiceServer
	RegisterCenter         discovery.Conn                   // Service discovery registry for service registration.
	MsgDatabase            controller.CommonMsgDatabase     // Interface for message database operations.
	UserLocalCache         *rpccache.UserLocalCache         // Local cache for user data.
	FriendLocalCache       *rpccache.FriendLocalCache       // Local cache for friend data.
	GroupLocalCache        *rpccache.GroupLocalCache        // Local cache for group data.
	ConversationLocalCache *rpccache.ConversationLocalCache // Local cache for conversation data.
	Handlers               MessageInterceptorChain          // Chain of handlers for processing messages.
	notificationSender     *notification.NotificationSender // RPC client for sending notifications.
	msgNotificationSender  *MsgNotificationSender           // RPC client for sending msg notifications.
	config                 *Config                          // Global configuration settings.
	webhookClient          *webhook.Client
	conversationClient     *rpcli.ConversationClient
	lock                   cache.Lock
	StreamMsgDatabase      controller.StreamMsgDatabase
	// tombstones is the deletion evidence. It must be present: a server that
	// cannot read it must refuse deletions and must not serve messages it
	// cannot check.
	tombstones lifecycle.Store

	// tombstoneAccess resolves, from server side state only, whether the
	// authenticated caller participates in a conversation whose tombstone
	// stream it asks for. It is never nil on a started server; a nil value
	// refuses every pull instead of assuming membership.
	tombstoneAccess lifecycleConversationAccess

	// revokeGrants resolves the explicit grants of fine-grained
	// administrative permissions. It denies every permission when no grant
	// is configured, which is the default of a new deployment.
	revokeGrants lifecycle.GrantVerifier

	// executionGate is the second stage of the two stage deletion gate. It is
	// never nil: a server that cannot verify an irreversible deletion must
	// refuse it (maintainer decision 2027-01-01, DEC-81 B1).
	executionGate lifecycle.ExecutionGate

	adminUserIDs []string

	// controlLedger remembers the control messages of a group that reached
	// the queue, so a sender that retries one does not deliver it twice.
	controlLedger controlIdempotencyLedger

	// attachmentBinder binds the encrypted attachment objects a message
	// carries. It is nil when the attachment domain cannot be reached, and a
	// message that carries an attachment is then refused.
	attachmentBinder AttachmentBinder
}

func (m *msgServer) addInterceptorHandler(interceptorFunc ...MessageInterceptorFunc) {
	m.Handlers = append(m.Handlers, interceptorFunc...)

}

func Start(ctx context.Context, config *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) error {
	dbb := dbbuild.NewBuilder(&config.MongodbConfig, &config.RedisConfig)
	mgocli, err := dbb.Mongo(ctx)
	if err != nil {
		return err
	}
	rdb, err := dbb.Redis(ctx)
	if err != nil {
		return err
	}
	builder, err := mqbuild.NewBuilder(config.Share.Queue, &config.KafkaConfig, rdb)
	if err != nil {
		return err
	}
	redisProducer, err := builder.GetTopicProducer(ctx, mqbuild.TopicToRedis)
	if err != nil {
		return err
	}
	msgDocModel, err := mgo.NewMsgMongo(mgocli.GetDB())
	if err != nil {
		return err
	}
	msgModel := redis.NewMsgCache(rdb, msgDocModel)
	seqConversation, err := mgo.NewSeqConversationMongo(mgocli.GetDB())
	if err != nil {
		return err
	}
	seqConversationCache := redis.NewSeqConversationCacheRedis(rdb, seqConversation)
	seqUser, err := mgo.NewSeqUserMongo(mgocli.GetDB())
	if err != nil {
		return err
	}
	seqUserCache := redis.NewSeqUserCacheRedis(rdb, seqUser)
	userConn, err := client.GetConn(ctx, config.Discovery.RpcService.User)
	if err != nil {
		return err
	}
	groupConn, err := client.GetConn(ctx, config.Discovery.RpcService.Group)
	if err != nil {
		return err
	}
	friendConn, err := client.GetConn(ctx, config.Discovery.RpcService.Friend)
	if err != nil {
		return err
	}
	conversationConn, err := client.GetConn(ctx, config.Discovery.RpcService.Conversation)
	if err != nil {
		return err
	}
	conversationClient := rpcli.NewConversationClient(conversationConn)
	// Fail closed at start up: without the deletion ledger the service must
	// not run at all, because it could neither record a deletion nor hide one.
	tombstones, err := lifecycle.NewMongoStore(mgocli.GetDB())
	if err != nil {
		return err
	}
	// The message database needs the ledger: a message a tombstone removed must
	// not stay readable through the copy every quote of it embeds.
	msgDatabase := controller.NewCommonMsgDatabase(msgDocModel, msgModel, seqUserCache, seqConversationCache, redisProducer, tombstones)
	// Fail closed at start up: an invalid permission grant must stop the
	// service instead of running with an unusable grant.
	revokeGrants, err := newGrantVerifier(config.Share.Permissions)
	if err != nil {
		return err
	}
	// Fail closed at start up: no durable audit sink exists yet, so every
	// irreversible deletion is refused until the audit persistence, the
	// fine-grained permission and the protocol fields of DEC-81 B1, B3 and B7
	// are implemented and independently accepted. This is a temporary blocking
	// state the maintainer authorized, not a fix, and the legitimate
	// administrator deletion path must keep being implemented.
	executionGate := lifecycle.FailClosedExecutionGate()
	s := &msgServer{
		MsgDatabase:            msgDatabase,
		RegisterCenter:         client,
		UserLocalCache:         rpccache.NewUserLocalCache(rpcli.NewUserClient(userConn), &config.LocalCacheConfig, rdb),
		GroupLocalCache:        rpccache.NewGroupLocalCache(rpcli.NewGroupClient(groupConn), &config.LocalCacheConfig, rdb),
		ConversationLocalCache: rpccache.NewConversationLocalCache(conversationClient, &config.LocalCacheConfig, rdb),
		FriendLocalCache:       rpccache.NewFriendLocalCache(rpcli.NewRelationClient(friendConn), &config.LocalCacheConfig, rdb),
		config:                 config,
		webhookClient:          webhook.NewWebhookClient(config.WebhooksConfig.URL),
		conversationClient:     conversationClient,
		lock:                   redis.NewLock(rdb),
		StreamMsgDatabase:      controller.NewStreamMsgDatabase(redis.NewStreamMsg(rdb)),
		tombstones:             tombstones,
		revokeGrants:           revokeGrants,
		executionGate:          executionGate,
		adminUserIDs:           config.Share.IMAdminUser.UserIDs,
		controlLedger:          newRedisControlIdempotencyLedger(rdb),
	}

	// The attachment domain is optional: a deployment that does not offer
	// encrypted attachments must keep serving every other message. A missing
	// connection therefore only refuses the messages that carry an attachment,
	// and the lookup is bounded so an unreachable domain cannot hold the
	// start-up of the message service.
	if name := config.Discovery.RpcService.E2EE; name != "" {
		connCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		e2eeConn, connErr := client.GetConn(connCtx, name)
		cancel()
		if connErr != nil {
			log.ZWarn(ctx, "the attachment domain is unreachable; a message that carries an encrypted attachment will be refused", connErr)
		} else {
			s.attachmentBinder = NewAttachmentBinder(pbattachment.NewAttachmentServiceClient(e2eeConn))
		}
	}

	s.tombstoneAccess = newLifecycleAccess(conversationClient, s.GroupLocalCache)

	s.notificationSender = notification.NewNotificationSender(&config.NotificationConfig, notification.WithLocalSendMsg(s.SendMsg))
	s.msgNotificationSender = NewMsgNotificationSender(config, notification.WithLocalSendMsg(s.SendMsg))

	msg.RegisterMsgServer(server, s)
	pblifecycle.RegisterLifecycleServiceServer(server, s)

	return nil
}

func (m *msgServer) conversationAndGetRecvID(conversation *conversation.Conversation, userID string) string {
	if conversation.ConversationType == constant.SingleChatType ||
		conversation.ConversationType == constant.NotificationChatType {
		if userID == conversation.OwnerUserID {
			return conversation.UserID
		} else {
			return conversation.OwnerUserID
		}
	} else if conversation.ConversationType == constant.ReadGroupChatType {
		return conversation.GroupID
	}
	return ""
}
