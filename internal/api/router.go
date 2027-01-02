package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-contrib/gzip"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-playground/validator/v10"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/openimsdk/open-im-server/v3/internal/api/jssdk"
	"github.com/openimsdk/open-im-server/v3/internal/internalrpc"
	"github.com/openimsdk/open-im-server/v3/pkg/authverify"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/common/discovery/inprocess"
	"github.com/openimsdk/open-im-server/v3/pkg/common/prommetrics"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	pbattachment "github.com/openimsdk/protocol/attachment"
	pbAuth "github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/conversation"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/protocol/group"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/relation"
	"github.com/openimsdk/protocol/third"
	"github.com/openimsdk/protocol/user"
	"github.com/openimsdk/tools/a2r"
	"github.com/openimsdk/tools/apiresp"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/discovery/etcd"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
	"github.com/openimsdk/tools/mw"
)

const (
	NoCompression      = -1
	DefaultCompression = 0
	BestCompression    = 1
	BestSpeed          = 2
)

func prommetricsGin() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		path := c.FullPath()
		if c.Writer.Status() == http.StatusNotFound {
			prommetrics.HttpCall("<404>", c.Request.Method, c.Writer.Status())
		} else {
			prommetrics.HttpCall(path, c.Request.Method, c.Writer.Status())
		}
		if resp := apiresp.GetGinApiResponse(c); resp != nil {
			prommetrics.APICall(path, c.Request.Method, resp.ErrCode)
		}
	}
}

func newGinRouter(ctx context.Context, client discovery.SvcDiscoveryRegistry, cfg *Config) (*gin.Engine, error) {
	authConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Auth)
	if err != nil {
		return nil, err
	}
	userConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.User)
	if err != nil {
		return nil, err
	}
	groupConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Group)
	if err != nil {
		return nil, err
	}
	friendConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Friend)
	if err != nil {
		return nil, err
	}
	conversationConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Conversation)
	if err != nil {
		return nil, err
	}
	thirdConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Third)
	if err != nil {
		return nil, err
	}
	msgConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.Msg)
	if err != nil {
		return nil, err
	}
	e2eeConn, err := client.GetConn(ctx, cfg.Discovery.RpcService.E2EE)
	if err != nil {
		return nil, err
	}
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	if v, ok := binding.Validator.Engine().(*validator.Validate); ok {
		_ = v.RegisterValidation("required_if", RequiredIf)
	}
	switch cfg.API.Api.CompressionLevel {
	case NoCompression:
	case DefaultCompression:
		r.Use(gzip.Gzip(gzip.DefaultCompression))
	case BestCompression:
		r.Use(gzip.Gzip(gzip.BestCompression))
	case BestSpeed:
		r.Use(gzip.Gzip(gzip.BestSpeed))
	}

	// Use rate limiter middleware
	if cfg.API.RateLimiter.Enable {
		rl := &RateLimiter{
			Enable:       cfg.API.RateLimiter.Enable,
			Window:       cfg.API.RateLimiter.Window,
			Bucket:       cfg.API.RateLimiter.Bucket,
			CPUThreshold: cfg.API.RateLimiter.CPUThreshold,
		}
		r.Use(RateLimitMiddleware(rl))
	}

	if config.Standalone() {
		r.Use(func(c *gin.Context) {
			c.Set(authverify.CtxAdminUserIDsKey, cfg.Share.IMAdminUser.UserIDs)
		})
	}
	r.Use(GinLogger(), prommetricsGin(), gin.RecoveryWithWriter(gin.DefaultErrorWriter, ginPanicErr), mw.CorsHandler(),
		mw.GinParseOperationID(), GinParseToken(rpcli.NewAuthClient(authConn)), setGinIsAdmin(cfg.Share.IMAdminUser.UserIDs))

	u := NewUserApi(user.NewUserClient(userConn), client, cfg.Discovery.RpcService)
	{
		userRouterGroup := r.Group("/user")
		userRouterGroup.POST("/user_register", u.UserRegister)
		userRouterGroup.POST("/update_user_info", u.UpdateUserInfo)
		userRouterGroup.POST("/update_user_info_ex", u.UpdateUserInfoEx)
		userRouterGroup.POST("/set_global_msg_recv_opt", u.SetGlobalRecvMessageOpt)
		userRouterGroup.POST("/get_users_info", u.GetUsersPublicInfo)
		userRouterGroup.POST("/get_all_users_uid", u.GetAllUsersID)
		userRouterGroup.POST("/account_check", u.AccountCheck)
		userRouterGroup.POST("/get_users", u.GetUsers)
		userRouterGroup.POST("/get_users_online_status", u.GetUsersOnlineStatus)
		userRouterGroup.POST("/get_users_online_token_detail", u.GetUsersOnlineTokenDetail)
		userRouterGroup.POST("/subscribe_users_status", u.SubscriberStatus)
		userRouterGroup.POST("/get_users_status", u.GetUserStatus)
		userRouterGroup.POST("/get_subscribe_users_status", u.GetSubscribeUsersStatus)

		userRouterGroup.POST("/process_user_command_add", u.ProcessUserCommandAdd)
		userRouterGroup.POST("/process_user_command_delete", u.ProcessUserCommandDelete)
		userRouterGroup.POST("/process_user_command_update", u.ProcessUserCommandUpdate)
		userRouterGroup.POST("/process_user_command_get", u.ProcessUserCommandGet)
		userRouterGroup.POST("/process_user_command_get_all", u.ProcessUserCommandGetAll)

		userRouterGroup.POST("/add_notification_account", u.AddNotificationAccount)
		userRouterGroup.POST("/update_notification_account", u.UpdateNotificationAccountInfo)
		userRouterGroup.POST("/search_notification_account", u.SearchNotificationAccount)

		userRouterGroup.POST("/get_user_client_config", u.GetUserClientConfig)
		userRouterGroup.POST("/set_user_client_config", u.SetUserClientConfig)
		userRouterGroup.POST("/del_user_client_config", u.DelUserClientConfig)
		userRouterGroup.POST("/page_user_client_config", u.PageUserClientConfig)
	}
	// friend routing group
	{
		f := NewFriendApi(relation.NewFriendClient(friendConn))
		friendRouterGroup := r.Group("/friend")
		friendRouterGroup.POST("/delete_friend", f.DeleteFriend)
		friendRouterGroup.POST("/get_friend_apply_list", f.GetFriendApplyList)
		friendRouterGroup.POST("/get_designated_friend_apply", f.GetDesignatedFriendsApply)
		friendRouterGroup.POST("/get_self_friend_apply_list", f.GetSelfApplyList)
		friendRouterGroup.POST("/get_friend_list", f.GetFriendList)
		friendRouterGroup.POST("/get_designated_friends", f.GetDesignatedFriends)
		friendRouterGroup.POST("/add_friend", f.ApplyToAddFriend)
		friendRouterGroup.POST("/add_friend_response", f.RespondFriendApply)
		friendRouterGroup.POST("/set_friend_remark", f.SetFriendRemark)
		friendRouterGroup.POST("/add_black", f.AddBlack)
		friendRouterGroup.POST("/get_black_list", f.GetPaginationBlacks)
		friendRouterGroup.POST("/get_specified_blacks", f.GetSpecifiedBlacks)
		friendRouterGroup.POST("/remove_black", f.RemoveBlack)
		friendRouterGroup.POST("/get_incremental_blacks", f.GetIncrementalBlacks)
		friendRouterGroup.POST("/import_friend", f.ImportFriends)
		friendRouterGroup.POST("/is_friend", f.IsFriend)
		friendRouterGroup.POST("/get_friend_id", f.GetFriendIDs)
		friendRouterGroup.POST("/get_specified_friends_info", f.GetSpecifiedFriendsInfo)
		friendRouterGroup.POST("/update_friends", f.UpdateFriends)
		friendRouterGroup.POST("/get_incremental_friends", f.GetIncrementalFriends)
		friendRouterGroup.POST("/get_full_friend_user_ids", f.GetFullFriendUserIDs)
		friendRouterGroup.POST("/get_self_unhandled_apply_count", f.GetSelfUnhandledApplyCount)
	}

	// device routing group
	{
		d := NewDeviceApi(pbdevice.NewDeviceServiceClient(e2eeConn))
		deviceRouterGroup := r.Group("/device")
		deviceRouterGroup.POST("/register_device", d.RegisterDevice)
		deviceRouterGroup.POST("/authorize_device", d.AuthorizeDevice)
		deviceRouterGroup.POST("/revoke_device", d.RevokeDevice)
		deviceRouterGroup.POST("/get_device", d.GetDevice)
		deviceRouterGroup.POST("/list_devices", d.ListDevices)
		deviceRouterGroup.POST("/publish_directory_entry", d.PublishDirectoryEntry)
		deviceRouterGroup.POST("/get_directory_entries", d.GetDirectoryEntries)
		deviceRouterGroup.POST("/upload_key_packages", d.UploadKeyPackages)
		deviceRouterGroup.POST("/fetch_key_package", d.FetchKeyPackage)
		deviceRouterGroup.POST("/rotate_device_keys", d.RotateDeviceKeys)
		deviceRouterGroup.POST("/rename_device", d.RenameDevice)
		deviceRouterGroup.POST("/list_device_login_records", d.ListDeviceLoginRecords)
		deviceRouterGroup.POST("/get_device_policy", d.GetDevicePolicy)
		deviceRouterGroup.POST("/list_device_revocations", d.ListDeviceRevocations)
	}

	// encrypted attachment routing group
	{
		att := NewAttachmentApi(pbattachment.NewAttachmentServiceClient(e2eeConn))
		attachmentRouterGroup := r.Group("/attachment")
		attachmentRouterGroup.POST("/initiate_e2ee_upload", att.InitiateE2EEUpload)
		attachmentRouterGroup.POST("/sign_e2ee_upload_parts", att.SignE2EEUploadParts)
		attachmentRouterGroup.POST("/complete_e2ee_upload", att.CompleteE2EEUpload)
		attachmentRouterGroup.POST("/abort_e2ee_upload", att.AbortE2EEUpload)
		attachmentRouterGroup.POST("/get_e2ee_attachment_url", att.GetE2EEAttachmentURL)
		attachmentRouterGroup.POST("/list_lifecycle_events", att.ListAttachmentLifecycleEvents)
	}

	// deletion tombstone pull routing group. The routes carry no authority of
	// their own: the token middleware authenticates the caller and the message
	// service decides membership from server side state. No route is
	// whitelisted, so every one of them requires a token.
	{
		lifecycleApi := NewLifecycleApi(pblifecycle.NewLifecycleServiceClient(msgConn))
		lifecycleRouterGroup := r.Group("/lifecycle")
		lifecycleRouterGroup.POST("/list_tombstones", lifecycleApi.ListTombstones)
	}

	g := NewGroupApi(group.NewGroupClient(groupConn))
	{
		groupRouterGroup := r.Group("/group")
		groupRouterGroup.POST("/create_group", g.CreateGroup)
		groupRouterGroup.POST("/set_group_info", g.SetGroupInfo)
		groupRouterGroup.POST("/set_group_info_ex", g.SetGroupInfoEx)
		groupRouterGroup.POST("/join_group", g.JoinGroup)
		groupRouterGroup.POST("/quit_group", g.QuitGroup)
		groupRouterGroup.POST("/group_application_response", g.ApplicationGroupResponse)
		groupRouterGroup.POST("/transfer_group", g.TransferGroupOwner)
		groupRouterGroup.POST("/get_recv_group_applicationList", g.GetRecvGroupApplicationList)
		groupRouterGroup.POST("/get_user_req_group_applicationList", g.GetUserReqGroupApplicationList)
		groupRouterGroup.POST("/get_group_users_req_application_list", g.GetGroupUsersReqApplicationList)
		groupRouterGroup.POST("/get_specified_user_group_request_info", g.GetSpecifiedUserGroupRequestInfo)
		groupRouterGroup.POST("/get_groups_info", g.GetGroupsInfo)
		groupRouterGroup.POST("/kick_group", g.KickGroupMember)
		groupRouterGroup.POST("/get_group_members_info", g.GetGroupMembersInfo)
		groupRouterGroup.POST("/get_group_member_list", g.GetGroupMemberList)
		groupRouterGroup.POST("/invite_user_to_group", g.InviteUserToGroup)
		groupRouterGroup.POST("/get_joined_group_list", g.GetJoinedGroupList)
		groupRouterGroup.POST("/dismiss_group", g.DismissGroup) //
		groupRouterGroup.POST("/mute_group_member", g.MuteGroupMember)
		groupRouterGroup.POST("/cancel_mute_group_member", g.CancelMuteGroupMember)
		groupRouterGroup.POST("/mute_group", g.MuteGroup)
		groupRouterGroup.POST("/cancel_mute_group", g.CancelMuteGroup)
		groupRouterGroup.POST("/set_group_member_info", g.SetGroupMemberInfo)
		groupRouterGroup.POST("/get_group_abstract_info", g.GetGroupAbstractInfo)
		groupRouterGroup.POST("/get_groups", g.GetGroups)
		groupRouterGroup.POST("/get_group_member_user_id", g.GetGroupMemberUserIDs)
		groupRouterGroup.POST("/get_incremental_join_groups", g.GetIncrementalJoinGroup)
		groupRouterGroup.POST("/get_incremental_group_members", g.GetIncrementalGroupMember)
		groupRouterGroup.POST("/get_incremental_group_members_batch", g.GetIncrementalGroupMemberBatch)
		groupRouterGroup.POST("/get_full_group_member_user_ids", g.GetFullGroupMemberUserIDs)
		groupRouterGroup.POST("/get_full_join_group_ids", g.GetFullJoinGroupIDs)
		groupRouterGroup.POST("/get_group_application_unhandled_count", g.GetGroupApplicationUnhandledCount)
	}
	// certificate
	{
		a := NewAuthApi(pbAuth.NewAuthClient(authConn))
		authRouterGroup := r.Group("/auth")
		authRouterGroup.POST("/get_admin_token", a.GetAdminToken)
		authRouterGroup.POST("/get_user_token", a.GetUserToken)
		authRouterGroup.POST("/parse_token", a.ParseToken)
		authRouterGroup.POST("/force_logout", a.ForceLogout)

	}
	// Third service
	{
		t := NewThirdApi(third.NewThirdClient(thirdConn), cfg.API.Prometheus.GrafanaURL)
		thirdGroup := r.Group("/third")
		thirdGroup.GET("/prometheus", t.GetPrometheus)
		thirdGroup.POST("/fcm_update_token", t.FcmUpdateToken)
		thirdGroup.POST("/set_app_badge", t.SetAppBadge)

		logs := thirdGroup.Group("/logs")
		logs.POST("/upload", t.UploadLogs)
		logs.POST("/delete", t.DeleteLogs)
		logs.POST("/search", t.SearchLogs)

		objectGroup := r.Group("/object")

		objectGroup.POST("/part_limit", t.PartLimit)
		objectGroup.POST("/part_size", t.PartSize)
		objectGroup.POST("/initiate_multipart_upload", t.InitiateMultipartUpload)
		objectGroup.POST("/auth_sign", t.AuthSign)
		objectGroup.POST("/complete_multipart_upload", t.CompleteMultipartUpload)
		objectGroup.POST("/access_url", t.AccessURL)
		objectGroup.POST("/initiate_form_data", t.InitiateFormData)
		objectGroup.POST("/complete_form_data", t.CompleteFormData)
		objectGroup.GET("/*name", t.ObjectRedirect)
	}
	// Message
	m := NewMessageApi(msg.NewMsgClient(msgConn), rpcli.NewUserClient(userConn), rpcli.NewAuthClient(authConn), cfg.Share.IMAdminUser.UserIDs)
	{
		msgGroup := r.Group("/msg")
		msgGroup.POST("/newest_seq", m.GetSeq)
		msgGroup.POST("/search_msg", m.SearchMsg)
		msgGroup.POST("/send_msg", m.SendMessage)
		msgGroup.POST("/send_business_notification", m.SendBusinessNotification)
		msgGroup.POST("/pull_msg_by_seq", m.PullMsgBySeqs)
		msgGroup.POST("/revoke_msg", m.RevokeMsg)
		msgGroup.POST("/mark_msgs_as_read", m.MarkMsgsAsRead)
		msgGroup.POST("/mark_conversation_as_read", m.MarkConversationAsRead)
		msgGroup.POST("/get_conversations_has_read_and_max_seq", m.GetConversationsHasReadAndMaxSeq)
		msgGroup.POST("/set_conversation_has_read_seq", m.SetConversationHasReadSeq)

		msgGroup.POST("/clear_conversation_msg", m.ClearConversationsMsg)
		msgGroup.POST("/user_clear_all_msg", m.UserClearAllMsg)
		msgGroup.POST("/delete_msgs", m.DeleteMsgs)
		msgGroup.POST("/delete_msg_phsical_by_seq", m.DeleteMsgPhysicalBySeq)
		msgGroup.POST("/delete_msg_physical", m.DeleteMsgPhysical)

		msgGroup.POST("/batch_send_msg", m.BatchSendMsg)
		msgGroup.POST("/send_simple_msg", m.SendSimpleMessage)
		msgGroup.POST("/check_msg_is_send_success", m.CheckMsgIsSendSuccess)
		msgGroup.POST("/get_server_time", m.GetServerTime)
		msgGroup.POST("/get_stream_msg", m.GetStreamMsg)
		msgGroup.POST("/append_stream_msg", m.AppendStreamMsg)
		msgGroup.PUT("/append_stream_msg", m.PutStreamMsg)
	}
	// Conversation
	{
		c := NewConversationApi(conversation.NewConversationClient(conversationConn))
		conversationGroup := r.Group("/conversation")
		conversationGroup.POST("/get_sorted_conversation_list", c.GetSortedConversationList)
		conversationGroup.POST("/get_all_conversations", c.GetAllConversations)
		conversationGroup.POST("/get_conversation", c.GetConversation)
		conversationGroup.POST("/get_conversations", c.GetConversations)
		conversationGroup.POST("/set_conversations", c.SetConversations)
		//conversationGroup.POST("/get_conversation_offline_push_user_ids", c.GetConversationOfflinePushUserIDs)
		conversationGroup.POST("/get_full_conversation_ids", c.GetFullOwnerConversationIDs)
		conversationGroup.POST("/get_incremental_conversations", c.GetIncrementalConversation)
		conversationGroup.POST("/get_owner_conversation", c.GetOwnerConversation)
		conversationGroup.POST("/get_not_notify_conversation_ids", c.GetNotNotifyConversationIDs)
		conversationGroup.POST("/get_pinned_conversation_ids", c.GetPinnedConversationIDs)
		conversationGroup.POST("/delete_conversations", c.DeleteConversations)
		conversationGroup.POST("/update_conversations_by_user", c.UpdateConversationsByUser)
	}

	{
		statisticsGroup := r.Group("/statistics")
		statisticsGroup.POST("/user/register", u.UserRegisterCount)
		statisticsGroup.POST("/user/active", m.GetActiveUser)
		statisticsGroup.POST("/group/create", g.GroupCreateCount)
		statisticsGroup.POST("/group/active", m.GetActiveGroup)
	}

	{
		j := jssdk.NewJSSdkApi(rpcli.NewUserClient(userConn), rpcli.NewRelationClient(friendConn),
			rpcli.NewGroupClient(groupConn), rpcli.NewConversationClient(conversationConn), rpcli.NewMsgClient(msgConn))
		jssdk := r.Group("/jssdk")
		jssdk.POST("/get_conversations", j.GetConversations)
		jssdk.POST("/get_active_conversations", j.GetActiveConversations)
	}
	{
		pd := NewPrometheusDiscoveryApi(cfg, client)
		proDiscoveryGroup := r.Group("/prometheus_discovery")
		proDiscoveryGroup.GET("/api", pd.Api)
		proDiscoveryGroup.GET("/user", pd.User)
		proDiscoveryGroup.GET("/group", pd.Group)
		proDiscoveryGroup.GET("/msg", pd.Msg)
		proDiscoveryGroup.GET("/friend", pd.Friend)
		proDiscoveryGroup.GET("/conversation", pd.Conversation)
		proDiscoveryGroup.GET("/third", pd.Third)
		proDiscoveryGroup.GET("/auth", pd.Auth)
		proDiscoveryGroup.GET("/push", pd.Push)
		proDiscoveryGroup.GET("/msg_gateway", pd.MessageGateway)
		proDiscoveryGroup.GET("/msg_transfer", pd.MessageTransfer)
	}

	var etcdClient *clientv3.Client
	if cfg.Discovery.Enable == config.ETCD {
		etcdClient = client.(*etcd.SvcDiscoveryRegistryImpl).GetClient()
	}
	cm := NewConfigManager(cfg.Share.IMAdminUser.UserIDs, &cfg.AllConfig, etcdClient, string(cfg.ConfigPath))
	{
		configGroup := r.Group("/config", cm.CheckAdmin)
		configGroup.POST("/get_config_list", cm.GetConfigList)
		configGroup.POST("/get_config", cm.GetConfig)
		configGroup.POST("/set_config", cm.SetConfig)
		configGroup.POST("/reset_config", cm.ResetConfig)
		configGroup.POST("/set_enable_config_manager", cm.SetEnableConfigManager)
		configGroup.POST("/get_enable_config_manager", cm.GetEnableConfigManager)
	}
	{
		r.POST("/restart", cm.CheckAdmin, cm.Restart)
	}

	if config.Standalone() {
		guard, err := internalrpc.New(cfg.Share)
		if err != nil {
			return nil, err
		}
		registerInternalRPCEntry(ctx, r, guard, client)
	}
	return r, nil
}

// registerInternalRPCEntry registers the standalone cross-instance RPC entry
// only when the guard is enabled. A disabled entry is not registered at all,
// so it cannot be reached even by a caller that knows the path, and no
// cross-instance call leaves this instance.
func registerInternalRPCEntry(ctx context.Context, r *gin.Engine, guard *internalrpc.Guard, client discovery.SvcDiscoveryRegistry) {
	if !guard.Enabled() {
		log.ZWarn(ctx, "cross-instance rpc entry is disabled: gateway online status, online push, kick and multi-terminal login check reach this instance only", nil)
		return
	}
	a := internalApi{guard: guard, client: client}
	r.POST(inprocess.BroadcastPath, a.RpcInvoke)
}

type internalApi struct {
	guard  *internalrpc.Guard
	client discovery.SvcDiscoveryRegistry
}

func (x *internalApi) RpcInvoke(c *gin.Context) {
	// The source check runs before the body is read: a caller outside the
	// configured network scope must not make this process parse what it sends.
	if err := x.checkSource(c); err != nil {
		auditInternalRPCSource(c, err)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	req, err := a2r.ParseRequestNotCheck[inprocess.InvokeRequest](c)
	if err != nil {
		apiresp.GinError(c, err)
		return
	}
	// Request length is deliberately not validated: a proto request whose fields
	// are all default values marshals to zero bytes.
	if req.Service == "" || req.Method == "" || req.Secret == "" {
		apiresp.GinError(c, servererrs.ErrArgs)
		return
	}
	// The route is only registered when the guard is enabled; a disabled guard
	// still refuses, so no future caller can reach the handler unchecked.
	if x.guard == nil || !x.guard.Enabled() {
		auditInternalRPC(c, "", *req, internalrpc.ErrDisabled)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	cred, err := x.guard.Authenticate(req.Secret, req.Method)
	if err != nil {
		auditInternalRPC(c, "", *req, err)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	// The per credential budget is consumed after authentication, so a refusal
	// is attributed to a known caller and never to an anonymous one.
	if err := x.guard.Allow(cred.ID); err != nil {
		auditInternalRPC(c, cred.ID, *req, err)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	// An assertion the credential may not make is refused, not silently dropped:
	// dropping it would run the method as an anonymous or non-administrator
	// caller and hide the misconfiguration.
	if req.OpUserID != "" && !cred.AllowAssertOpUserID {
		auditInternalRPC(c, cred.ID, *req, internalrpc.ErrAssertionNotAllowed)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	if req.Admin && !cred.AllowAssertAdmin {
		auditInternalRPC(c, cred.ID, *req, internalrpc.ErrAssertionNotAllowed)
		apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("internal rpc refused"))
		return
	}
	auditInternalRPC(c, cred.ID, *req, nil)
	ctx := context.Context(c)
	if req.OpUserID != "" {
		ctx = mcontext.SetOpUserID(ctx, req.OpUserID)
	}
	if req.Admin {
		ctx = authverify.WithTempAdmin(ctx)
	}
	// One relayed call is bounded: an unbounded relay would let a peer hold a
	// goroutine and a connection for as long as the downstream method stalls.
	ctx, cancel := context.WithTimeout(ctx, x.guard.InvokeTimeout())
	defer cancel()
	cc, err := x.client.GetConn(ctx, req.Service)
	if err != nil {
		apiresp.GinError(c, err)
		return
	}
	var resp []byte
	if err := cc.Invoke(ctx, req.Method, req.Request, &resp); err != nil {
		apiresp.GinError(c, err)
		return
	}
	apiresp.GinSuccess(c, resp)
}

// auditInternalRPC records one cross-instance call decision. It logs the
// credential, the method, the asserted identity and the decision, and never
// the presented secret or the request body. The record is a structured log
// line only: this entry has no persistent audit store yet.
func auditInternalRPC(c *gin.Context, credentialID string, req inprocess.InvokeRequest, cause error) {
	fields := []any{
		"entry", inprocess.BroadcastPath,
		"credential", credentialID,
		"service", req.Service,
		"method", req.Method,
		"assertedOpUserID", req.OpUserID,
		"assertedAdmin", req.Admin,
		"remoteAddr", c.Request.RemoteAddr,
	}
	if cause != nil {
		log.ZWarn(c, "internal rpc entry refused", cause, fields...)
		return
	}
	log.ZInfo(c, "internal rpc entry allowed", fields...)
}

// checkSource reports whether the entry accepts a call from the transport
// peer address. A forwarded header is never consulted: the entry is reached
// directly on the API port, so such a header could only be caller controlled.
func (x *internalApi) checkSource(c *gin.Context) error {
	if x.guard == nil || !x.guard.Enabled() {
		return internalrpc.ErrDisabled
	}
	return x.guard.CheckSource(c.Request.RemoteAddr)
}

// auditInternalRPCSource records a refusal that happened before the body was
// read, so no request field is available.
func auditInternalRPCSource(c *gin.Context, cause error) {
	log.ZWarn(c, "internal rpc entry refused", cause, "entry", inprocess.BroadcastPath, "remoteAddr", c.Request.RemoteAddr)
}

// objectRoutePath is the media route whose URLs are embedded in messages and fetched without a token.
const objectRoutePath = "/object/*name"

// GinParseToken authenticates the caller and rejects methods that have no self authenticating route.
func GinParseToken(authClient *rpcli.AuthClient) gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodPost:
			for _, wApi := range Whitelist {
				if strings.HasPrefix(c.Request.URL.Path, wApi) {
					c.Next()
					return
				}
			}
			parseRequestToken(c, authClient)
		case http.MethodGet:
			// Media URLs are embedded in messages and fetched by clients that cannot set a token header.
			if c.FullPath() == objectRoutePath {
				c.Next()
				return
			}
			parseRequestToken(c, authClient)
		case http.MethodPut:
			// The only PUT route reads the token from the header or the query and authenticates itself.
			c.Next()
		default:
			apiresp.GinError(c, servererrs.ErrNoPermission.WrapMsg("method not allowed"))
			c.Abort()
		}
	}
}

// requestToken returns the caller token from the token header or from an Authorization bearer header.
func requestToken(c *gin.Context) string {
	if token := c.Request.Header.Get(constant.Token); token != "" {
		return token
	}
	const bearerPrefix = "Bearer "
	auth := c.Request.Header.Get("Authorization")
	if len(auth) > len(bearerPrefix) && strings.EqualFold(auth[:len(bearerPrefix)], bearerPrefix) {
		return strings.TrimSpace(auth[len(bearerPrefix):])
	}
	return ""
}

// parseRequestToken resolves the caller from the token header and aborts when the token is missing or invalid.
func parseRequestToken(c *gin.Context, authClient *rpcli.AuthClient) {
	if _, ok := c.Get(constant.OperationID); !ok {
		// GinParseOperationID only fills the operationID for POST, but the rpc client always requires one.
		operationID := c.Request.Header.Get(constant.OperationID)
		if operationID == "" {
			operationID = strconv.FormatInt(time.Now().UnixNano(), 10)
		}
		c.Set(constant.OperationID, operationID)
	}
	token := requestToken(c)
	if token == "" {
		log.ZWarn(c, "header get token error", servererrs.ErrArgs.WrapMsg("header must have token"))
		apiresp.GinError(c, servererrs.ErrArgs.WrapMsg("header must have token"))
		c.Abort()
		return
	}
	resp, err := authClient.ParseToken(c, token)
	if err != nil {
		apiresp.GinError(c, err)
		c.Abort()
		return
	}
	c.Set(constant.OpUserPlatform, constant.PlatformIDToName(int(resp.PlatformID)))
	c.Set(constant.OpUserID, resp.UserID)
	c.Next()
}

func setGinIsAdmin(imAdminUserID []string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(authverify.CtxAdminUserIDsKey, imAdminUserID)
	}
}

// Whitelist api not parse token
var Whitelist = []string{
	"/auth/get_admin_token",
	"/auth/parse_token",
	// the cross-instance rpc entry carries no token: it authenticates with its
	// own per-caller credentials and is only registered when it is enabled
	inprocess.BroadcastPath,
}
