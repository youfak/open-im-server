package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// recordingBinder records the binding it was asked for.
type recordingBinder struct {
	calls int
	req   *pbattachment.BindE2EEAttachmentsReq
	err   error
}

func (r *recordingBinder) BindE2EEAttachments(
	_ context.Context,
	req *pbattachment.BindE2EEAttachmentsReq,
) (*pbattachment.BindE2EEAttachmentsResp, error) {
	r.calls++
	r.req = req
	if r.err != nil {
		return nil, r.err
	}
	return &pbattachment.BindE2EEAttachmentsResp{}, nil
}

const (
	bindSender = "user-a"
	bindPeer   = "user-b"
	bindObject = "0123456789abcdef0123456789abcdef"
)

func attachmentMessage(sessionType int32) *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:      bindSender,
		RecvID:      bindPeer,
		SessionType: sessionType,
		ClientMsgID: "client-msg-1",
		Seq:         7,
		Attachments: []*pbattachment.AttachmentDescriptor{{
			ObjectID:         bindObject,
			ContainerVersion: pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1,
			CiphertextLength: 4242,
			ChunkSize:        1024,
		}},
	}
}

func TestAMessageWithoutAnAttachmentNeverReachesTheBinder(t *testing.T) {
	binder := &recordingBinder{}
	server := &msgServer{attachmentBinder: binder}

	if err := server.bindMessageAttachments(context.Background(), &sdkws.MsgData{SendID: bindSender, RecvID: bindPeer}); err != nil {
		t.Fatalf("a message without an attachment must not fail: %v", err)
	}
	if binder.calls != 0 {
		t.Fatalf("a message without an attachment must not bind, got %d calls", binder.calls)
	}
	if err := server.bindMessageAttachments(context.Background(), nil); err != nil {
		t.Fatalf("a nil message must not fail: %v", err)
	}
}

func TestTheBindingRequestCarriesTheConversationTheServerDerives(t *testing.T) {
	binder := &recordingBinder{}
	server := &msgServer{attachmentBinder: binder}
	data := attachmentMessage(constant.SingleChatType)

	if err := server.bindMessageAttachments(context.Background(), data); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if binder.calls != 1 {
		t.Fatalf("the message must be bound exactly once, got %d", binder.calls)
	}
	req := binder.req
	if want := conversationutil.GenConversationIDForSingle(bindSender, bindPeer); req.GetConversationID() != want {
		t.Fatalf("the binding must name the conversation the server derives, got %q want %q", req.GetConversationID(), want)
	}
	if req.GetSendID() != bindSender || req.GetRecvID() != bindPeer || req.GetGroupID() != "" {
		t.Fatalf("the binding must name the participants of the message, got %q %q %q", req.GetSendID(), req.GetRecvID(), req.GetGroupID())
	}
	if req.GetClientMsgID() != "client-msg-1" || req.GetSeq() != 7 {
		t.Fatalf("the binding must name the message, got %q %d", req.GetClientMsgID(), req.GetSeq())
	}
	if len(req.GetAttachments()) != 1 {
		t.Fatalf("every descriptor must be bound, got %d", len(req.GetAttachments()))
	}
	one := req.GetAttachments()[0]
	if one.GetObjectID() != bindObject ||
		one.GetContainerVersion() != pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1 ||
		one.GetCiphertextLength() != 4242 ||
		one.GetChunkSize() != 1024 {
		t.Fatalf("the descriptor must be repeated unchanged, got %v", one)
	}
}

func TestAGroupMessageBindsIntoTheGroupConversation(t *testing.T) {
	binder := &recordingBinder{}
	server := &msgServer{attachmentBinder: binder}
	data := attachmentMessage(constant.ReadGroupChatType)
	data.GroupID = "group-1"
	data.RecvID = ""

	if err := server.bindMessageAttachments(context.Background(), data); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if want := conversationutil.GenGroupConversationID("group-1"); binder.req.GetConversationID() != want {
		t.Fatalf("the binding must name the group conversation, got %q want %q", binder.req.GetConversationID(), want)
	}
	if binder.req.GetGroupID() != "group-1" {
		t.Fatalf("the binding must name the group, got %q", binder.req.GetGroupID())
	}
}

func TestANotificationConversationCarriesNoAttachment(t *testing.T) {
	binder := &recordingBinder{}
	server := &msgServer{attachmentBinder: binder}

	if err := server.bindMessageAttachments(context.Background(), attachmentMessage(constant.NotificationChatType)); err == nil {
		t.Fatal("a notification conversation must not carry an attachment")
	}
	if binder.calls != 0 {
		t.Fatalf("a refused message must not reach the binder, got %d calls", binder.calls)
	}
}

func TestADeploymentWithoutTheAttachmentDomainRefusesAnAttachmentMessage(t *testing.T) {
	server := &msgServer{}

	if err := server.bindMessageAttachments(context.Background(), attachmentMessage(constant.SingleChatType)); err == nil {
		t.Fatal("a deployment that cannot bind must refuse the message instead of delivering an undownloadable file")
	}
}

func TestAFailingBindingRefusesTheMessage(t *testing.T) {
	binder := &recordingBinder{err: errors.New("the attachment domain refused the binding")}
	server := &msgServer{attachmentBinder: binder}

	if err := server.bindMessageAttachments(context.Background(), attachmentMessage(constant.SingleChatType)); err == nil {
		t.Fatal("a message whose objects cannot be bound must not be delivered")
	}
}

func TestADescriptorWithoutAnObjectReferenceIsRefused(t *testing.T) {
	binder := &recordingBinder{}
	server := &msgServer{attachmentBinder: binder}
	data := attachmentMessage(constant.SingleChatType)
	data.Attachments[0].ObjectID = ""

	if err := server.bindMessageAttachments(context.Background(), data); err == nil {
		t.Fatal("a descriptor without an object reference must be refused")
	}
	if binder.calls != 0 {
		t.Fatalf("a refused message must not reach the binder, got %d calls", binder.calls)
	}
}
