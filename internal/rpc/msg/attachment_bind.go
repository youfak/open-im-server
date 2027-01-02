package msg

import (
	"context"

	"github.com/openimsdk/open-im-server/v3/pkg/msgprocessor"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
)

// AttachmentBinder binds the encrypted attachment objects a message carries.
//
// A deployment that does not offer encrypted attachments leaves it nil, and a
// message that carries an attachment is then refused instead of being
// delivered with an object nobody could ever download.
type AttachmentBinder interface {
	BindE2EEAttachments(
		ctx context.Context,
		req *pbattachment.BindE2EEAttachmentsReq,
	) (*pbattachment.BindE2EEAttachmentsResp, error)
}

// NewAttachmentBinder adapts the attachment service client to AttachmentBinder.
//
// The generated client takes call options and the binder does not, so the
// adapter keeps the call sites and the test doubles free of gRPC details.
func NewAttachmentBinder(client pbattachment.AttachmentServiceClient) AttachmentBinder {
	if client == nil {
		return nil
	}
	return attachmentServiceBinder{client: client}
}

type attachmentServiceBinder struct {
	client pbattachment.AttachmentServiceClient
}

func (b attachmentServiceBinder) BindE2EEAttachments(
	ctx context.Context,
	req *pbattachment.BindE2EEAttachmentsReq,
) (*pbattachment.BindE2EEAttachmentsResp, error) {
	return b.client.BindE2EEAttachments(ctx, req)
}

// bindMessageAttachments binds the encrypted attachment objects of one message.
//
// It runs immediately before the message is delivered, after every webhook
// that may still change the message, so the references describe exactly the
// message that is delivered.
//
// It fails closed. A message that carries an attachment and cannot be bound is
// never delivered: a recipient of an unbound attachment could never obtain a
// download credential and would silently lose the file, and a success that
// implies the file was sent would be a lie.
//
// The participants are never computed here. The attachment domain reads them
// from the conversation itself, so a message can never hand its own object to
// users the conversation does not have.
func (m *msgServer) bindMessageAttachments(ctx context.Context, data *sdkws.MsgData) error {
	if data == nil || len(data.GetAttachments()) == 0 {
		return nil
	}
	if data.SessionType == constant.NotificationChatType {
		return errs.ErrArgs.WrapMsg("a notification conversation carries no attachment")
	}
	if m.attachmentBinder == nil {
		return errs.ErrArgs.WrapMsg("this deployment does not offer encrypted attachments")
	}
	attachments := make([]*pbattachment.BindE2EEAttachment, 0, len(data.GetAttachments()))
	for _, descriptor := range data.GetAttachments() {
		if descriptor.GetObjectID() == "" {
			return errs.ErrArgs.WrapMsg("an attachment descriptor carries no object reference")
		}
		attachments = append(attachments, &pbattachment.BindE2EEAttachment{
			ObjectID:            descriptor.GetObjectID(),
			ContainerVersion:    descriptor.GetContainerVersion(),
			CiphertextLength:    descriptor.GetCiphertextLength(),
			ChunkSize:           descriptor.GetChunkSize(),
			DerivedFromObjectID: descriptor.GetDerivedFromObjectID(),
		})
	}
	_, err := m.attachmentBinder.BindE2EEAttachments(ctx, &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: msgprocessor.GetConversationIDByMsg(data),
		ClientMsgID:    data.ClientMsgID,
		Seq:            data.Seq,
		SendID:         data.SendID,
		RecvID:         data.RecvID,
		GroupID:        data.GroupID,
		Attachments:    attachments,
	})
	return err
}
