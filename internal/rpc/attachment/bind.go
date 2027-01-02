package attachment

import (
	"context"
	"strings"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

// maxAttachmentsPerMessage bounds how many objects one message may bind.
//
// Every object produces one reference per participant, so the number of
// objects is the multiplier of the write cost of a binding. A message that
// carries more than this is refused instead of silently binding a part of it.
const maxAttachmentsPerMessage = 32

// bindable reports whether an object in this state may gain a message
// reference.
//
// Only an object whose upload COMPLETED may be bound: a reference to an
// object that is not there yet would make a recipient ask for a credential of
// an object that cannot be downloaded. An object whose server storage
// lifetime already ended is refused too, because a reference born expired
// grants nothing and would only hide the refusal.
func bindable(state e2eestore.AttachmentState) bool {
	switch state {
	case e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateBound,
		e2eestore.AttachmentStateActive,
		e2eestore.AttachmentStateOrphaned:
		return true
	default:
		return false
	}
}

// dedupe returns the participants without repetitions, in the order they were
// read.
func dedupe(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// bindParticipants returns the users that must hold a reference of every
// object of the message.
//
// The participants are computed by the server and never taken from the
// request: a caller that could name the recipients could hand its own object
// to arbitrary users. The request only says WHICH conversation the message
// belongs to, and the conversation identifier is re-derived here from the
// same inputs, so a request that names a conversation the participants do not
// belong to is refused.
func (s *attachmentServer) bindParticipants(
	ctx context.Context,
	req *pbattachment.BindE2EEAttachmentsReq,
	callerID string,
) ([]string, error) {
	conversationID := strings.TrimSpace(req.GetConversationID())
	if conversationID == "" {
		return nil, errs.New("attachment: the request names no conversation").Wrap()
	}
	if conversationutil.IsNotificationConversationID(conversationID) {
		return nil, errs.New("attachment: a notification conversation carries no attachment").Wrap()
	}
	// Only the sender of the message may bind its objects. The message domain
	// already checks that the caller may send as this user; the attachment
	// domain must not depend on another domain having done it.
	if req.GetSendID() != callerID {
		return nil, errs.New("attachment: the binding must be made by the sender of the message").Wrap()
	}
	if groupID := req.GetGroupID(); groupID != "" {
		if conversationutil.GenGroupConversationID(groupID) != conversationID {
			return nil, errs.New("attachment: the conversation does not belong to this group").Wrap()
		}
		if s.config.Groups == nil {
			return nil, errs.New("attachment: the group membership is not available; refusing to bind").Wrap()
		}
		members, err := s.config.Groups.GroupParticipants(ctx, groupID)
		if err != nil {
			return nil, err
		}
		participants := dedupe(members)
		if !containsString(participants, callerID) {
			return nil, errs.New("attachment: the sender is not a member of this group").Wrap()
		}
		return participants, nil
	}
	recvID := req.GetRecvID()
	if recvID == "" || recvID == callerID {
		return nil, errs.New("attachment: the request names no single conversation peer").Wrap()
	}
	if conversationutil.GenConversationIDForSingle(callerID, recvID) != conversationID {
		return nil, errs.New("attachment: the conversation does not belong to these two users").Wrap()
	}
	return []string{callerID, recvID}, nil
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// BindE2EEAttachments binds the uploaded objects of ONE message to that
// message.
//
// It is the step that makes a recipient able to download an attachment: until
// an object is bound, no user holds a reference to it and the authoritative
// reference set refuses every download credential.
//
// It is SERVER INTERNAL: no route of the HTTP gateway maps to it. The message
// domain calls it immediately before it delivers the message, so the
// references describe exactly the message that is delivered.
//
// It fails closed. A message whose objects cannot be bound must not be
// delivered, because a recipient of an unbound attachment could never
// download it and would silently lose the file; the caller therefore gets an
// error and does not deliver.
//
// Every object is validated before any reference is written, so a request that
// names one bad object binds nothing at all.
func (s *attachmentServer) BindE2EEAttachments(
	ctx context.Context,
	req *pbattachment.BindE2EEAttachmentsReq,
) (*pbattachment.BindE2EEAttachmentsResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if req.GetClientMsgID() == "" {
		return nil, errs.New("attachment: the request names no client message identifier").Wrap()
	}
	attachments := req.GetAttachments()
	if len(attachments) == 0 {
		return &pbattachment.BindE2EEAttachmentsResp{}, nil
	}
	if len(attachments) > maxAttachmentsPerMessage {
		return nil, errs.New("attachment: too many attachments in one message").Wrap()
	}
	participants, err := s.bindParticipants(ctx, req, userID)
	if err != nil {
		return nil, err
	}
	if len(participants) == 0 {
		return nil, errs.New("attachment: the conversation has no participant").Wrap()
	}

	objects := make([]*e2eestore.AttachmentObject, 0, len(attachments))
	seen := make(map[string]struct{}, len(attachments))
	for _, one := range attachments {
		objectID := one.GetObjectID()
		if err := validateObjectID(objectID); err != nil {
			return nil, err
		}
		if _, dup := seen[objectID]; dup {
			return nil, errs.New("attachment: the same object is bound twice").Wrap()
		}
		seen[objectID] = struct{}{}
		if one.GetDerivedFromObjectID() != "" {
			return nil, errs.New("attachment: a derived object cannot be bound by this deployment").Wrap()
		}
		object, err := s.store.GetObject(ctx, objectID)
		if err != nil || object == nil {
			// The answer must not tell a caller whether an object of another
			// account exists.
			return nil, errs.New("attachment: the object is not available").Wrap()
		}
		if object.OwnerUserID != userID {
			return nil, errs.New("attachment: the object is not available").Wrap()
		}
		// The message must not advertise a container the stored object does
		// not have: a recipient parses the container with these three values.
		if int32(one.GetContainerVersion()) != object.ContainerVersion ||
			one.GetCiphertextLength() != object.CiphertextLength ||
			one.GetChunkSize() != object.ChunkSize {
			return nil, errs.New("attachment: the descriptor does not match the stored object").Wrap()
		}
		if !bindable(object.State) {
			return nil, errs.New("attachment: the object cannot be bound").Wrap()
		}
		objects = append(objects, object)
	}

	now := s.now()
	bound := make([]*pbattachment.BoundAttachment, 0, len(objects))
	for _, object := range objects {
		for _, participant := range participants {
			ref := &e2eestore.AttachmentReference{
				ObjectID:       object.ObjectID,
				Kind:           e2eestore.AttachmentReferenceMessage,
				ClientMsgID:    req.GetClientMsgID(),
				ConversationID: req.GetConversationID(),
				Seq:            req.GetSeq(),
				UserID:         participant,
				State:          e2eestore.AttachmentReferenceStateActive,
				// A reference never outlives the object it points at, so an
				// object whose message was never delivered can still be
				// reclaimed instead of being held forever.
				ExpiresAt: object.StorageExpiresAt,
				CreatedAt: now,
				UpdatedAt: now,
			}
			if _, err := s.manager.BindReference(ctx, ref); err != nil {
				return nil, err
			}
		}
		bound = append(bound, &pbattachment.BoundAttachment{
			ObjectID:         object.ObjectID,
			AttachmentID:     object.AttachmentID,
			StorageExpiresAt: object.StorageExpiresAt,
		})
	}
	return &pbattachment.BindE2EEAttachmentsResp{Bound: bound}, nil
}
