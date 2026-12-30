package attachment

import (
	"context"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

// GetE2EEAttachmentURL returns a short-lived download credential.
//
// Possessing an objectID must never be enough to download an object, so the
// call checks the client-facing availability, the server storage lifetime and
// the message-level authorization. A deployment that cannot authorize a
// download must refuse the credential instead of granting one.
func (s *attachmentServer) GetE2EEAttachmentURL(
	ctx context.Context,
	req *pbattachment.GetE2EEAttachmentURLReq,
) (*pbattachment.GetE2EEAttachmentURLResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	object, err := s.store.GetObject(ctx, req.GetObjectID())
	if err != nil {
		return nil, errs.New("attachment: the object is not available").Wrap()
	}
	now := s.now()

	// The projection is the client-facing availability. Anything that does not
	// grant a download is refused here, before any credential exists.
	if !lifecycle.AvailabilityGrantsDownload(lifecycle.ProjectObject(object)) {
		return nil, errs.New("attachment: the object is no longer downloadable").Wrap()
	}
	if lifecycle.StorageLifetimeEnded(object, now) {
		return nil, errs.New("attachment: the server storage lifetime ended").Wrap()
	}

	if s.config.Authorizer == nil {
		return nil, errs.New("attachment: message-level download authorization is not configured; refusing to grant a credential").Wrap()
	}
	refs, err := s.store.ListReferences(ctx, object.ObjectID)
	if err != nil {
		return nil, err
	}
	if err := s.config.Authorizer.AuthorizeAttachmentDownload(ctx, userID, object.ObjectID, refs); err != nil {
		return nil, err
	}

	url, err := s.storage.AccessURL(ctx, object.ObjectKey, s.config.RpcConfig.DownloadCredentialTTL)
	if err != nil {
		return nil, err
	}
	return &pbattachment.GetE2EEAttachmentURLResp{
		ObjectID:         object.ObjectID,
		Url:              url,
		ExpireTime:       now + s.config.RpcConfig.DownloadCredentialTTL.Milliseconds(),
		CiphertextLength: object.CiphertextLength,
	}, nil
}
