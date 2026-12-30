package attachment

import (
	"context"
	"time"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

// callerAccess is what the authoritative reference set still grants one caller.
//
// It is derived from the references themselves and from nothing else. A caller
// that holds no reference which still grants access must never receive a
// credential, whatever a message-level authorizer would decide.
type callerAccess struct {
	// granted reports whether at least one reference of the caller still
	// grants access.
	granted bool
	// bounded reports whether the access window of the caller ends. A
	// reference without an expiry of its own does not bound it.
	bounded bool
	// endsAt is the end of the access window of the caller, in Unix
	// milliseconds. It is meaningful only when bounded is true.
	endsAt int64
}

// accessOf returns what the authoritative reference set grants this caller.
//
// Only a reference the caller holds counts, and only while it still grants
// access: a revoked, a destroyed, an expired and an unmigrated reference grant
// nothing (fail closed). A derived link holds no user, so it never authorizes a
// download on its own.
func accessOf(refs []*e2eestore.AttachmentReference, userID string, nowMs int64) callerAccess {
	var access callerAccess
	for _, ref := range refs {
		if ref == nil || ref.UserID != userID {
			continue
		}
		if !ref.GrantsAccess(nowMs) {
			continue
		}
		access.granted = true
		if ref.ExpiresAt == 0 {
			// This reference has no expiry of its own, so nothing bounds the
			// caller on the reference side.
			access.bounded = false
			return access
		}
		if !access.bounded || ref.ExpiresAt > access.endsAt {
			access.bounded = true
			access.endsAt = ref.ExpiresAt
		}
	}
	return access
}

// credentialExpiry returns the moment a download credential must stop working.
//
// A signed URL cannot be withdrawn before it expires, so a credential must
// never outlive the authority that granted it: it is bounded by the configured
// lifetime, by the server storage lifetime of the object and by the access
// window of the references of the caller.
func (s *attachmentServer) credentialExpiry(object *e2eestore.AttachmentObject, access callerAccess, nowMs int64) (int64, error) {
	expiresAt := nowMs + s.config.RpcConfig.DownloadCredentialTTL.Milliseconds()
	if object.StorageExpiresAt > 0 && object.StorageExpiresAt < expiresAt {
		expiresAt = object.StorageExpiresAt
	}
	if access.bounded && access.endsAt < expiresAt {
		expiresAt = access.endsAt
	}
	if expiresAt <= nowMs {
		return 0, errs.New("attachment: the access window of this download already ended").Wrap()
	}
	return expiresAt, nil
}

// GetE2EEAttachmentURL returns a short-lived download credential.
//
// Possessing an objectID must never be enough to download an object, so the
// call checks the client-facing availability, the server storage lifetime, the
// references the caller holds and the message-level authorization. A deployment
// that cannot authorize a download must refuse the credential instead of
// granting one.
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
	// A reference level revocation must stop a download immediately, so the
	// caller's own references decide before any message-level authorization
	// runs: a caller that holds none which still grants access is refused.
	access := accessOf(refs, userID, now)
	if !access.granted {
		return nil, errs.New("attachment: no reference of the caller still grants access to this object").Wrap()
	}
	if err := s.config.Authorizer.AuthorizeAttachmentDownload(ctx, userID, object.ObjectID, refs); err != nil {
		return nil, err
	}

	expiresAt, err := s.credentialExpiry(object, access, now)
	if err != nil {
		return nil, err
	}
	url, err := s.storage.AccessURL(ctx, object.ObjectKey, time.Duration(expiresAt-now)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return &pbattachment.GetE2EEAttachmentURLResp{
		ObjectID:         object.ObjectID,
		Url:              url,
		ExpireTime:       expiresAt,
		CiphertextLength: object.CiphertextLength,
	}, nil
}
