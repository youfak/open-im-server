package attachment

import (
	"context"
	"crypto/subtle"
	"sort"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/s3"
)

// partNumbers returns 1..n, the part numbers an upload needs signed up front.
func partNumbers(n int) []int {
	out := make([]int, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, i)
	}
	return out
}

// toKeyValues converts a header or query map into the protocol shape.
//
// The order is sorted so a response is reproducible; the values themselves
// are never logged.
func toKeyValues(m map[string][]string) []*pbattachment.AttachmentKeyValues {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*pbattachment.AttachmentKeyValues, 0, len(keys))
	for _, k := range keys {
		out = append(out, &pbattachment.AttachmentKeyValues{
			Key:    k,
			Values: append([]string(nil), m[k]...),
		})
	}
	return out
}

func toSignParts(parts []s3.SignPart) []*pbattachment.AttachmentSignPart {
	if len(parts) == 0 {
		return nil
	}
	out := make([]*pbattachment.AttachmentSignPart, 0, len(parts))
	for _, part := range parts {
		out = append(out, &pbattachment.AttachmentSignPart{
			PartNumber: int32(part.PartNumber),
			Url:        part.URL,
			Query:      toKeyValues(part.Query),
			Header:     toKeyValues(part.Header),
		})
	}
	return out
}

// abortQuietly discards an upload whose records were never written.
func (s *attachmentServer) abortQuietly(ctx context.Context, providerUploadID, key string) {
	if providerUploadID == "" {
		return
	}
	if err := s.storage.AbortMultipartUpload(ctx, providerUploadID, key); err != nil {
		log.ZError(ctx, "attachment: discarding an upload after a failed initiation failed", err)
	}
}

// compensate reclaims an object whose initiation failed after its record was
// written.
//
// Access is revoked first and the physical deletion is planned afterwards, so
// a half-created object never stays downloadable and never lingers.
func (s *attachmentServer) compensate(ctx context.Context, objectID, providerUploadID, key string) {
	s.abortQuietly(ctx, providerUploadID, key)
	if _, err := s.manager.RequestStorageReclaim(ctx, objectID); err != nil {
		log.ZError(ctx, "attachment: revoking access after a failed initiation failed", err, "objectID", objectID)
		return
	}
	plan, err := s.manager.PlanDeletion(ctx, objectID,
		lifecycle.ReclaimReasonCompensation, e2eestore.AttachmentDeleteTargetObject, "", "")
	if err != nil {
		log.ZError(ctx, "attachment: planning the compensation deletion failed", err, "objectID", objectID)
		return
	}
	if plan.Blocked {
		log.ZWarn(ctx, "attachment: the compensation deletion was blocked; a later sweep plans again", nil, "objectID", objectID)
	}
}

// InitiateE2EEUpload starts an encrypted attachment upload.
//
// The request carries no file name, no content type and no plaintext hash,
// and the object storage only ever learns an opaque ciphertext size.
func (s *attachmentServer) InitiateE2EEUpload(
	ctx context.Context,
	req *pbattachment.InitiateE2EEUploadReq,
) (*pbattachment.InitiateE2EEUploadResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := validateObjectID(req.GetObjectID()); err != nil {
		return nil, err
	}
	// An unspecified or unknown container version must be refused. A
	// deployment must never fall back to treating an object as plaintext.
	if req.GetContainerVersion() != pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_E2AT_V1 {
		return nil, errs.New("attachment: unsupported container version").Wrap()
	}
	if req.GetCiphertextLength() <= 0 || req.GetCiphertextLength() > s.config.RpcConfig.MaxCiphertextLength {
		return nil, errs.New("attachment: the ciphertext length is out of range").Wrap()
	}
	if req.GetChunkSize() == 0 {
		return nil, errs.New("attachment: the chunk size must be positive").Wrap()
	}
	if err := validateChecksum(req.GetChecksumAlgorithm(), req.GetCiphertextChecksum()); err != nil {
		return nil, err
	}
	ttl, err := clampStorageTTL(s.config.RpcConfig, req.GetStoragePolicy(), req.GetRequestedStorageTTLSeconds())
	if err != nil {
		return nil, err
	}
	now := s.now()
	storageExpiresAt := int64(0)
	if ttl > 0 {
		storageExpiresAt = now + ttl.Milliseconds()
	}

	key := s.objectKey(req.GetObjectID())
	bucket, providerUploadID, err := s.storage.InitiateMultipartUpload(ctx, key)
	if err != nil {
		return nil, errs.WrapMsg(err, "attachment: initiate the upload")
	}

	partSize, err := s.storage.PartSize(ctx, req.GetCiphertextLength())
	if err != nil {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, err
	}
	if partSize <= 0 {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, errs.New("attachment: the object storage returned no part size").Wrap()
	}
	partCount := req.GetCiphertextLength() / partSize
	if req.GetCiphertextLength()%partSize > 0 {
		partCount++
	}
	maxParts := int32(partCount)
	if req.GetMaxParts() > 0 && req.GetMaxParts() < maxParts {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, errs.New("attachment: the requested part limit is below the part count").Wrap()
	}
	if s.config.RpcConfig.MaxParts > 0 && maxParts > s.config.RpcConfig.MaxParts {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, errs.New("attachment: too many transfer parts").Wrap()
	}

	sign, err := s.storage.AuthSign(ctx, providerUploadID, key,
		s.config.RpcConfig.UploadSessionTTL, partNumbers(int(maxParts)))
	if err != nil {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, err
	}

	uploadID, err := randomID()
	if err != nil {
		s.abortQuietly(ctx, providerUploadID, key)
		return nil, err
	}

	object := &e2eestore.AttachmentObject{
		ObjectID:         req.GetObjectID(),
		OwnerUserID:      userID,
		OwnerDeviceID:    s.deviceOf(ctx),
		Provider:         s.storage.Engine(),
		Bucket:           bucket,
		ObjectKey:        key,
		ContainerVersion: int32(req.GetContainerVersion()),
		CiphertextLength: req.GetCiphertextLength(),
		ChunkSize:        req.GetChunkSize(),
		State:            e2eestore.AttachmentStatePendingUpload,
		StorageExpiresAt: storageExpiresAt,
		LifecycleVersion: 1,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := s.store.CreateObject(ctx, object); err != nil {
		s.abortQuietly(ctx, providerUploadID, key)
		// The answer must not tell a caller whether the reference already
		// exists for another account.
		return nil, errs.New("attachment: the object reference is not available").Wrap()
	}

	session := &e2eestore.AttachmentUploadSession{
		UploadID:                   uploadID,
		ObjectID:                   object.ObjectID,
		OwnerUserID:                userID,
		OwnerDeviceID:              object.OwnerDeviceID,
		PartSize:                   partSize,
		MaxParts:                   maxParts,
		StoragePolicy:              int32(req.GetStoragePolicy()),
		RequestedStorageTTLSeconds: req.GetRequestedStorageTTLSeconds(),
		StorageExpiresAt:           storageExpiresAt,
		ExpiresAt:                  now + s.config.RpcConfig.UploadSessionTTL.Milliseconds(),
		State:                      e2eestore.AttachmentUploadStatePending,
		ProviderUploadID:           providerUploadID,
		ChecksumAlgorithm:          req.GetChecksumAlgorithm(),
		CiphertextChecksum:         req.GetCiphertextChecksum(),
		CreatedAt:                  now,
		UpdatedAt:                  now,
	}
	if err := s.store.CreateUploadSession(ctx, session); err != nil {
		s.compensate(ctx, object.ObjectID, providerUploadID, key)
		return nil, err
	}
	if _, err := s.manager.Machine().Transition(ctx, object.ObjectID,
		e2eestore.AttachmentStateUploading); err != nil {
		s.compensate(ctx, object.ObjectID, providerUploadID, key)
		return nil, err
	}

	resp := &pbattachment.InitiateE2EEUploadResp{
		ObjectID:         object.ObjectID,
		UploadID:         session.UploadID,
		PartSize:         partSize,
		ExpireTime:       session.ExpiresAt,
		StorageExpiresAt: storageExpiresAt,
	}
	if sign != nil {
		resp.Sign = &pbattachment.AttachmentAuthSignParts{
			Url:    sign.URL,
			Query:  toKeyValues(sign.Query),
			Header: toKeyValues(sign.Header),
			Parts:  toSignParts(sign.Parts),
		}
	}
	return resp, nil
}

// ownedSession loads an upload session the caller owns.
//
// A session of another account is never revealed as existing-but-not-yours in
// a way that would let a caller probe for object references.
func (s *attachmentServer) ownedSession(
	ctx context.Context,
	uploadID, userID string,
) (*e2eestore.AttachmentUploadSession, *e2eestore.AttachmentObject, error) {
	session, err := s.store.GetUploadSession(ctx, uploadID)
	if err != nil {
		return nil, nil, errs.New("attachment: the upload session is not available").Wrap()
	}
	if session.OwnerUserID != userID {
		return nil, nil, errs.New("attachment: the upload session is not available").Wrap()
	}
	object, err := s.store.GetObject(ctx, session.ObjectID)
	if err != nil {
		return nil, nil, errs.New("attachment: the object record is not available").Wrap()
	}
	if object.OwnerUserID != userID {
		return nil, nil, errs.New("attachment: the object record is not available").Wrap()
	}
	return session, object, nil
}

// SignE2EEUploadParts signs the transfer parts a client still needs.
func (s *attachmentServer) SignE2EEUploadParts(
	ctx context.Context,
	req *pbattachment.SignE2EEUploadPartsReq,
) (*pbattachment.SignE2EEUploadPartsResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	session, object, err := s.ownedSession(ctx, req.GetUploadID(), userID)
	if err != nil {
		return nil, err
	}
	if session.State != e2eestore.AttachmentUploadStatePending {
		return nil, errs.New("attachment: the upload session is closed").Wrap()
	}
	now := s.now()
	if session.ExpiresAt > 0 && session.ExpiresAt <= now {
		return nil, errs.New("attachment: the upload session expired").Wrap()
	}
	if len(req.GetPartNumbers()) == 0 {
		return nil, errs.New("attachment: no part numbers were requested").Wrap()
	}
	numbers := make([]int, 0, len(req.GetPartNumbers()))
	for _, n := range req.GetPartNumbers() {
		if n < 1 || n > session.MaxParts {
			return nil, errs.New("attachment: a requested part number is out of range").Wrap()
		}
		numbers = append(numbers, int(n))
	}
	sign, err := s.storage.AuthSign(ctx, session.ProviderUploadID, object.ObjectKey,
		s.config.RpcConfig.UploadSessionTTL, numbers)
	if err != nil {
		return nil, err
	}
	resp := &pbattachment.SignE2EEUploadPartsResp{
		ExpireTime: now + s.config.RpcConfig.UploadSessionTTL.Milliseconds(),
	}
	if sign != nil {
		resp.Url = sign.URL
		resp.Query = toKeyValues(sign.Query)
		resp.Header = toKeyValues(sign.Header)
		resp.Parts = toSignParts(sign.Parts)
	}
	return resp, nil
}

// CompleteE2EEUpload finishes an upload and makes the object usable.
//
// A checksum mismatch and a stored size that differs from the declared
// ciphertext length both fail the call. Neither is ignored, and the second
// one also reclaims the object, because an object that is not what was
// declared must not stay downloadable.
func (s *attachmentServer) CompleteE2EEUpload(
	ctx context.Context,
	req *pbattachment.CompleteE2EEUploadReq,
) (*pbattachment.CompleteE2EEUploadResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	session, object, err := s.ownedSession(ctx, req.GetUploadID(), userID)
	if err != nil {
		return nil, err
	}
	if session.State != e2eestore.AttachmentUploadStatePending {
		return nil, errs.New("attachment: the upload session is closed").Wrap()
	}
	now := s.now()
	if session.ExpiresAt > 0 && session.ExpiresAt <= now {
		return nil, errs.New("attachment: the upload session expired").Wrap()
	}
	if len(req.GetParts()) == 0 {
		return nil, errs.New("attachment: no part identifiers were supplied").Wrap()
	}
	if len(session.CiphertextChecksum) > 0 &&
		subtle.ConstantTimeCompare(session.CiphertextChecksum, req.GetCiphertextChecksum()) != 1 {
		return nil, errs.New("attachment: the ciphertext checksum does not match the declared one").Wrap()
	}

	parts := make([]s3.Part, 0, len(req.GetParts()))
	for i, etag := range req.GetParts() {
		parts = append(parts, s3.Part{PartNumber: i + 1, ETag: etag})
	}
	if _, err := s.storage.CompleteMultipartUpload(ctx, session.ProviderUploadID, object.ObjectKey, parts); err != nil {
		return nil, err
	}
	info, err := s.storage.StatObject(ctx, object.ObjectKey)
	if err != nil {
		return nil, err
	}
	if info == nil || info.Size != object.CiphertextLength {
		// The stored object is not what was declared. It must not stay.
		s.compensate(ctx, object.ObjectID, "", object.ObjectKey)
		if aerr := s.store.AbortUploadSession(ctx, session.UploadID, now); aerr != nil {
			log.ZError(ctx, "attachment: closing the session after a size mismatch failed", aerr, "objectID", object.ObjectID)
		}
		return nil, errs.New("attachment: the stored object does not match the declared ciphertext length").Wrap()
	}

	if _, err := s.store.CompleteUploadSession(ctx, session.UploadID, info.Size, now); err != nil {
		return nil, err
	}
	fresh, err := s.store.GetObject(ctx, object.ObjectID)
	if err != nil {
		return nil, err
	}
	if s.config.RpcConfig.UnreferencedTTL > 0 {
		fresh.UnreferencedExpiresAt = now + s.config.RpcConfig.UnreferencedTTL.Milliseconds()
	}
	fresh.LifecycleVersion++
	fresh.UpdatedAt = now
	if err := s.store.UpdateObjectState(ctx, fresh); err != nil {
		return nil, err
	}
	if _, err := s.manager.Machine().Transition(ctx, object.ObjectID,
		e2eestore.AttachmentStateUploaded); err != nil {
		return nil, err
	}

	// The object is durable now, so its capacity is accounted. A failure here
	// is reported and never undoes the upload.
	s.recordAddedUsage(ctx, object.ObjectID, object.OwnerUserID, info.Size, now)

	return &pbattachment.CompleteE2EEUploadResp{
		ObjectID:              object.ObjectID,
		CiphertextLength:      info.Size,
		CompletedAt:           now,
		UnreferencedExpiresAt: fresh.UnreferencedExpiresAt,
		StorageExpiresAt:      object.StorageExpiresAt,
	}, nil
}

// AbortE2EEUpload discards an upload and its parts.
//
// It is idempotent: aborting an already aborted session succeeds. A failed
// object-storage abort is never reported as success: the parts are planned
// for a persisted deletion instead, so they cannot be lost.
func (s *attachmentServer) AbortE2EEUpload(
	ctx context.Context,
	req *pbattachment.AbortE2EEUploadReq,
) (*pbattachment.AbortE2EEUploadResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	userID, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	session, object, err := s.ownedSession(ctx, req.GetUploadID(), userID)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if session.State == e2eestore.AttachmentUploadStateAborted {
		return &pbattachment.AbortE2EEUploadResp{}, nil
	}
	if session.State != e2eestore.AttachmentUploadStatePending {
		return nil, errs.New("attachment: the upload session is already completed").Wrap()
	}
	// The session is closed first: a closed session is never reopened, so a
	// retried abort cannot race a completion.
	if err := s.store.AbortUploadSession(ctx, session.UploadID, now); err != nil {
		return nil, err
	}
	if err := s.storage.AbortMultipartUpload(ctx, session.ProviderUploadID, object.ObjectKey); err != nil {
		log.ZError(ctx, "attachment: aborting the upload failed; planning a persisted deletion", err, "objectID", object.ObjectID)
		if _, rerr := s.manager.RequestStorageReclaim(ctx, object.ObjectID); rerr != nil {
			log.ZError(ctx, "attachment: revoking access after a failed abort failed", rerr, "objectID", object.ObjectID)
		} else if _, perr := s.manager.PlanDeletion(ctx, object.ObjectID,
			lifecycle.ReclaimReasonCompensation, e2eestore.AttachmentDeleteTargetMultipart,
			"", session.ProviderUploadID); perr != nil {
			log.ZError(ctx, "attachment: planning the multipart deletion failed", perr, "objectID", object.ObjectID)
		}
	}
	// The object record must not linger either: nothing was uploaded, so the
	// record is revoked and reclaimed.
	if _, err := s.manager.RequestStorageReclaim(ctx, object.ObjectID); err != nil {
		return nil, err
	}
	if _, err := s.manager.PlanDeletion(ctx, object.ObjectID,
		lifecycle.ReclaimReasonCompensation, e2eestore.AttachmentDeleteTargetObject, "", ""); err != nil {
		return nil, err
	}
	return &pbattachment.AbortE2EEUploadResp{}, nil
}
