package attachment

import (
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

const (
	minObjectIDLength = 32
	maxObjectIDLength = 128
	// minStorageTTL keeps a request from turning a storage lifetime into a
	// value that expires before the upload can finish.
	minStorageTTL = time.Minute
)

// allowedChecksumAlgorithms is a closed set.
//
// An unknown algorithm is refused instead of being ignored: an ignored
// transport check would look like a verified upload.
var allowedChecksumAlgorithms = map[string]bool{"sha256": true}

// validateObjectID checks the shape of a client-proposed object reference.
//
// The server cannot verify that a reference is unpredictable, so it enforces
// the shape and the length. The unpredictability is the client duty: the
// reference must come from a cryptographic random source and must never be
// derived from the file name, the plaintext, a plaintext hash, the size, the
// MIME type or any other property of the attachment.
func validateObjectID(objectID string) error {
	if len(objectID) < minObjectIDLength || len(objectID) > maxObjectIDLength {
		return errs.New("attachment: the object reference must be 32 to 128 characters").Wrap()
	}
	for _, r := range objectID {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r == '-' || r == '_':
		default:
			return errs.New("attachment: the object reference must be alphanumeric with - and _").Wrap()
		}
	}
	return nil
}

// validateChecksum refuses an unknown checksum algorithm.
//
// The checksum is a transport check of the CIPHERTEXT. It is never a
// plaintext hash and it is never used for deduplication.
func validateChecksum(algorithm string, checksum []byte) error {
	if len(checksum) == 0 && algorithm == "" {
		return nil
	}
	if !allowedChecksumAlgorithms[algorithm] {
		return errs.New("attachment: unsupported checksum algorithm").Wrap()
	}
	if len(checksum) == 0 {
		return errs.New("attachment: a checksum algorithm without a checksum").Wrap()
	}
	return nil
}

// clampStorageTTL returns the authoritative SERVER STORAGE lifetime.
//
// A sender may shorten the lifetime, never extend it beyond the deployment
// maximum, and PERMANENT only takes effect when no forced expiry policy
// applies. A zero result with a nil error means no storage expiry at all.
func clampStorageTTL(
	cfg config.Attachment,
	policy pbattachment.AttachmentStoragePolicy,
	requestedSeconds int64,
) (time.Duration, error) {
	maxTTL := cfg.MaxStorageTTL
	switch policy {
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_UNSPECIFIED,
		pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_DEFAULT:
		return clampToMax(cfg.DefaultStorageTTL, maxTTL), nil
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FOLLOW_MESSAGE:
		// The lifetime of the message is not known before a message references
		// the object, so it cannot be resolved here. A server that cannot honour
		// the proposal must fail the call rather than silently substituting
		// another lifetime.
		return 0, errs.New("attachment: FOLLOW_MESSAGE cannot be resolved before the object is bound to a message").Wrap()
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FIXED_TTL:
		if requestedSeconds <= 0 {
			return 0, errs.New("attachment: a fixed storage lifetime needs a positive number of seconds").Wrap()
		}
		requested := time.Duration(requestedSeconds) * time.Second
		if requested < minStorageTTL {
			requested = minStorageTTL
		}
		return clampToMax(requested, maxTTL), nil
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_PERMANENT:
		// Permanent only takes effect when no forced expiry policy applies. A
		// configured deployment maximum IS such a policy.
		if maxTTL > 0 {
			return maxTTL, nil
		}
		return 0, nil
	default:
		return 0, errs.New("attachment: unknown storage policy").Wrap()
	}
}

func clampToMax(ttl, maxTTL time.Duration) time.Duration {
	if maxTTL > 0 && ttl > maxTTL {
		return maxTTL
	}
	return ttl
}
