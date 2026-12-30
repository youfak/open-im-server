package attachment

import (
	"time"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

const (
	minObjectIDLength = 32
	maxObjectIDLength = 128
	// minStorageTTL keeps a request from turning a storage lifetime into a
	// value that expires before the upload can finish. The authoritative rule
	// lives in the lifecycle domain (T10.11).
	minStorageTTL = lifecycle.MinStorageLifetime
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
// The rule itself lives in the lifecycle domain (T10.11), so the RPC, the
// collector and the lifecycle manager can never disagree about it. A sender
// may shorten the lifetime, never extend it beyond the deployment maximum, and
// PERMANENT only takes effect when no forced expiry policy applies. A zero
// result with a nil error means no storage expiry at all.
//
// The group policy is deliberately nil here: a group-shared policy needs a
// group policy lookup, which is not wired yet. Until it is, only the
// deployment policy applies, and no group may extend the deployment maximum.
func clampStorageTTL(
	cfg config.Attachment,
	policy pbattachment.AttachmentStoragePolicy,
	requestedSeconds int64,
) (time.Duration, error) {
	// A huge request must not overflow into a negative duration: it is clamped
	// to the deployment maximum anyway.
	requested := time.Duration(0)
	if requestedSeconds > 0 {
		const maxSeconds = int64(1<<62) / int64(time.Second)
		if requestedSeconds > maxSeconds {
			requestedSeconds = maxSeconds
		}
		requested = time.Duration(requestedSeconds) * time.Second
	}
	return lifecycle.ClampStorageLifetime(
		lifecycle.StorageLifetimeRequest{Policy: policy, RequestedTTL: requested},
		deploymentPolicy(cfg),
		nil,
	)
}

// storageTiers converts the configured tiers into the policy-layer type.
//
// It returns nil for an empty list, which is what the policy layer reads as
// "this deployment declares no tiers".
func storageTiers(cfg config.Attachment) []lifecycle.StorageTier {
	if len(cfg.StorageTiers) == 0 {
		return nil
	}
	out := make([]lifecycle.StorageTier, 0, len(cfg.StorageTiers))
	for _, tier := range cfg.StorageTiers {
		out = append(out, lifecycle.StorageTier{Name: tier.Name, TTL: tier.TTL})
	}
	return out
}

// deploymentPolicy is the deployment policy the RPC applies.
//
// The rule itself stays in the lifecycle domain: this only carries the
// configuration into it, so the RPC, the collector and the lifecycle manager
// can never disagree about what a deployment allows.
func deploymentPolicy(cfg config.Attachment) lifecycle.DeploymentPolicy {
	return lifecycle.DeploymentPolicy{
		DefaultTTL:  cfg.DefaultStorageTTL,
		MaxTTL:      cfg.MaxStorageTTL,
		Tiers:       storageTiers(cfg),
		AllowCustom: cfg.AllowCustomLifetime,
	}
}
