package e2ee

import (
	"crypto/ed25519"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eesig"
	pbdevice "github.com/openimsdk/protocol/device"
)

const dayMs = int64(24 * 60 * 60 * 1000)

// publishWithWindow signs a directory entry with an explicit validity window,
// so the server receives a correctly signed entry whose lifetime is the thing
// under test. The shared publish helper signs before it mutates, so it cannot
// express this.
func publishWithWindow(t *testing.T, env *testEnv, d *testDevice, operationID string, issuedAt, expiresAt int64) (*pbdevice.PublishDirectoryEntryResp, error) {
	t.Helper()
	entry := &pbdevice.PublicKeyDirectoryEntry{
		DeviceID:              d.deviceID,
		UserID:                d.userID,
		IdentityPublicKey:     d.identity,
		SignedPreKey:          bytesOf(0x55, 32),
		SignedPreKeyID:        42,
		SigningPublicKey:      d.signingPublicKey(),
		SignatureAlgorithm:    pbdevice.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519,
		MlsSignaturePublicKey: d.mls,
		KeyVersion:            d.keyVersion,
		SignatureInputVersion: e2eesig.SignatureInputVersion,
		TenantID:              "tenant-1",
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
	}
	input, err := e2eesig.DirectoryEntrySigningInput(e2eesig.Header{
		TenantID:    "tenant-1",
		UserID:      d.userID,
		OperationID: operationID,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}, entry.DeviceID, entry.SigningPublicKey, entry.IdentityPublicKey,
		entry.SignedPreKey, entry.SignedPreKeyID, entry.MlsSignaturePublicKey, entry.KeyVersion)
	if err != nil {
		t.Fatalf("build entry input: %v", err)
	}
	entry.Signature = ed25519.Sign(d.signingKey, input)
	return env.server.PublishDirectoryEntry(ctxFor(d.userID), &pbdevice.PublishDirectoryEntryReq{
		Entry:       entry,
		OperationID: operationID,
	})
}

// A directory entry is handed to every peer that looks this account up, so the
// lifetime is a deployment decision, not a client one.
func TestPublishDirectoryEntryRefusesAnEntryThatOutlivesTheMaximum(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := publishWithWindow(t, env, d, "op-2", env.now, env.now+40*dayMs); err == nil {
		t.Fatal("an entry that stays valid for 40 days must be refused")
	}
}

func TestPublishDirectoryEntryRefusesAnEntryWithoutExpiry(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := publishWithWindow(t, env, d, "op-2", env.now, 0); err == nil {
		t.Fatal("an entry that never expires must be refused")
	}
}

// A deployment may shorten or lengthen the window; the configured value wins
// over the built-in default.
func TestPublishDirectoryEntryHonoursTheConfiguredMaximum(t *testing.T) {
	env := newTestEnv(t)
	env.server.config.RpcConfig.MaxDirectoryEntryTTLMs = dayMs
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := publishWithWindow(t, env, d, "op-2", env.now, env.now+2*dayMs); err == nil {
		t.Fatal("an entry longer than the configured maximum must be refused")
	}
	if _, err := publishWithWindow(t, env, d, "op-3", env.now, env.now+dayMs); err != nil {
		t.Fatalf("an entry within the configured maximum must be accepted: %v", err)
	}
}

func TestPublishDirectoryEntryAcceptsTheClientLifetime(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := publishWithWindow(t, env, d, "op-2", env.now, env.now+7*dayMs); err != nil {
		t.Fatalf("a seven day entry must stay acceptable: %v", err)
	}
}
