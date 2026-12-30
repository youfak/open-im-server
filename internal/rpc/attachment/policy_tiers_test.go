package attachment

import (
	"context"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

func tiersConfig(tiers []config.AttachmentStorageTier, allowCustom bool) config.Attachment {
	cfg := testAttachmentConfig()
	cfg.StorageTiers = tiers
	cfg.AllowCustomLifetime = allowCustom
	return cfg
}

func initiateWithFixedTTL(t *testing.T, srv *attachmentServer, seconds int64) error {
	t.Helper()
	_, err := srv.InitiateE2EEUpload(ctxAs(testUser), &pbattachment.InitiateE2EEUploadReq{
		ObjectID:                   testObject,
		ContainerVersion:           e2atV1(),
		CiphertextLength:           10,
		ChunkSize:                  4,
		StoragePolicy:              policyFixedTTL,
		RequestedStorageTTLSeconds: seconds,
	})
	return err
}

// A deployment that declares tiers and forbids custom lifetimes must refuse a
// fixed lifetime outside them, instead of silently replacing it.
func TestTheConfiguredTiersAreEnforcedByTheRPC(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.RpcConfig = tiersConfig([]config.AttachmentStorageTier{
		{Name: "1h", TTL: time.Hour},
		{Name: "7d", TTL: 7 * 24 * time.Hour},
	}, false)

	if err := initiateWithFixedTTL(t, srv, int64((3 * time.Hour).Seconds())); err == nil {
		t.Fatal("a fixed lifetime outside the configured tiers must be refused")
	}
	if err := initiateWithFixedTTL(t, srv, int64(time.Hour.Seconds())); err != nil {
		t.Fatalf("a configured tier must be accepted: %v", err)
	}
}

// A deployment that allows custom lifetimes keeps accepting them next to its
// tiers.
func TestAllowCustomAcceptsALifetimeOutsideTheTiers(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.RpcConfig = tiersConfig([]config.AttachmentStorageTier{
		{Name: "1h", TTL: time.Hour},
	}, true)

	if err := initiateWithFixedTTL(t, srv, int64((3 * time.Hour).Seconds())); err != nil {
		t.Fatalf("a deployment that allows custom lifetimes must accept one: %v", err)
	}
}

// A deployment that declares no tiers keeps the behaviour it had before tiers
// were configurable: any positive fixed lifetime is accepted.
func TestAnEmptyTierListKeepsAcceptingAnyPositiveLifetime(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.RpcConfig = tiersConfig(nil, false)

	if err := initiateWithFixedTTL(t, srv, int64((3 * time.Hour).Seconds())); err != nil {
		t.Fatalf("an empty tier list must accept a positive lifetime: %v", err)
	}
}

// A tier list that cannot be resolved must never be applied: the deployment
// refuses to start instead of accepting or rejecting lifetimes by accident.
func TestAnInvalidTierListRefusesToStart(t *testing.T) {
	cases := map[string][]config.AttachmentStorageTier{
		"no name":   {{TTL: time.Hour}},
		"duplicate": {{Name: "1h", TTL: time.Hour}, {Name: "1h", TTL: 2 * time.Hour}},
		"negative":  {{Name: "bad", TTL: -time.Hour}},
	}
	for name, tiers := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := mountConfig(t, newTestStorage())
			cfg.RpcConfig.StorageTiers = tiers
			reg := newRecordingRegistrar()
			if err := Start(context.Background(), cfg, nil, reg); err == nil {
				t.Fatal("an invalid tier list must refuse to start")
			}
			if len(reg.services) != 0 {
				t.Fatalf("a refused deployment must register nothing: %v", reg.services)
			}
		})
	}
}

// A valid tier list must not stop the domain from starting.
func TestAValidTierListStarts(t *testing.T) {
	cfg := mountConfig(t, newTestStorage())
	cfg.RpcConfig.StorageTiers = []config.AttachmentStorageTier{
		{Name: "1h", TTL: time.Hour},
		{Name: "permanent", TTL: 0},
	}
	reg := newRecordingRegistrar()
	if err := Start(context.Background(), cfg, nil, reg); err != nil {
		t.Fatalf("a valid tier list must start: %v", err)
	}
	if _, ok := reg.services["openim.attachment.AttachmentService"]; !ok {
		t.Fatal("the attachment service must be registered")
	}
}
