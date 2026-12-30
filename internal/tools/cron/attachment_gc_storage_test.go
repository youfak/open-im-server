package cron

import (
	"context"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/robfig/cron/v3"
)

// newGCServerWithAttachment builds a collector over BOTH configuration files,
// which is what a real deployment looks like: the schedule lives in the cron
// task configuration and the storage in the attachment configuration.
func newGCServerWithAttachment(t *testing.T, cfg config.AttachmentGC, att config.Attachment) *cronServer {
	t.Helper()
	return &cronServer{
		ctx: context.Background(),
		config: &Config{
			CronTask:         config.CronTask{AttachmentGC: cfg},
			AttachmentConfig: att,
		},
		cron:   cron.New(),
		locker: &recordingLocker{},
	}
}

// refusingAssembler fails loudly if anything is built at all.
func refusingAssembler(built *bool) attachmentGCAssembler {
	return attachmentGCAssembler{
		newStore: func(context.Context) (e2eestore.AttachmentStore, error) {
			*built = true
			return e2eestore.NewAttachmentMemory(), nil
		},
		newProviders: func(context.Context) (attachment.Providers, error) {
			*built = true
			return attachment.ProviderSet{"minio": capableLifecycle("minio")}, nil
		},
	}
}

func uploadEnabled(bucket, key, secret string, gc []config.AttachmentGCProvider) config.Attachment {
	return config.Attachment{
		Enabled: true,
		Minio:   config.Minio{Bucket: bucket, AccessKeyID: key, SecretAccessKey: secret},
		GC:      config.AttachmentGCStorage{Providers: gc},
	}
}

// Two sources of storage configuration would let the engine and bucket names
// drift apart again, so the former key is refused instead of being ignored.
func TestTheFormerProviderLocationIsRefused(t *testing.T) {
	srv := newGCServerWithAttachment(t, config.AttachmentGC{
		Enable: true,
		Providers: []config.AttachmentGCProvider{
			{Engine: "minio", Bucket: "b", Endpoint: "http://127.0.0.1:9000"},
		},
	}, config.Attachment{})

	built := false
	err := srv.registerAttachmentGC(context.Background(), refusingAssembler(&built))
	if err == nil {
		t.Fatal("an enabled collector that still carries the former provider key must be refused")
	}
	if !strings.Contains(err.Error(), "openim-attachment.yml") {
		t.Fatalf("the refusal must name the new location: %v", err)
	}
	if built {
		t.Fatal("a refused collector must build nothing")
	}
}

// A collector that does not cover the bucket the uploader writes to could never
// reclaim a new object, which is exactly the drift ADR 0010 forbids.
func TestACollectorThatDoesNotCoverTheUploadStorageIsRefused(t *testing.T) {
	att := uploadEnabled("current-bucket", "upload-key", "upload-secret", []config.AttachmentGCProvider{
		{Engine: "minio", Bucket: "another-bucket", Endpoint: "http://127.0.0.1:9000"},
	})
	srv := newGCServerWithAttachment(t, config.AttachmentGC{Enable: true}, att)

	built := false
	err := srv.registerAttachmentGC(context.Background(), refusingAssembler(&built))
	if err == nil {
		t.Fatal("a collector that covers no current upload bucket must be refused")
	}
	if !strings.Contains(err.Error(), "covers the current upload storage") {
		t.Fatalf("unexpected reason: %v", err)
	}
	if built {
		t.Fatal("a refused collector must build nothing")
	}
}

// A collector must not delete with the uploader's credential: the two roles are
// separated on purpose.
func TestACollectorThatReusesTheUploadCredentialIsRefused(t *testing.T) {
	att := uploadEnabled("current-bucket", "same-key", "same-secret", []config.AttachmentGCProvider{
		{
			Engine: "minio", Bucket: "current-bucket", Endpoint: "http://127.0.0.1:9000",
			AccessKeyID: "same-key", SecretAccessKey: "same-secret",
		},
	})
	srv := newGCServerWithAttachment(t, config.AttachmentGC{Enable: true}, att)

	built := false
	err := srv.registerAttachmentGC(context.Background(), refusingAssembler(&built))
	if err == nil {
		t.Fatal("a collector that reuses the upload credential must be refused")
	}
	if !strings.Contains(err.Error(), "reuses the upload credential") {
		t.Fatalf("unexpected reason: %v", err)
	}
	if built {
		t.Fatal("a refused collector must build nothing")
	}
}

// The shape a deployment is supposed to have: the collector covers the current
// upload storage with a credential of its own.
func TestACollectorCoveringTheUploadStorageWithItsOwnCredentialIsAccepted(t *testing.T) {
	att := uploadEnabled("current-bucket", "upload-key", "upload-secret", []config.AttachmentGCProvider{
		{
			Engine: "minio", Bucket: "current-bucket", Endpoint: "http://127.0.0.1:9000",
			AccessKeyID: "collector-key", SecretAccessKey: "collector-secret",
		},
	})
	srv := newGCServerWithAttachment(t, config.AttachmentGC{Enable: true}, att)

	asm := staticAssembler(e2eestore.NewAttachmentMemory(),
		attachment.ProviderSet{"minio": capableLifecycle("minio")})
	if err := srv.registerAttachmentGC(context.Background(), asm); err != nil {
		t.Fatalf("a correctly configured collector must register: %v", err)
	}
}

// A deployment whose upload path is off may still have to reclaim historical
// objects, so no coverage is required of it.
func TestACollectorWithoutAnUploadPathNeedsNoCoverage(t *testing.T) {
	srv := newGCServerWithAttachment(t, config.AttachmentGC{Enable: true}, config.Attachment{})
	asm := staticAssembler(e2eestore.NewAttachmentMemory(),
		attachment.ProviderSet{"legacy": capableLifecycle("legacy")})
	if err := srv.registerAttachmentGC(context.Background(), asm); err != nil {
		t.Fatalf("a collector for historical objects must register: %v", err)
	}
}

// A collector that was never enabled builds nothing, whatever the other
// configuration files say.
func TestADisabledCollectorIgnoresTheStorageConfiguration(t *testing.T) {
	srv := newGCServerWithAttachment(t, config.AttachmentGC{
		Providers: []config.AttachmentGCProvider{{Engine: "minio", Bucket: "b"}},
	}, config.Attachment{Enabled: true})

	built := false
	if err := srv.registerAttachmentGC(context.Background(), refusingAssembler(&built)); err != nil {
		t.Fatalf("a disabled collector must not fail: %v", err)
	}
	if built {
		t.Fatal("a disabled collector must build nothing")
	}
}
