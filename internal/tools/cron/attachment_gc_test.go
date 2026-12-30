package cron

import (
	"context"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/robfig/cron/v3"
)

// fakeLifecycle is an object-storage client that reports exactly the
// capabilities it was given. It never touches a real bucket.
type fakeLifecycle struct {
	engine string
	caps   map[objstore.Capability]bool
}

func (f *fakeLifecycle) Engine() string { return f.engine }

func (f *fakeLifecycle) Capabilities() map[objstore.Capability]bool { return f.caps }

func (f *fakeLifecycle) Supports(c objstore.Capability) bool { return f.caps[c] }

func (f *fakeLifecycle) DeleteObject(context.Context, string) error { return nil }

func (f *fakeLifecycle) DeleteObjects(context.Context, []string) error { return nil }

func (f *fakeLifecycle) DeleteObjectVersion(context.Context, string, string) error { return nil }

func (f *fakeLifecycle) ListObjectVersions(context.Context, string) ([]objstore.ObjectVersion, error) {
	return nil, nil
}

func (f *fakeLifecycle) AbortMultipartUpload(context.Context, string, string) error { return nil }

func (f *fakeLifecycle) ListMultipartUploads(context.Context, string) ([]objstore.MultipartUpload, error) {
	return nil, nil
}

func (f *fakeLifecycle) ListObjects(_ context.Context, _ string, _ func(objstore.ObjectSummary) error) error {
	if !f.caps[objstore.CapabilityListObjects] {
		return objstore.ErrUnsupported
	}
	return nil
}

func (f *fakeLifecycle) ObjectLockBlocksDelete(context.Context, string) (bool, error) {
	return false, nil
}

func (f *fakeLifecycle) VerifyDeleted(context.Context, string) error { return nil }

func capableLifecycle(engine string) *fakeLifecycle {
	caps := map[objstore.Capability]bool{}
	for _, c := range objstore.AllCapabilities {
		caps[c] = true
	}
	return &fakeLifecycle{engine: engine, caps: caps}
}

func incapableLifecycle(engine string) *fakeLifecycle {
	return &fakeLifecycle{engine: engine, caps: map[objstore.Capability]bool{}}
}

// recordingLocker records the coordination key of every task it runs.
type recordingLocker struct{ names []string }

func (l *recordingLocker) ExecuteWithLock(_ context.Context, taskName string, task func()) {
	l.names = append(l.names, taskName)
	task()
}

func newGCServer(t *testing.T, cfg config.AttachmentGC, locker Locker) *cronServer {
	t.Helper()
	return &cronServer{
		ctx:    context.Background(),
		config: &Config{CronTask: config.CronTask{AttachmentGC: cfg}},
		cron:   cron.New(),
		locker: locker,
	}
}

func staticAssembler(store e2eestore.AttachmentStore, providers attachment.Providers) attachmentGCAssembler {
	return attachmentGCAssembler{
		newStore: func(context.Context) (e2eestore.AttachmentStore, error) { return store, nil },
		newProviders: func(context.Context) (attachment.Providers, error) {
			return providers, nil
		},
	}
}

// A collector that was never enabled must build nothing at all.
func TestADisabledAttachmentGCBuildsNothing(t *testing.T) {
	srv := newGCServer(t, config.AttachmentGC{}, nil)
	called := false
	asm := attachmentGCAssembler{
		newStore: func(context.Context) (e2eestore.AttachmentStore, error) {
			called = true
			return nil, nil
		},
		newProviders: func(context.Context) (attachment.Providers, error) {
			called = true
			return nil, nil
		},
	}
	if err := srv.registerAttachmentGC(context.Background(), asm); err != nil {
		t.Fatalf("a disabled collector must not fail: %v", err)
	}
	if called {
		t.Fatal("a disabled collector must not build a store or a provider")
	}
	if len(srv.cron.Entries()) != 0 {
		t.Fatal("a disabled collector must not register a sweep")
	}
}

// An enabled collector without a provider could only block and dead-letter
// every task while looking enabled, so it must refuse to register.
func TestAnEnabledAttachmentGCWithoutAProviderIsRefused(t *testing.T) {
	srv := newGCServer(t, config.AttachmentGC{Enable: true}, nil)
	asm := staticAssembler(e2eestore.NewAttachmentMemory(), attachment.ProviderSet{})
	err := srv.registerAttachmentGC(context.Background(), asm)
	if err == nil {
		t.Fatal("an enabled collector without a provider must be refused")
	}
	if !strings.Contains(err.Error(), "no object-storage provider") {
		t.Fatalf("unexpected reason: %v", err)
	}
}

// A provider that cannot prove a complete physical deletion must not be the
// only one configured: it would dead-letter every task.
func TestAnAttachmentGCThatCannotProveADeletionIsRefused(t *testing.T) {
	srv := newGCServer(t, config.AttachmentGC{Enable: true}, nil)
	providers := attachment.ProviderSet{"minio": incapableLifecycle("minio")}
	asm := staticAssembler(e2eestore.NewAttachmentMemory(), providers)
	err := srv.registerAttachmentGC(context.Background(), asm)
	if err == nil {
		t.Fatal("a collector that cannot prove a deletion must be refused")
	}
	if !strings.Contains(err.Error(), "complete physical deletion") {
		t.Fatalf("unexpected reason: %v", err)
	}
	if len(srv.cron.Entries()) != 0 {
		t.Fatal("a refused collector must not register a sweep")
	}
}

// One capable provider is enough, even next to one that cannot prove a
// deletion: the tasks of the incapable provider block, which is correct.
func TestAnAttachmentGCRegistersWithOneCapableProvider(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	locker := &recordingLocker{}
	srv := newGCServer(t, config.AttachmentGC{
		Enable:       true,
		ScanCron:     "@every 1h",
		UploadPrefix: "e2ee/",
	}, locker)
	providers := attachment.ProviderSet{
		"minio":  capableLifecycle("minio"),
		"legacy": incapableLifecycle("legacy"),
	}
	asm := staticAssembler(e2eestore.NewAttachmentMemory(), providers)
	if err := srv.registerAttachmentGC(ctx, asm); err != nil {
		t.Fatalf("a capable provider must be accepted: %v", err)
	}
	entries := srv.cron.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected one sweep, got %d", len(entries))
	}
	// Running the registered job must take the sweep lock, not the task lock.
	entries[0].Job.Run()
	if len(locker.names) != 1 || locker.names[0] != attachmentScanLockName {
		t.Fatalf("the sweep must run under its own lock, got %v", locker.names)
	}
}

// A sweep without a cron specification registers no periodic job at all.
func TestAnAttachmentGCWithoutASweepSpecificationRegistersNoJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := newGCServer(t, config.AttachmentGC{Enable: true}, nil)
	providers := attachment.ProviderSet{"minio": capableLifecycle("minio")}
	asm := staticAssembler(e2eestore.NewAttachmentMemory(), providers)
	if err := srv.registerAttachmentGC(ctx, asm); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(srv.cron.Entries()) != 0 {
		t.Fatal("no sweep specification must register no job")
	}
}

// Every sweep must run on an empty store without deleting anything.
func TestTheAttachmentSweepsRunOnAnEmptyStore(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	providers := attachment.ProviderSet{"minio": capableLifecycle("minio")}
	manager := attachment.NewManager(store, nil, nil)
	scanner := attachment.NewScanner(store, manager, providers, attachment.NopLogger{}, nil)
	runAttachmentScans(context.Background(), scanner, 0, 0, "e2ee/")
}

// An empty upload prefix must skip the unfinished-upload sweep instead of
// enumerating a whole bucket.
func TestAnEmptyUploadPrefixSkipsTheUploadSweep(t *testing.T) {
	store := e2eestore.NewAttachmentMemory()
	providers := attachment.ProviderSet{"minio": capableLifecycle("minio")}
	manager := attachment.NewManager(store, nil, nil)
	scanner := attachment.NewScanner(store, manager, providers, attachment.NopLogger{}, nil)
	runAttachmentScans(context.Background(), scanner, 0, 0, "")
}

// Two providers may not share one engine name: the collector looks a
// provider up by the name recorded on the object.
func TestADuplicateProviderEngineIsRefused(t *testing.T) {
	_, err := attachmentGCProviders([]config.AttachmentGCProvider{
		{Engine: "minio", Bucket: "a", Endpoint: "http://127.0.0.1:9000"},
		{Engine: "minio", Bucket: "b", Endpoint: "http://127.0.0.1:9000"},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate provider engine") {
		t.Fatalf("a duplicate engine must be refused, got %v", err)
	}
}

// A provider without an engine name cannot be looked up by an object record.
func TestAProviderWithoutAnEngineNameIsRefused(t *testing.T) {
	_, err := attachmentGCProviders([]config.AttachmentGCProvider{
		{Bucket: "a", Endpoint: "http://127.0.0.1:9000"},
	})
	if err == nil || !strings.Contains(err.Error(), "engine name") {
		t.Fatalf("a provider without an engine must be refused, got %v", err)
	}
}

// A provider without an endpoint must be refused before anything is
// registered: a collector that cannot reach its storage is not a collector.
func TestAProviderWithoutAnEndpointIsRefused(t *testing.T) {
	_, err := attachmentGCProviders([]config.AttachmentGCProvider{
		{Engine: "minio", Bucket: "a"},
	})
	if err == nil {
		t.Fatal("a provider without an endpoint must be refused")
	}
}
