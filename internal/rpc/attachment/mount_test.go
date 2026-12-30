package attachment

import (
	"context"
	"errors"
	"testing"
	"time"

	lifecycle "github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"google.golang.org/grpc"
)

// recordingRegistrar records what a registration passed, so a test can tell a
// guarded registration from a raw one and can prove that nothing was
// registered at all.
type recordingRegistrar struct {
	services map[string]any
}

func newRecordingRegistrar() *recordingRegistrar {
	return &recordingRegistrar{services: make(map[string]any)}
}

func (r *recordingRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	r.services[desc.ServiceName] = impl
}

func mountConfig(t *testing.T, storage ObjectStorage) *Config {
	t.Helper()
	store := e2eestore.NewAttachmentMemory()
	now := func() int64 { return 1_700_000_000_000 }
	return &Config{
		RpcConfig: testAttachmentConfig(),
		Store:     store,
		Storage:   storage,
		Manager:   lifecycle.NewManager(store, nil, now),
		Now:       now,
	}
}

func TestMountRegistersTheGuardedServer(t *testing.T) {
	reg := newRecordingRegistrar()
	if !Mount(context.Background(), mountConfig(t, newTestStorage()), nil, reg) {
		t.Fatal("a fully assembled domain must be mounted")
	}
	impl, ok := reg.services["openim.attachment.AttachmentService"]
	if !ok {
		t.Fatalf("the attachment service was not registered: %v", reg.services)
	}
	if _, ok := impl.(*isolatedServer); !ok {
		t.Fatalf("mount registered %T, want the guarded *isolatedServer", impl)
	}
}

// A process that already serves another domain has a health service. Mounting
// a second one on the same gRPC server is a duplicate registration.
func TestMountRegistersNoHealthService(t *testing.T) {
	reg := newRecordingRegistrar()
	Mount(context.Background(), mountConfig(t, newTestStorage()), nil, reg)
	if _, ok := reg.services["grpc.health.v1.Health"]; ok {
		t.Fatal("mount must not register a second health service")
	}
}

func TestStartRegistersTheRawServerAndHealth(t *testing.T) {
	reg := newRecordingRegistrar()
	if err := Start(context.Background(), mountConfig(t, newTestStorage()), nil, reg); err != nil {
		t.Fatal(err)
	}
	impl, ok := reg.services["openim.attachment.AttachmentService"]
	if !ok {
		t.Fatal("the attachment service was not registered")
	}
	if _, ok := impl.(*attachmentServer); !ok {
		t.Fatalf("start registered %T, want the raw *attachmentServer", impl)
	}
	if _, ok := reg.services["grpc.health.v1.Health"]; !ok {
		t.Fatal("start must register the health service")
	}
}

// The attachment domain must never be able to take the key service down with
// it, so a domain that cannot be assembled registers nothing and reports it.
func TestMountDoesNotRegisterAnUnassembledDomain(t *testing.T) {
	cfg := mountConfig(t, nil)
	reg := newRecordingRegistrar()
	if Mount(context.Background(), cfg, nil, reg) {
		t.Fatal("a domain without object storage must not be mounted")
	}
	if len(reg.services) != 0 {
		t.Fatalf("nothing may be registered when the domain cannot be assembled: %v", reg.services)
	}
}

func TestMountDoesNotRegisterWhenTheDeploymentDoesNotOfferAttachments(t *testing.T) {
	cfg := mountConfig(t, newTestStorage())
	cfg.RpcConfig.Enabled = false
	reg := newRecordingRegistrar()
	if Mount(context.Background(), cfg, nil, reg) {
		t.Fatal("a deployment that does not offer attachments must mount nothing")
	}
	if len(reg.services) != 0 {
		t.Fatalf("nothing may be registered: %v", reg.services)
	}
}

func TestMountRefusesANilConfiguration(t *testing.T) {
	reg := newRecordingRegistrar()
	if Mount(context.Background(), nil, nil, reg) {
		t.Fatal("a nil configuration must not be mounted")
	}
	if len(reg.services) != 0 {
		t.Fatalf("nothing may be registered: %v", reg.services)
	}
}

func TestGuardedCallRecoversFromAPanic(t *testing.T) {
	s := newIsolatedServer(nil, time.Second, nil)
	err := s.guard(context.Background(), "Test", func(context.Context) error {
		panic("the object storage exploded")
	})
	if err == nil {
		t.Fatal("a panic must become an error, never a silent success")
	}
}

// A provider that stalls must not hold the request, and therefore the
// goroutine, for as long as it stalls.
func TestGuardedCallIsBounded(t *testing.T) {
	s := newIsolatedServer(nil, 20*time.Millisecond, nil)
	start := time.Now()
	err := s.guard(context.Background(), "Test", func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err == nil {
		t.Fatal("a call that never returns must be bounded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want a deadline error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the guard waited %v, it must bound the call", elapsed)
	}
}

func TestGuardedCallUsesTheReviewedDefaultTimeout(t *testing.T) {
	if got := newIsolatedServer(nil, 0, nil).timeout; got != defaultCallTimeout {
		t.Fatalf("a zero timeout must fall back to %v, got %v", defaultCallTimeout, got)
	}
	if got := newIsolatedServer(nil, time.Minute, nil).timeout; got != time.Minute {
		t.Fatalf("a configured timeout must be kept, got %v", got)
	}
}

func TestGuardedCallPassesTheErrorThrough(t *testing.T) {
	s := newIsolatedServer(nil, time.Second, nil)
	want := errors.New("refused")
	if got := s.guard(context.Background(), "Test", func(context.Context) error { return want }); !errors.Is(got, want) {
		t.Fatalf("the guard must not swallow the error: got %v", got)
	}
}
