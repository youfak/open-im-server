package attachment

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The attachment domain shares its process with the key service, so it must
// never be able to occupy the whole process.
func TestTheDomainCeilingRefusesBeyondItsLimit(t *testing.T) {
	budget := newDomainBudget(config.Attachment{MaxConcurrent: 2})

	release1, err := budget.acquire()
	if err != nil {
		t.Fatalf("the first slot must be available: %v", err)
	}
	release2, err := budget.acquire()
	if err != nil {
		t.Fatalf("the second slot must be available: %v", err)
	}
	if _, err := budget.acquire(); err == nil {
		t.Fatal("a full ceiling must refuse instead of queueing")
	} else if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("want ResourceExhausted, got %v", status.Code(err))
	}

	// A released slot is usable again, so a burst cannot lock the domain out.
	release1()
	release3, err := budget.acquire()
	if err != nil {
		t.Fatalf("a released slot must be reusable: %v", err)
	}
	release2()
	release3()
}

// A deployment that configures nothing must still get a ceiling: an unlimited
// domain would make the shared process the attachment domain's hostage.
func TestAZeroCeilingUsesTheReviewedDefault(t *testing.T) {
	budget := newDomainBudget(config.Attachment{})
	if got := cap(budget.inflight); got != defaultMaxConcurrent {
		t.Fatalf("want the reviewed default %d, got %d", defaultMaxConcurrent, got)
	}
}

// A guarded call must be refused before it reaches the object storage.
func TestAGuardedCallIsRefusedWhenTheCeilingIsFull(t *testing.T) {
	budget := newDomainBudget(config.Attachment{MaxConcurrent: 1})
	release, err := budget.acquire()
	if err != nil {
		t.Fatalf("the only slot must be available: %v", err)
	}
	defer release()

	srv := newIsolatedServer(nil, time.Second, budget)
	called := false
	err = srv.guard(context.Background(), "Test", func(context.Context) error {
		called = true
		return nil
	})
	if err == nil {
		t.Fatal("a call beyond the ceiling must be refused")
	}
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("want ResourceExhausted, got %v", status.Code(err))
	}
	if called {
		t.Fatal("a refused call must not reach the object storage")
	}
}

// A released slot must not leak: an unbounded number of sequential calls has
// to keep working.
func TestTheCeilingIsReleasedAfterEveryGuardedCall(t *testing.T) {
	srv := newIsolatedServer(nil, time.Second, newDomainBudget(config.Attachment{MaxConcurrent: 1}))
	for i := 0; i < 5; i++ {
		if err := srv.guard(context.Background(), "Test", func(context.Context) error { return nil }); err != nil {
			t.Fatalf("call %d must not be refused: %v", i, err)
		}
	}
}

// The process entry declares exactly this prefix to the shared budget.
func TestTheBudgetExemptPrefixNamesTheAttachmentService(t *testing.T) {
	prefix := BudgetExemptMethodPrefix()
	if prefix != "/openim.attachment.AttachmentService/" {
		t.Fatalf("unexpected prefix %q", prefix)
	}
	if !strings.HasPrefix("/openim.attachment.AttachmentService/GetE2EEAttachmentURL", prefix) {
		t.Fatal("the prefix must cover every method of the domain")
	}
}
