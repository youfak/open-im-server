package startrpc

import (
	"context"
	"testing"

	"github.com/openimsdk/tools/stability/circuitbreaker"
	"github.com/openimsdk/tools/stability/ratelimit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	attachmentMethod = "/openim.attachment.AttachmentService/InitiateE2EEUpload"
	keyMethod        = "/openim.e2ee.E2EEService/GetKeyPackages"
	attachmentPrefix = "/openim.attachment.AttachmentService/"
)

// denyingLimiter refuses every call and counts how often it was consulted, so
// a test can tell whether the shared budget was spent at all.
type denyingLimiter struct{ calls int }

func (d *denyingLimiter) Allow() (ratelimit.DoneFunc, error) {
	d.calls++
	return nil, ratelimit.ErrLimitExceeded
}

// openBreaker refuses every call and records what it was told.
type openBreaker struct{ allowed, success, failed int }

func (b *openBreaker) Allow() error { b.allowed++; return circuitbreaker.ErrNotAllowed }

func (b *openBreaker) MarkSuccess() { b.success++ }

func (b *openBreaker) MarkFailed() { b.failed++ }

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f fakeServerStream) Context() context.Context { return f.ctx }

// resetSelfBudgeted clears the process-wide declaration between tests.
func resetSelfBudgeted(t *testing.T) {
	t.Helper()
	clear := func() {
		selfBudgetedMu.Lock()
		selfBudgetedPrefixes = nil
		selfBudgetedMu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// A domain that enforces its own budget must not spend the shared one: its
// calls reach the handler even while the shared limiter refuses everything.
func TestAnExemptDomainDoesNotSpendTheSharedRateBudget(t *testing.T) {
	resetSelfBudgeted(t)
	ExcludeFromSharedBudget(attachmentPrefix)

	limiter := &denyingLimiter{}
	called := false
	handler := func(context.Context, any) (any, error) { called = true; return "ok", nil }

	resp, err := unaryRateLimit(limiter)(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: attachmentMethod}, handler)
	if err != nil {
		t.Fatalf("an exempt domain must not be rate limited by the shared budget: %v", err)
	}
	if !called || resp != "ok" {
		t.Fatalf("the exempt call must reach the handler, got %v", resp)
	}
	if limiter.calls != 0 {
		t.Fatalf("the shared limiter must not be consulted for an exempt domain, got %d calls", limiter.calls)
	}
}

// The domain next to it keeps the shared budget: nothing else changes.
func TestTheSharedRateBudgetStillAppliesToTheOtherDomains(t *testing.T) {
	resetSelfBudgeted(t)
	ExcludeFromSharedBudget(attachmentPrefix)

	limiter := &denyingLimiter{}
	called := false
	handler := func(context.Context, any) (any, error) { called = true; return "ok", nil }

	_, err := unaryRateLimit(limiter)(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: keyMethod}, handler)
	if err == nil {
		t.Fatal("the shared limiter must still refuse a domain that has no budget of its own")
	}
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("want ResourceExhausted, got %v", status.Code(err))
	}
	if called {
		t.Fatal("a refused call must not reach the handler")
	}
	if limiter.calls != 1 {
		t.Fatalf("the shared limiter must be consulted exactly once, got %d", limiter.calls)
	}
}

// An exempt domain must neither be blocked by an open shared breaker nor mark
// it: a failing attachment must not be able to open the key service's breaker.
func TestAnExemptDomainNeitherTripsNorIsBlockedByTheSharedBreaker(t *testing.T) {
	resetSelfBudgeted(t)
	ExcludeFromSharedBudget(attachmentPrefix)

	breaker := &openBreaker{}
	called := false
	handler := func(context.Context, any) (any, error) {
		called = true
		return nil, status.Error(codes.Unavailable, "the object storage is down")
	}

	_, err := unaryCircuitBreaker(breaker)(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: attachmentMethod}, handler)
	if err == nil {
		t.Fatal("the handler error must still reach the caller")
	}
	if !called {
		t.Fatal("an exempt domain must reach its handler even while the shared breaker is open")
	}
	if breaker.allowed != 0 || breaker.success != 0 || breaker.failed != 0 {
		t.Fatalf("the shared breaker must not be consulted or marked for an exempt domain: %+v", breaker)
	}
}

// A malformed declaration must never exempt anything by accident.
func TestAMalformedExemptionIsIgnored(t *testing.T) {
	resetSelfBudgeted(t)
	ExcludeFromSharedBudget("", "openim.attachment.AttachmentService/", "   ")

	limiter := &denyingLimiter{}
	called := false
	handler := func(context.Context, any) (any, error) { called = true; return "ok", nil }

	if _, err := unaryRateLimit(limiter)(context.Background(), nil,
		&grpc.UnaryServerInfo{FullMethod: attachmentMethod}, handler); err == nil {
		t.Fatal("a prefix without a leading slash must not exempt anything")
	}
	if called {
		t.Fatal("a refused call must not reach the handler")
	}
}

// The stream interceptors must follow the same rule as the unary ones.
func TestTheStreamInterceptorsHonourTheExemption(t *testing.T) {
	resetSelfBudgeted(t)
	ExcludeFromSharedBudget(attachmentPrefix)

	limiter := &denyingLimiter{}
	breaker := &openBreaker{}
	called := 0
	handler := func(any, grpc.ServerStream) error { called++; return nil }
	stream := fakeServerStream{ctx: context.Background()}

	if err := streamRateLimit(limiter)(nil, stream,
		&grpc.StreamServerInfo{FullMethod: attachmentMethod}, handler); err != nil {
		t.Fatalf("an exempt stream must not spend the shared rate budget: %v", err)
	}
	if err := streamCircuitBreaker(breaker)(nil, stream,
		&grpc.StreamServerInfo{FullMethod: attachmentMethod}, handler); err != nil {
		t.Fatalf("an exempt stream must not be blocked by the shared breaker: %v", err)
	}
	if called != 2 {
		t.Fatalf("both exempt stream calls must reach the handler, got %d", called)
	}
	if limiter.calls != 0 || breaker.allowed != 0 {
		t.Fatalf("the shared budget must not be consulted: limiter=%d breaker=%d", limiter.calls, breaker.allowed)
	}
}
