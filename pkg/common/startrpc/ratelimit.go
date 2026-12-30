package startrpc

import (
	"context"
	"time"

	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/stability/ratelimit"
	"github.com/openimsdk/tools/stability/ratelimit/bbr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type RateLimiter struct {
	Enable       bool
	Window       time.Duration
	Bucket       int
	CPUThreshold int64
}

func NewRateLimiter(config *RateLimiter) ratelimit.Limiter {
	if !config.Enable {
		return nil
	}

	return bbr.NewBBRLimiter(
		bbr.WithWindow(config.Window),
		bbr.WithBucket(config.Bucket),
		bbr.WithCPUThreshold(config.CPUThreshold),
	)
}

// unaryRateLimit is the interceptor UnaryRateLimitInterceptor installs.
func unaryRateLimit(limiter ratelimit.Limiter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		if limiter == nil {
			return handler(ctx, req)
		}
		// A domain that enforces its own budget must not spend the budget of
		// the domains it shares this process with.
		if sharedBudgetExempt(info.FullMethod) {
			return handler(ctx, req)
		}
		done, err := limiter.Allow()
		if err != nil {
			log.ZWarn(ctx, "rpc rate limited", err, "method", info.FullMethod)
			return nil, status.Errorf(codes.ResourceExhausted, "rpc request rate limit exceeded: %v, please try again later", err)
		}

		defer done(ratelimit.DoneInfo{})
		return handler(ctx, req)
	}
}

func UnaryRateLimitInterceptor(limiter ratelimit.Limiter) grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(unaryRateLimit(limiter))
}

// streamRateLimit is the interceptor StreamRateLimitInterceptor installs.
func streamRateLimit(limiter ratelimit.Limiter) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if limiter == nil {
			return handler(srv, ss)
		}
		// A domain that enforces its own budget must not spend the budget of
		// the domains it shares this process with.
		if sharedBudgetExempt(info.FullMethod) {
			return handler(srv, ss)
		}
		done, err := limiter.Allow()
		if err != nil {
			log.ZWarn(ss.Context(), "rpc rate limited", err, "method", info.FullMethod)
			return status.Errorf(codes.ResourceExhausted, "rpc request rate limit exceeded: %v, please try again later", err)
		}
		defer done(ratelimit.DoneInfo{})

		return handler(srv, ss)
	}
}

func StreamRateLimitInterceptor(limiter ratelimit.Limiter) grpc.ServerOption {
	return grpc.ChainStreamInterceptor(streamRateLimit(limiter))
}
