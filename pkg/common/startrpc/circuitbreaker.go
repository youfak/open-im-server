package startrpc

import (
	"context"
	"time"

	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/stability/circuitbreaker"
	"github.com/openimsdk/tools/stability/circuitbreaker/sre"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type CircuitBreaker struct {
	Enable  bool          `yaml:"enable"`
	Success float64       `yaml:"success"` // success rate threshold (0.0-1.0)
	Request int64         `yaml:"request"` // request threshold
	Bucket  int           `yaml:"bucket"`  // number of buckets
	Window  time.Duration `yaml:"window"`  // time window for statistics
}

func NewCircuitBreaker(config *CircuitBreaker) circuitbreaker.CircuitBreaker {
	if !config.Enable {
		return nil
	}

	return sre.NewSREBraker(
		sre.WithWindow(config.Window),
		sre.WithBucket(config.Bucket),
		sre.WithSuccess(config.Success),
		sre.WithRequest(config.Request),
	)
}

// unaryCircuitBreaker is the interceptor UnaryCircuitBreakerInterceptor
// installs.
func unaryCircuitBreaker(breaker circuitbreaker.CircuitBreaker) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		if breaker == nil {
			return handler(ctx, req)
		}
		// A domain that enforces its own budget must neither trip the breaker
		// of the domains it shares this process with, nor be tripped by them.
		if sharedBudgetExempt(info.FullMethod) {
			return handler(ctx, req)
		}
		if err := breaker.Allow(); err != nil {
			log.ZWarn(ctx, "rpc circuit breaker open", err, "method", info.FullMethod)
			return nil, status.Error(codes.Unavailable, "service unavailable due to circuit breaker")
		}

		resp, err = handler(ctx, req)

		if err != nil {
			if st, ok := status.FromError(err); ok {
				switch st.Code() {
				case codes.OK:
					breaker.MarkSuccess()
				case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.PermissionDenied:
					breaker.MarkSuccess()
				default:
					breaker.MarkFailed()
				}
			} else {
				breaker.MarkFailed()
			}
		} else {
			breaker.MarkSuccess()
		}

		return resp, err

	}
}

func UnaryCircuitBreakerInterceptor(breaker circuitbreaker.CircuitBreaker) grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(unaryCircuitBreaker(breaker))
}

// streamCircuitBreaker is the interceptor StreamCircuitBreakerInterceptor
// installs.
func streamCircuitBreaker(breaker circuitbreaker.CircuitBreaker) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if breaker == nil {
			return handler(srv, ss)
		}
		// A domain that enforces its own budget must neither trip the breaker
		// of the domains it shares this process with, nor be tripped by them.
		if sharedBudgetExempt(info.FullMethod) {
			return handler(srv, ss)
		}
		if err := breaker.Allow(); err != nil {
			log.ZWarn(ss.Context(), "rpc circuit breaker open", err, "method", info.FullMethod)
			return status.Error(codes.Unavailable, "service unavailable due to circuit breaker")
		}

		err := handler(srv, ss)

		if err != nil {
			if st, ok := status.FromError(err); ok {
				switch st.Code() {
				case codes.OK:
					breaker.MarkSuccess()
				case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.PermissionDenied:
					breaker.MarkSuccess()
				default:
					breaker.MarkFailed()
				}
			} else {
				breaker.MarkFailed()
			}
		} else {
			breaker.MarkSuccess()
		}

		return err
	}
}

func StreamCircuitBreakerInterceptor(breaker circuitbreaker.CircuitBreaker) grpc.ServerOption {
	return grpc.ChainStreamInterceptor(streamCircuitBreaker(breaker))
}
