package startrpc

import (
	"context"

	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
)

// ServerPanicCapture returns a server option with the same panic recovery
// semantics as the upstream grpcsrv.GrpcServerPanicCapture: a panic in a unary
// handler becomes errs.ErrPanic(r). Unlike the upstream interceptor it never
// logs the request payload; it logs the method, the request type and size and a
// redacted panic error (DEC-81 B4, DEC-99 §二.4).
func ServerPanicCapture() grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		hasPanic := true
		defer func() {
			if !hasPanic {
				return
			}
			if r := recover(); r != nil {
				err = errs.ErrPanic(r)
				log.ZPanic(ctx, "rpc server panic", logsafe.RedactedError(err),
					logsafe.Join([]any{"method", info.FullMethod}, logsafe.ProtoMessageFieldsAs("reqType", "reqBytes", req))...)
			}
		}()
		resp, err = handler(ctx, req)
		hasPanic = false
		return
	})
}
