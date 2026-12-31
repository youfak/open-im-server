package startrpc

import (
	"context"
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
)

// ClientLogger returns a dial option that logs unary client calls with the
// same log points, levels and message strings as the upstream
// grpccli.GrpcClientLogger, but never logs the request or the response
// payload: those payloads carry session tokens (ParseTokenReq),
// MultiTerminalLoginCheckReq / KickTokensReq / InvalidateTokenReq token
// fields, message bodies and end-to-end encrypted envelopes. Only the method,
// the payload types and their serialized sizes are logged, and the error text
// is redacted before it is logged.
func ClientLogger() grpc.DialOption {
	return grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		reqFields := logsafe.ProtoMessageFieldsAs("reqType", "reqBytes", req)
		log.ZInfo(ctx, "rpc client request", logsafe.Join([]any{"method", method}, reqFields)...)
		start := time.Now()
		err := invoker(ctx, method, req, reply, cc, opts...)
		if err == nil {
			log.ZInfo(ctx, "rpc client response success", logsafe.Join([]any{"method", method, "cost", time.Since(start)}, reqFields, logsafe.ProtoMessageFieldsAs("respType", "respBytes", reply))...)
		} else {
			log.ZError(ctx, "rpc client response error", logsafe.RedactedError(err), logsafe.Join([]any{"method", method, "cost", time.Since(start)}, reqFields)...)
		}
		return err
	})
}

// ServerLogger returns a server option that logs unary server calls with the
// same log points, levels and message strings as the upstream
// grpcsrv.GrpcServerLogger, but never logs the request or the response
// payload and redacts the error text. The handler result is returned
// unchanged.
func ServerLogger() grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		reqFields := logsafe.ProtoMessageFieldsAs("reqType", "reqBytes", req)
		log.ZInfo(ctx, "rpc server request", logsafe.Join([]any{"method", info.FullMethod}, reqFields)...)
		start := time.Now()
		resp, err = handler(ctx, req)
		if err == nil {
			log.ZInfo(ctx, "rpc server response success", logsafe.Join([]any{"method", info.FullMethod, "cost", time.Since(start)}, reqFields, logsafe.ProtoMessageFieldsAs("respType", "respBytes", resp))...)
		} else {
			log.ZError(ctx, "rpc server response error", logsafe.RedactedError(err), logsafe.Join([]any{"method", info.FullMethod, "cost", time.Since(start)}, reqFields)...)
		}
		return
	})
}
