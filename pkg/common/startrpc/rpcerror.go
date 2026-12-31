package startrpc

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/protocol/errinfo"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mw/specialerror"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ClientErrorConvert returns a dial option with the same error conversion
// semantics as the upstream grpccli.GrpcClientErrorConvert: it restores the
// errs.CodeError and the errinfo.ErrorInfo detail carried by a gRPC status so
// that apiresp.ParseError yields the same code, message and detail. Only the
// log line of the branch whose error is neither an errs.CodeError nor a
// GRPCStatus error is changed: the request object is never logged because it
// can carry session tokens (ParseTokenReq, KickTokensReq,
// InvalidateTokenReq), message bodies and end-to-end encrypted envelopes.
// Only the method, the request type and its serialized size are logged, and
// the error text is redacted.
func ClientErrorConvert() grpc.DialOption {
	return grpc.WithChainUnaryInterceptor(clientErrorConvertInterceptor())
}

func clientErrorConvertInterceptor() grpc.UnaryClientInterceptor {
	type grpcError interface {
		error
		GRPCStatus() *status.Status
	}
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoker(ctx, method, req, reply, cc, opts...)
		if err == nil {
			return nil
		}
		var codeErr errs.CodeError
		if errors.As(err, &codeErr) {
			return err
		}
		var grpcErr grpcError
		if !errors.As(err, &grpcErr) {
			log.ZError(ctx, "rpc client response failed not GRPCStatus", logsafe.RedactedError(err), logsafe.Join([]any{"method", method}, logsafe.ProtoMessageFieldsAs("reqType", "reqBytes", req))...)
			return errs.ErrInternalServer.WrapMsg(err.Error())
		}
		sta := grpcErr.GRPCStatus()
		if sta.Code() == codes.Unavailable {
			target := cc.Target()
			if index := strings.LastIndex(target, "/"); index >= 0 {
				target = target[index+1:]
			}
			msg := fmt.Sprintf("grpc service %s down, grpc message %s", target, sta.Message())
			return errs.NewCodeError(errs.ServerInternalError, msg).Wrap()
		}
		if sta.Code() < 100 {
			return errs.ErrInternalServer.WrapMsg(err.Error())
		}
		if details := sta.Details(); len(details) > 0 {
			if errInfo, ok := details[0].(*errinfo.ErrorInfo); ok {
				detail := strings.Join(errInfo.Warp, "->") + errInfo.Cause
				return errs.NewCodeError(int(sta.Code()), sta.Message()).WithDetail(detail).Wrap()
			}
		}
		return errs.NewCodeError(int(sta.Code()), sta.Message()).Wrap()
	}
}

// ServerErrorConvert returns a server option with the same error conversion
// semantics as the upstream grpcsrv.GrpcServerErrorConvert: a handler error
// that already exposes a gRPC status is returned unchanged, any other error is
// converted into a gRPC status carrying the errs.CodeError code, message and
// (when non-empty) the errinfo.ErrorInfo detail. The returned response and
// error are unchanged. Only the log line of the WithDetails failure branch is
// changed: it logs the error code and the detail presence and length instead
// of the whole CodeError, whose detail can embed credentials (the tokenverify
// wrapper appends the raw token to the detail).
func ServerErrorConvert() grpc.ServerOption {
	return grpc.ChainUnaryInterceptor(serverErrorConvertInterceptor())
}

func serverErrorConvertInterceptor() grpc.UnaryServerInterceptor {
	type grpcError interface {
		error
		GRPCStatus() *status.Status
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		resp, err = handler(ctx, req)
		if err == nil {
			return
		}
		var grpcErr grpcError
		if errors.As(err, &grpcErr) {
			return
		}
		err = codeErrorToGrpcError(ctx, getCodeError(err))
		return
	}
}

func getCodeError(err error) errs.CodeError {
	if codeErr := specialerror.ErrCode(err); codeErr != nil {
		return codeErr
	}
	return errs.ErrInternalServer.WithDetail(errs.Unwrap(err).Error())
}

func codeErrorToGrpcError(ctx context.Context, codeErr errs.CodeError) error {
	grpcStatus := status.New(codes.Code(codeErr.Code()), codeErr.Msg())
	if detail := codeErr.Detail(); detail != "" {
		errInfo := &errinfo.ErrorInfo{Cause: detail}
		details, err := grpcStatus.WithDetails(errInfo)
		if err == nil {
			return details.Err()
		}
		log.ZError(ctx, "rpc server response WithDetails failed", logsafe.RedactedError(err),
			"code", codeErr.Code(),
			"detailPresent", codeErr.Detail() != "",
			"detailBytes", len(codeErr.Detail()),
			"msgBytes", len(codeErr.Msg()))
	}
	return grpcStatus.Err()
}
