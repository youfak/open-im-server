package inprocess

import (
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/tools/log"
)

func newLocalConn(target func() string) *localConn {
	return &localConn{
		methods: newMethodRegistry(),
		codec:   newProtoCodec(),
		target:  target,
	}
}

type localConn struct {
	methods *methodRegistry
	codec   messageCodec
	target  func() string
}

func (c *localConn) Target() string {
	if c.target == nil {
		return ""
	}
	return c.target()
}

// Invoke runs the registered handler for method. It keeps the upstream log
// points and levels but never logs the request or the response payload: those
// carry session tokens (ParseTokenReq and friends), message bodies and E2EE
// envelopes. Only the method, the payload types, their serialized sizes and a
// redacted error reach the log (DEC-81 B4, DEC-99 §二.4).
func (c *localConn) Invoke(ctx context.Context, method string, args any, reply any, _ ...grpc.CallOption) error {
	handler, err := c.methods.getUnaryHandler(ctx, method)
	if err != nil {
		return err
	}
	reqFields := logsafe.ProtoMessageFieldsAs("reqType", "reqBytes", args)
	log.ZInfo(ctx, "inprocess rpc server request", logsafe.Join([]any{"method", method}, reqFields)...)
	start := time.Now()
	resp, err := handler(ctx, args, nil)
	if err == nil {
		log.ZInfo(ctx, "inprocess rpc server response success", logsafe.Join(
			[]any{"method", method, "cost", time.Since(start)},
			reqFields,
			logsafe.ProtoMessageFieldsAs("respType", "respBytes", resp),
		)...)
	} else {
		log.ZError(ctx, "inprocess rpc server response error", logsafe.RedactedError(err), logsafe.Join(
			[]any{"method", method, "cost", time.Since(start)},
			reqFields,
		)...)
	}
	if err != nil {
		return err
	}
	tmp, err := c.codec.Marshal(resp)
	if err != nil {
		return err
	}
	return c.codec.Unmarshal(tmp, reply)
}

func (c *localConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, status.Errorf(codes.Unimplemented, "method stream not implemented")
}
