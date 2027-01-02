package startrpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/protocol/auth"
	"github.com/openimsdk/protocol/errinfo"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/apiresp"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const (
	rpcerrorLoggerPrefix   = "rpcerrortest"
	rpcerrorLogDirEnv      = "OPENIM_RPCERROR_TEST_LOG_DIR"
	rpcerrorMethod         = "/openim.rpcerrortest.LogTest/Call"
	rpcerrorParityService  = "openim.rpcerrortest.Parity"
	rpcerrorParityMethod   = "/openim.rpcerrortest.Parity/Call"
	rpcerrorClientReqToken = "SENTINEL-TOKEN-CLIENT-REQUEST-9f3a"
	rpcerrorClientErrToken = "SENTINEL-TOKEN-CLIENT-ERROR-5b27"
	rpcerrorServerDetail   = "SENTINEL-TOKEN-SERVER-DETAIL-7c1e"
)

type rpcerrorEchoService interface{}

type rpcerrorRecord struct {
	fields map[string]any
	raw    string
}

func rpcerrorInitLogger(t *testing.T, dir string) {
	t.Helper()
	if err := log.InitLoggerFromConfig(rpcerrorLoggerPrefix, rpcerrorLoggerPrefix, "", "", log.LevelDebug, false, true, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("init logger in %s: %v", dir, err)
	}
}

// rpcerrorInitTempLogger redirects the process logger into a directory under
// the system temp dir. The directory is intentionally not removed: on Windows
// the logger keeps its log file open for the lifetime of the process.
func rpcerrorInitTempLogger(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "openim-rpcerror-")
	if err != nil {
		t.Fatalf("create temp log dir: %v", err)
	}
	rpcerrorInitLogger(t, dir)
	return dir
}

func rpcerrorReadRecords(t *testing.T, dir string) []rpcerrorRecord {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, rpcerrorLoggerPrefix+".*"))
	if err != nil {
		t.Fatalf("glob log files: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no log file was written into %s", dir)
	}
	var records []rpcerrorRecord
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read log file %s: %v", name, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			fields := map[string]any{}
			if err := json.Unmarshal([]byte(line), &fields); err != nil {
				t.Fatalf("log line is not a JSON record: %v (%q)", err, line)
			}
			records = append(records, rpcerrorRecord{fields: fields, raw: line})
		}
	}
	return records
}

func rpcerrorTestClientConn(t *testing.T, target string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// rpcerrorDriveClientNonGRPCStatus drives the branch of ClientErrorConvert
// whose invoker returns an error that is neither an errs.CodeError nor a
// GRPCStatus error. A plain struct carrying a token-shaped sentinel is sent as
// the request so the test can tell whether the request object reaches the log.
func rpcerrorDriveClientNonGRPCStatus(t *testing.T, dir string) {
	t.Helper()
	rpcerrorInitLogger(t, dir)

	failNext := grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return errors.New("plain client failure token=" + rpcerrorClientErrToken)
	})
	conn, err := grpc.NewClient("passthrough:///rpcerror-target",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		ClientErrorConvert(),
		failNext,
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.Invoke(ctx, rpcerrorMethod, &auth.ParseTokenReq{Token: rpcerrorClientReqToken}, &auth.ParseTokenReq{}); err == nil {
		t.Fatal("invoke must return the converted error")
	}
	log.Flush()
}

// rpcerrorDriveServerWithDetailsFailure drives the WithDetails failure branch
// of ServerErrorConvert: a CodeError with code OK (0) and a non-empty detail
// makes status.WithDetails fail, which is the only reachable failure cause.
func rpcerrorDriveServerWithDetailsFailure(t *testing.T, dir string) {
	t.Helper()
	rpcerrorInitLogger(t, dir)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(ServerErrorConvert())
	desc := &grpc.ServiceDesc{
		ServiceName: rpcerrorParityService,
		HandlerType: (*rpcerrorEchoService)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Call",
			Handler: func(server any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(auth.ParseTokenReq)
				if err := dec(in); err != nil {
					return nil, err
				}
				handler := func(ctx context.Context, req any) (any, error) {
					return &auth.ParseTokenReq{}, errs.NewCodeError(0, "rpcerror-code-zero").WithDetail(rpcerrorServerDetail)
				}
				if interceptor == nil {
					return handler(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: server, FullMethod: rpcerrorParityMethod}
				return interceptor(ctx, in, info, handler)
			},
		}},
	}
	srv.RegisterService(desc, struct{}{})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("passthrough:///"+lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.Invoke(ctx, rpcerrorParityMethod, &auth.ParseTokenReq{Token: "server-drive"}, &auth.ParseTokenReq{}); err != nil {
		t.Fatalf("code OK status must succeed, got %v", err)
	}
	_ = conn.Close()
	srv.Stop()
	log.Flush()
}

// KI-218: the non-GRPCStatus branch of ClientErrorConvert must log the method
// and the request type and serialized size only; it must never log the
// request object, whose fields carry session tokens, message bodies or
// encrypted envelopes, and it must redact credential-shaped error text.
func TestClientErrorConvertDoesNotLogRequestObject(t *testing.T) {
	if dir := os.Getenv(rpcerrorLogDirEnv); dir != "" {
		rpcerrorDriveClientNonGRPCStatus(t, dir)
		return
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestClientErrorConvertDoesNotLogRequestObject$")
	child.Env = append(os.Environ(), rpcerrorLogDirEnv+"="+dir)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child process driving the client branch failed: %v\n%s", err, out)
	}

	records := rpcerrorReadRecords(t, dir)
	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "method": {}, "reqType": {}, "reqBytes": {}, "error": {},
	}

	found := false
	for _, rec := range records {
		msg, _ := rec.fields["msg"].(string)
		msg = strings.TrimSpace(msg)
		if msg != "rpc client response failed not GRPCStatus" {
			continue
		}
		found = true

		for key := range rec.fields {
			if _, ok := allowedKeys[key]; !ok {
				t.Fatalf("log record %q carries the unexpected field %q: %s", msg, key, rec.raw)
			}
		}
		if _, ok := rec.fields["req"]; ok {
			t.Fatalf("log record %q logs the complete request object: %s", msg, rec.raw)
		}
		if got := rec.fields["method"]; got != rpcerrorMethod {
			t.Fatalf("log record %q method = %v, want %v", msg, got, rpcerrorMethod)
		}
		if got := rec.fields["reqType"]; got != "*auth.ParseTokenReq" {
			t.Fatalf("log record %q reqType = %v, want *auth.ParseTokenReq", msg, got)
		}
		size, ok := rec.fields["reqBytes"].(float64)
		if !ok || size <= 0 {
			t.Fatalf("log record %q reqBytes = %v, want the serialized request size", msg, rec.fields["reqBytes"])
		}
		for _, sentinel := range []string{rpcerrorClientReqToken, rpcerrorClientErrToken} {
			if strings.Contains(rec.raw, sentinel) {
				t.Fatalf("log record %q leaks %q: %s", msg, sentinel, rec.raw)
			}
			if encoded := base64.StdEncoding.EncodeToString([]byte(sentinel)); strings.Contains(rec.raw, encoded) {
				t.Fatalf("log record %q leaks the Base64 form of %q: %s", msg, sentinel, rec.raw)
			}
		}
		errText, _ := rec.fields["error"].(string)
		if errText == "" {
			t.Fatalf("log record %q lost the error text: %s", msg, rec.raw)
		}
		if !strings.Contains(errText, "[REDACTED]") {
			t.Fatalf("log record %q did not redact the error text: %q", msg, errText)
		}
	}
	if !found {
		t.Fatalf("no %q log record was written into %s", "rpc client response failed not GRPCStatus", dir)
	}
}

// KI-219: the WithDetails failure branch of ServerErrorConvert must log the
// error code and the detail presence and length only; it must never log the
// CodeError itself, whose detail can embed a credential or a raw token.
func TestServerErrorConvertDoesNotLogCodeErrorDetail(t *testing.T) {
	if dir := os.Getenv(rpcerrorLogDirEnv); dir != "" {
		rpcerrorDriveServerWithDetailsFailure(t, dir)
		return
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestServerErrorConvertDoesNotLogCodeErrorDetail$")
	child.Env = append(os.Environ(), rpcerrorLogDirEnv+"="+dir)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child process driving the server branch failed: %v\n%s", err, out)
	}

	records := rpcerrorReadRecords(t, dir)
	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "error": {}, "code": {}, "detailPresent": {}, "detailBytes": {}, "msgBytes": {},
	}

	found := false
	for _, rec := range records {
		msg, _ := rec.fields["msg"].(string)
		msg = strings.TrimSpace(msg)
		if msg != "rpc server response WithDetails failed" {
			continue
		}
		found = true

		for key := range rec.fields {
			if _, ok := allowedKeys[key]; !ok {
				t.Fatalf("log record %q carries the unexpected field %q: %s", msg, key, rec.raw)
			}
		}
		if _, ok := rec.fields["codeErr"]; ok {
			t.Fatalf("log record %q logs the whole CodeError: %s", msg, rec.raw)
		}
		if strings.Contains(rec.raw, rpcerrorServerDetail) {
			t.Fatalf("log record %q leaks the CodeError detail: %s", msg, rec.raw)
		}
		if encoded := base64.StdEncoding.EncodeToString([]byte(rpcerrorServerDetail)); strings.Contains(rec.raw, encoded) {
			t.Fatalf("log record %q leaks the Base64 form of the CodeError detail: %s", msg, rec.raw)
		}
		if code, ok := rec.fields["code"].(float64); !ok || code != 0 {
			t.Fatalf("log record %q code = %v, want 0", msg, rec.fields["code"])
		}
		if present, ok := rec.fields["detailPresent"].(bool); !ok || !present {
			t.Fatalf("log record %q detailPresent = %v, want true", msg, rec.fields["detailPresent"])
		}
		if size, ok := rec.fields["detailBytes"].(float64); !ok || int(size) != len(rpcerrorServerDetail) {
			t.Fatalf("log record %q detailBytes = %v, want %d", msg, rec.fields["detailBytes"], len(rpcerrorServerDetail))
		}
		if size, ok := rec.fields["msgBytes"].(float64); !ok || size <= 0 {
			t.Fatalf("log record %q msgBytes = %v, want the message length", msg, rec.fields["msgBytes"])
		}
		errText, _ := rec.fields["error"].(string)
		if errText == "" {
			t.Fatalf("log record %q lost the WithDetails error text: %s", msg, rec.raw)
		}
	}
	if !found {
		t.Fatalf("no %q log record was written into %s", "rpc server response WithDetails failed", dir)
	}
}

func rpcerrorParseErrorTriplet(err error) (int, string, string) {
	resp := apiresp.ParseError(err)
	return resp.ErrCode, resp.ErrMsg, resp.ErrDlt
}

// TestClientErrorConvertSemantics pins all six client-side semantics of the
// upstream grpccli.GrpcClientErrorConvert: unavailable, low code, high code,
// errinfo detail, CodeError passthrough and invoker result preservation.
func TestClientErrorConvertSemantics(t *testing.T) {
	rpcerrorInitTempLogger(t)
	intercept := clientErrorConvertInterceptor()
	cc := rpcerrorTestClientConn(t, "passthrough:///svc-name")

	run := func(invokerErr error) error {
		t.Helper()
		return intercept(context.Background(), rpcerrorMethod, &auth.ParseTokenReq{Token: "req"}, &auth.ParseTokenReq{}, cc,
			func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, opts ...grpc.CallOption) error {
				return invokerErr
			})
	}

	t.Run("success_returns_nil_and_forwards_arguments", func(t *testing.T) {
		req := &auth.ParseTokenReq{Token: "req"}
		reply := &auth.ParseTokenReq{}
		var gotMethod string
		var gotReq, gotReply any
		err := intercept(context.Background(), rpcerrorMethod, req, reply, cc,
			func(ctx context.Context, method string, reqArg, replyArg any, cc *grpc.ClientConn, opts ...grpc.CallOption) error {
				gotMethod, gotReq, gotReply = method, reqArg, replyArg
				return nil
			})
		if err != nil {
			t.Fatalf("success returned %v, want nil", err)
		}
		if gotMethod != rpcerrorMethod || gotReq != req || gotReply != reply {
			t.Fatalf("invoker arguments changed: method=%q req=%p reply=%p", gotMethod, gotReq, gotReply)
		}
	})

	t.Run("code_error_returned_unchanged", func(t *testing.T) {
		codeErr := errs.ErrTokenInvalid.WithDetail("detail").Wrap()
		got := run(codeErr)
		if got != codeErr {
			t.Fatalf("CodeError was replaced: got %v, want the invoker error", got)
		}
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 1502 || msg != "TokenInvalidError" || dlt != "detail" {
			t.Fatalf("ParseError = (%d, %q, %q), want (1502, %q, %q)", code, msg, dlt, "TokenInvalidError", "detail")
		}
		if !errs.ErrTokenInvalid.Is(got) {
			t.Fatal("errs.ErrTokenInvalid.Is did not match the returned error")
		}
	})

	t.Run("not_code_error_nor_grpc_status", func(t *testing.T) {
		got := run(errors.New("plain failure"))
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 500 || msg != "ServerInternalError" || dlt != "plain failure" {
			t.Fatalf("ParseError = (%d, %q, %q), want (500, %q, %q)", code, msg, dlt, "ServerInternalError", "plain failure")
		}
		if !errs.ErrInternalServer.Is(got) {
			t.Fatal("errs.ErrInternalServer.Is did not match the returned error")
		}
	})

	t.Run("unavailable_returns_500_with_fixed_message", func(t *testing.T) {
		got := run(status.Error(codes.Unavailable, "down message"))
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		wantMsg := "grpc service svc-name down, grpc message down message"
		if code != 500 || msg != wantMsg || dlt != "" {
			t.Fatalf("ParseError = (%d, %q, %q), want (500, %q, %q)", code, msg, dlt, wantMsg, "")
		}
	})

	t.Run("low_status_code_returns_500_with_error_detail", func(t *testing.T) {
		got := run(status.Error(codes.Unknown, "unknown desc"))
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		wantDlt := "rpc error: code = Unknown desc = unknown desc"
		if code != 500 || msg != "ServerInternalError" || dlt != wantDlt {
			t.Fatalf("ParseError = (%d, %q, %q), want (500, %q, %q)", code, msg, dlt, "ServerInternalError", wantDlt)
		}
		if !errs.ErrInternalServer.Is(got) {
			t.Fatal("errs.ErrInternalServer.Is did not match the returned error")
		}
	})

	t.Run("high_status_code_without_detail", func(t *testing.T) {
		got := run(status.Error(codes.Code(1203), "biz failure"))
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 1203 || msg != "biz failure" || dlt != "" {
			t.Fatalf("ParseError = (%d, %q, %q), want (1203, %q, %q)", code, msg, dlt, "biz failure", "")
		}
	})

	t.Run("high_status_code_with_errorinfo_detail", func(t *testing.T) {
		st, err := status.New(codes.Code(1506), "TokenKicked").WithDetails(&errinfo.ErrorInfo{Warp: []string{"w1", "w2"}, Cause: "cause"})
		if err != nil {
			t.Fatalf("build status with detail: %v", err)
		}
		got := run(st.Err())
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 1506 || msg != "TokenKicked" || dlt != "w1->w2cause" {
			t.Fatalf("ParseError = (%d, %q, %q), want (1506, %q, %q)", code, msg, dlt, "TokenKicked", "w1->w2cause")
		}
	})

	t.Run("high_status_code_with_errorinfo_cause_only", func(t *testing.T) {
		st, err := status.New(codes.Code(1507), "TokenNotExist").WithDetails(&errinfo.ErrorInfo{Cause: "only cause"})
		if err != nil {
			t.Fatalf("build status with detail: %v", err)
		}
		got := run(st.Err())
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 1507 || msg != "TokenNotExist" || dlt != "only cause" {
			t.Fatalf("ParseError = (%d, %q, %q), want (1507, %q, %q)", code, msg, dlt, "TokenNotExist", "only cause")
		}
	})

	t.Run("high_status_code_with_other_detail_type", func(t *testing.T) {
		st, err := status.New(codes.Code(1204), "other detail").WithDetails(&sdkws.MsgData{ClientMsgID: "detail"})
		if err != nil {
			t.Fatalf("build status with detail: %v", err)
		}
		got := run(st.Err())
		code, msg, dlt := rpcerrorParseErrorTriplet(got)
		if code != 1204 || msg != "other detail" || dlt != "" {
			t.Fatalf("ParseError = (%d, %q, %q), want (1204, %q, %q)", code, msg, dlt, "other detail", "")
		}
	})
}

// TestServerErrorConvertSemantics pins all four server-side semantics of the
// upstream grpcsrv.GrpcServerErrorConvert: nil error, GRPCStatus passthrough,
// CodeError conversion with and without detail, and the WithDetails failure
// return value.
func TestServerErrorConvertSemantics(t *testing.T) {
	rpcerrorInitTempLogger(t)
	intercept := serverErrorConvertInterceptor()
	info := &grpc.UnaryServerInfo{FullMethod: rpcerrorMethod}

	call := func(resp any, handlerErr error) (any, error) {
		t.Helper()
		return intercept(context.Background(), &auth.ParseTokenReq{}, info,
			func(ctx context.Context, req any) (any, error) {
				return resp, handlerErr
			})
	}

	t.Run("nil_error_returns_handler_response", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, nil)
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		if gotErr != nil {
			t.Fatalf("error = %v, want nil", gotErr)
		}
	})

	t.Run("grpc_status_error_returned_unchanged", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		handlerErr := status.Error(codes.Code(1001), "passthrough")
		gotResp, gotErr := call(resp, handlerErr)
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		if gotErr != handlerErr {
			t.Fatalf("GRPCStatus error was replaced: got %v, want the handler error", gotErr)
		}
	})

	t.Run("wrapped_grpc_status_error_returned_unchanged", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		handlerErr := fmt.Errorf("outer: %w", status.Error(codes.Code(1001), "wrapped status"))
		gotResp, gotErr := call(resp, handlerErr)
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		if gotErr != handlerErr {
			t.Fatalf("wrapped GRPCStatus error was replaced: got %v, want the handler error", gotErr)
		}
	})

	t.Run("plain_error_converted_with_detail", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, errors.New("plain handler failure"))
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		sta := status.Convert(gotErr)
		if sta.Code() != codes.Code(500) || sta.Message() != "ServerInternalError" {
			t.Fatalf("status = (%v, %q), want (500, %q)", sta.Code(), sta.Message(), "ServerInternalError")
		}
		details := sta.Details()
		if len(details) != 1 {
			t.Fatalf("status details = %d, want 1", len(details))
		}
		errInfo, ok := details[0].(*errinfo.ErrorInfo)
		if !ok || errInfo.Cause != "plain handler failure" || len(errInfo.Warp) != 0 {
			t.Fatalf("status detail = %#v, want ErrorInfo{Cause: %q}", details[0], "plain handler failure")
		}
	})

	t.Run("wrapped_plain_error_uses_unwrapped_cause", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, fmt.Errorf("outer: %w", errors.New("inner")))
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		sta := status.Convert(gotErr)
		if sta.Code() != codes.Code(500) || sta.Message() != "ServerInternalError" {
			t.Fatalf("status = (%v, %q), want (500, %q)", sta.Code(), sta.Message(), "ServerInternalError")
		}
		details := sta.Details()
		if len(details) != 1 {
			t.Fatalf("status details = %d, want 1", len(details))
		}
		errInfo, ok := details[0].(*errinfo.ErrorInfo)
		if !ok || errInfo.Cause != "inner" {
			t.Fatalf("status detail = %#v, want cause %q", details[0], "inner")
		}
	})

	t.Run("code_error_converted_with_detail", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, errs.ErrTokenInvalid.WithDetail("biz detail").Wrap())
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		sta := status.Convert(gotErr)
		if sta.Code() != codes.Code(1502) || sta.Message() != "TokenInvalidError" {
			t.Fatalf("status = (%v, %q), want (1502, %q)", sta.Code(), sta.Message(), "TokenInvalidError")
		}
		details := sta.Details()
		if len(details) != 1 {
			t.Fatalf("status details = %d, want 1", len(details))
		}
		errInfo, ok := details[0].(*errinfo.ErrorInfo)
		if !ok || errInfo.Cause != "biz detail" {
			t.Fatalf("status detail = %#v, want cause %q", details[0], "biz detail")
		}
	})

	t.Run("wrapped_code_error_converted_with_detail", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, fmt.Errorf("outer: %w", errs.ErrTokenInvalid.WithDetail("wrapped detail").Wrap()))
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		sta := status.Convert(gotErr)
		if sta.Code() != codes.Code(1502) || sta.Message() != "TokenInvalidError" {
			t.Fatalf("status = (%v, %q), want (1502, %q)", sta.Code(), sta.Message(), "TokenInvalidError")
		}
		details := sta.Details()
		if len(details) != 1 {
			t.Fatalf("status details = %d, want 1", len(details))
		}
		errInfo, ok := details[0].(*errinfo.ErrorInfo)
		if !ok || errInfo.Cause != "wrapped detail" {
			t.Fatalf("status detail = %#v, want cause %q", details[0], "wrapped detail")
		}
	})

	t.Run("code_error_without_detail_has_no_details", func(t *testing.T) {
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, errs.NewCodeError(1001, "no detail").Wrap())
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		sta := status.Convert(gotErr)
		if sta.Code() != codes.Code(1001) || sta.Message() != "no detail" {
			t.Fatalf("status = (%v, %q), want (1001, %q)", sta.Code(), sta.Message(), "no detail")
		}
		if details := sta.Details(); len(details) != 0 {
			t.Fatalf("status details = %d, want 0", len(details))
		}
	})

	t.Run("with_details_failure_returns_status_without_details", func(t *testing.T) {
		// status.WithDetails fails when the status code is OK; upstream
		// returns grpcStatus.Err() in that case, which is nil for code OK.
		resp := &auth.ParseTokenReq{Token: "resp"}
		gotResp, gotErr := call(resp, errs.NewCodeError(0, "zero-code").WithDetail(rpcerrorServerDetail))
		if gotResp != resp {
			t.Fatalf("response changed: got %p, want %p", gotResp, resp)
		}
		if gotErr != nil {
			t.Fatalf("error = %v, want nil (grpcStatus.Err() for code OK)", gotErr)
		}
	})
}

func rpcerrorStartParityServer(t *testing.T, handler func(context.Context, *sdkws.MsgData) (*sdkws.MsgData, error)) (string, func()) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer(ServerErrorConvert())
	desc := &grpc.ServiceDesc{
		ServiceName: rpcerrorParityService,
		HandlerType: (*rpcerrorEchoService)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Call",
			Handler: func(server any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(sdkws.MsgData)
				if err := dec(in); err != nil {
					return nil, err
				}
				if interceptor == nil {
					return handler(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: server, FullMethod: rpcerrorParityMethod}
				return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
					return handler(ctx, req.(*sdkws.MsgData))
				})
			},
		}},
	}
	srv.RegisterService(desc, struct{}{})
	go func() { _ = srv.Serve(lis) }()
	stop := func() {
		srv.Stop()
		_ = lis.Close()
	}
	return lis.Addr().String(), stop
}

// rpcerrorInjectClient returns a client whose chain injects injectedErr after
// ClientErrorConvert, so the exported option handles an arbitrary invoker
// error without a network round trip.
func rpcerrorInjectClient(t *testing.T, injectedErr error) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///rpcerror-inject",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		ClientErrorConvert(),
		grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
			return injectedErr
		}),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestRPCErrorConvertUpstreamParity drives the installed options end to end
// and pins the exact apiresp.ParseError result (errCode, errMsg, errDlt) for
// every client and server branch. The same test is run with the local
// implementation and with the upstream tools implementation injected through
// go test -overlay, so a passing run against both proves the values are
// identical.
func TestRPCErrorConvertUpstreamParity(t *testing.T) {
	rpcerrorInitTempLogger(t)

	addr, stop := rpcerrorStartParityServer(t, func(_ context.Context, req *sdkws.MsgData) (*sdkws.MsgData, error) {
		switch req.ClientMsgID {
		case "ok":
			return &sdkws.MsgData{ClientMsgID: "ok"}, nil
		case "code-error":
			return nil, errs.ErrTokenInvalid.WithDetail("biz detail").Wrap()
		case "plain-error":
			return nil, errors.New("plain handler failure")
		case "status-passthrough":
			st, err := status.New(codes.Code(1001), "biz status").WithDetails(&errinfo.ErrorInfo{Warp: []string{"w1", "w2"}, Cause: "c"})
			if err != nil {
				return nil, fmt.Errorf("build passthrough status: %w", err)
			}
			return nil, st.Err()
		case "status-no-detail":
			return nil, status.Error(codes.Code(1005), "no detail")
		case "status-unavailable":
			return nil, status.Error(codes.Unavailable, "server down")
		case "status-low-code":
			return nil, status.Error(codes.Unknown, "low desc")
		default:
			return nil, fmt.Errorf("unknown case %q", req.ClientMsgID)
		}
	})
	defer stop()

	conn, err := grpc.NewClient("passthrough:///"+addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		ClientErrorConvert(),
	)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	call := func(id string) error {
		return conn.Invoke(ctx, rpcerrorParityMethod, &sdkws.MsgData{ClientMsgID: id}, new(sdkws.MsgData))
	}

	cases := []struct {
		id       string
		wantNil  bool
		wantCode int
		wantMsg  string
		wantDlt  string
		wantErr  errs.CodeError
	}{
		{id: "ok", wantNil: true},
		{id: "code-error", wantCode: 1502, wantMsg: "TokenInvalidError", wantDlt: "biz detail", wantErr: errs.ErrTokenInvalid},
		{id: "plain-error", wantCode: 500, wantMsg: "ServerInternalError", wantDlt: "plain handler failure", wantErr: errs.ErrInternalServer},
		{id: "status-passthrough", wantCode: 1001, wantMsg: "biz status", wantDlt: "w1->w2c"},
		{id: "status-no-detail", wantCode: 1005, wantMsg: "no detail", wantDlt: ""},
		{id: "status-unavailable", wantCode: 500, wantMsg: "grpc service " + addr + " down, grpc message server down", wantDlt: ""},
		{id: "status-low-code", wantCode: 500, wantMsg: "ServerInternalError", wantDlt: "rpc error: code = Unknown desc = low desc", wantErr: errs.ErrInternalServer},
	}
	for _, tc := range cases {
		t.Run("server/"+tc.id, func(t *testing.T) {
			err := call(tc.id)
			if tc.wantNil {
				if err != nil {
					t.Fatalf("error = %v, want nil", err)
				}
				t.Logf("parity server/%s: errCode=0 errMsg=%q errDlt=%q", tc.id, "", "")
				return
			}
			if err == nil {
				t.Fatal("error = nil, want a converted error")
			}
			code, msg, dlt := rpcerrorParseErrorTriplet(err)
			if code != tc.wantCode || msg != tc.wantMsg || dlt != tc.wantDlt {
				t.Fatalf("ParseError = (%d, %q, %q), want (%d, %q, %q)", code, msg, dlt, tc.wantCode, tc.wantMsg, tc.wantDlt)
			}
			if tc.wantErr != nil && !tc.wantErr.Is(err) {
				t.Fatalf("%v.Is did not match the returned error", tc.wantErr)
			}
			logMsg := strings.ReplaceAll(msg, addr, "<addr>")
			t.Logf("parity server/%s: errCode=%d errMsg=%q errDlt=%q", tc.id, code, logMsg, dlt)
		})
	}

	injectedCodeErr := errs.ErrNoPermission.WithDetail("direct detail").Wrap()
	injected := []struct {
		id       string
		err      error
		wantCode int
		wantMsg  string
		wantDlt  string
		wantSame bool
		wantErr  errs.CodeError
	}{
		{id: "injected-plain", err: errors.New("plain client failure"), wantCode: 500, wantMsg: "ServerInternalError", wantDlt: "plain client failure", wantErr: errs.ErrInternalServer},
		{id: "injected-code-error", err: injectedCodeErr, wantCode: 1002, wantMsg: "NoPermissionError", wantDlt: "direct detail", wantSame: true, wantErr: errs.ErrNoPermission},
	}
	for _, tc := range injected {
		t.Run("client/"+tc.id, func(t *testing.T) {
			injectConn := rpcerrorInjectClient(t, tc.err)
			got := injectConn.Invoke(ctx, rpcerrorMethod, &auth.ParseTokenReq{Token: rpcerrorClientReqToken}, &auth.ParseTokenReq{})
			if got == nil {
				t.Fatal("error = nil, want a converted error")
			}
			if tc.wantSame && got != tc.err {
				t.Fatalf("CodeError was replaced: got %v, want the injected error", got)
			}
			code, msg, dlt := rpcerrorParseErrorTriplet(got)
			if code != tc.wantCode || msg != tc.wantMsg || dlt != tc.wantDlt {
				t.Fatalf("ParseError = (%d, %q, %q), want (%d, %q, %q)", code, msg, dlt, tc.wantCode, tc.wantMsg, tc.wantDlt)
			}
			if !tc.wantErr.Is(got) {
				t.Fatalf("%v.Is did not match the returned error", tc.wantErr)
			}
			t.Logf("parity client/%s: errCode=%d errMsg=%q errDlt=%q", tc.id, code, msg, dlt)
		})
	}
}

// TestStartRPCOptionsInstallLocalErrorConvert guards the two install points in
// start.go: they must keep the original interceptor chain order and install
// the local error converters instead of the upstream tools interceptors.
func TestStartRPCOptionsInstallLocalErrorConvert(t *testing.T) {
	raw, err := os.ReadFile("start.go")
	if err != nil {
		t.Fatalf("read start.go: %v", err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")

	for _, forbidden := range []string{"GrpcServerErrorConvert", "GrpcClientErrorConvert", "GrpcServerPanicCapture"} {
		if strings.Contains(src, forbidden) {
			t.Fatalf("start.go still references the upstream interceptor %q", forbidden)
		}
	}

	serverChain := []string{
		"\n\t\tgrpcsrv.GrpcServerMetadataContext(),\n",
		"\n\t\tServerErrorConvert(),\n",
		"\n\t\tServerLogger(),\n",
		"\n\t\tgrpcsrv.GrpcServerRequestValidate(),\n",
		"\n\t\tServerPanicCapture(),\n",
	}
	clientChain := []string{
		"\n\t\tClientLogger(),\n",
		"\n\t\tgrpccli.GrpcClientContext(),\n",
		"\n\t\tClientErrorConvert(),\n",
	}
	prev := -1
	for _, marker := range append(serverChain, clientChain...) {
		idx := strings.Index(src, marker)
		if idx < 0 {
			t.Fatalf("start.go is missing the interceptor chain entry %q", marker)
		}
		if idx <= prev {
			t.Fatalf("start.go interceptor chain entry %q is out of order", marker)
		}
		prev = idx
	}
}
