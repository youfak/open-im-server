package startrpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	rpclogLoggerPrefix = "rpclogtest"
	rpclogServiceName  = "openim.rpclogtest.LogTest"
	rpclogMethod       = "/openim.rpclogtest.LogTest/Echo"
	// rpclogChildDirEnv carries the log directory to the re-executed test
	// process. The logger keeps its log file open for the lifetime of the
	// process, so the child writes the records, exits and releases the file
	// before the parent inspects the directory.
	rpclogChildDirEnv = "OPENIM_RPCLOG_TEST_LOG_DIR"
)

// rpclogEchoService is the empty handler type the test service is registered
// with; the unary handler installed by rpclogRegisterEcho does the work.
type rpclogEchoService interface{}

// rpclogRegisterEcho registers a single unary method on srv so a real gRPC
// call runs through both ServerLogger and ClientLogger.
func rpclogRegisterEcho(t *testing.T, srv *grpc.Server, handler func(context.Context, *sdkws.MsgData) (*sdkws.MsgData, error)) {
	t.Helper()
	desc := &grpc.ServiceDesc{
		ServiceName: rpclogServiceName,
		HandlerType: (*rpclogEchoService)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Echo",
			Handler: func(server any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(sdkws.MsgData)
				if err := dec(in); err != nil {
					return nil, err
				}
				if interceptor == nil {
					return handler(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: server, FullMethod: rpclogMethod}
				return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
					return handler(ctx, req.(*sdkws.MsgData))
				})
			},
		}},
	}
	srv.RegisterService(desc, struct{}{})
}

type rpclogRecord struct {
	fields map[string]any
	raw    string
}

// rpclogReadRecords parses every JSON log record the redirected logger wrote
// into dir. The log encoder pads the message with trailing spaces, so callers
// trim the "msg" field.
func rpclogReadRecords(t *testing.T, dir string) []rpclogRecord {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, rpclogLoggerPrefix+".*"))
	if err != nil {
		t.Fatalf("glob log files: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no log file was written into %s", dir)
	}
	var records []rpclogRecord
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
			records = append(records, rpclogRecord{fields: fields, raw: line})
		}
	}
	return records
}

const (
	rpclogReqSentinel  = "SENTINEL-REQUEST-CONTENT"
	rpclogRespSentinel = "SENTINEL-RESPONSE-CONTENT"
	rpclogErrSecret    = "SENTINEL-ERROR-SECRET"
	rpclogErrJWT       = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTRU5USU5FTC1FUlIifQ.SENTINEL-SIGNATURE"
)

// rpclogDriveCalls redirects the process logger into dir and runs one
// successful and one failing unary call through ServerLogger and ClientLogger.
func rpclogDriveCalls(t *testing.T, dir string) {
	t.Helper()
	if err := log.InitLoggerFromConfig(rpclogLoggerPrefix, rpclogLoggerPrefix, "", "", log.LevelDebug, false, true, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("init logger in %s: %v", dir, err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	srv := grpc.NewServer(ServerLogger())
	rpclogRegisterEcho(t, srv, func(_ context.Context, req *sdkws.MsgData) (*sdkws.MsgData, error) {
		if req.ClientMsgID == "fail" {
			return nil, errors.New("echo failed, token=" + rpclogErrJWT + ", secret=" + rpclogErrSecret)
		}
		return &sdkws.MsgData{ClientMsgID: "echo", Content: []byte(rpclogRespSentinel)}, nil
	})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("passthrough:///"+lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()), ClientLogger())
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := conn.Invoke(ctx, rpclogMethod, &sdkws.MsgData{ClientMsgID: "ok", Content: []byte(rpclogReqSentinel)}, new(sdkws.MsgData)); err != nil {
		t.Fatalf("successful call failed: %v", err)
	}
	if err := conn.Invoke(ctx, rpclogMethod, &sdkws.MsgData{ClientMsgID: "fail", Content: []byte(rpclogReqSentinel)}, new(sdkws.MsgData)); err == nil {
		t.Fatal("failing call must return the handler error")
	}

	_ = conn.Close()
	srv.Stop()
	log.Flush()
}

// The unary loggers must log only the method, the payload types and their
// serialized sizes, and must redact the error text. The call is driven in a
// child process so the logger's log file can be read and removed after it is
// released; the records are then inspected here, which fails if either logger
// starts logging the request or the response payload, or stops passing the
// error through logsafe.RedactedError.
func TestRPCLoggersLogMetadataOnlyAndRedactErrors(t *testing.T) {
	if dir := os.Getenv(rpclogChildDirEnv); dir != "" {
		rpclogDriveCalls(t, dir)
		return
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestRPCLoggersLogMetadataOnlyAndRedactErrors$")
	child.Env = append(os.Environ(), rpclogChildDirEnv+"="+dir)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child process driving the rpc calls failed: %v\n%s", err, out)
	}

	records := rpclogReadRecords(t, dir)
	if len(records) == 0 {
		t.Fatalf("no rpc log record was written into %s", dir)
	}

	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "method": {}, "reqType": {}, "reqBytes": {},
		"respType": {}, "respBytes": {}, "cost": {}, "error": {},
	}
	forbiddenKeys := []string{"req", "resp", "request", "response", "headers", "header", "body", "payload"}
	sentinels := []string{rpclogReqSentinel, rpclogRespSentinel, rpclogErrSecret, rpclogErrJWT}

	requiredFields := map[string][]string{
		"rpc client request":          {"method", "reqType", "reqBytes"},
		"rpc client response success": {"method", "cost", "reqType", "reqBytes", "respType", "respBytes"},
		"rpc client response error":   {"method", "cost", "reqType", "reqBytes", "error"},
		"rpc server request":          {"method", "reqType", "reqBytes"},
		"rpc server response success": {"method", "cost", "reqType", "reqBytes", "respType", "respBytes"},
		"rpc server response error":   {"method", "cost", "reqType", "reqBytes", "error"},
	}

	seen := map[string]int{}
	for _, rec := range records {
		msg, _ := rec.fields["msg"].(string)
		msg = strings.TrimSpace(msg)
		seen[msg]++

		for key := range rec.fields {
			if _, ok := allowedKeys[key]; !ok {
				t.Fatalf("log record %q carries the unexpected field %q: %s", msg, key, rec.raw)
			}
		}
		for _, key := range forbiddenKeys {
			if _, ok := rec.fields[key]; ok {
				t.Fatalf("log record %q logs the %q payload: %s", msg, key, rec.raw)
			}
		}
		if got, want := rec.fields["method"], rpclogMethod; got != want {
			t.Fatalf("log record %q method = %v, want %v", msg, got, want)
		}

		// Neither a payload sentinel nor its Base64 form may reach the log.
		for _, sentinel := range sentinels {
			if strings.Contains(rec.raw, sentinel) {
				t.Fatalf("log record %q leaks %q: %s", msg, sentinel, rec.raw)
			}
			if encoded := base64.StdEncoding.EncodeToString([]byte(sentinel)); strings.Contains(rec.raw, encoded) {
				t.Fatalf("log record %q leaks the Base64 form of %q: %s", msg, sentinel, rec.raw)
			}
		}

		for _, key := range requiredFields[msg] {
			if _, ok := rec.fields[key]; !ok {
				t.Fatalf("log record %q is missing the field %q: %s", msg, key, rec.raw)
			}
		}

		switch msg {
		case "rpc client request", "rpc server request":
			for _, key := range []string{"respType", "respBytes", "cost", "error"} {
				if _, ok := rec.fields[key]; ok {
					t.Fatalf("request record %q must not carry the field %q: %s", msg, key, rec.raw)
				}
			}
		case "rpc client response error", "rpc server response error":
			errText, _ := rec.fields["error"].(string)
			if errText == "" {
				t.Fatalf("error record %q logged no error text: %s", msg, rec.raw)
			}
			if !strings.Contains(errText, "[REDACTED]") {
				t.Fatalf("error record %q did not pass the error through RedactedError: %q", msg, errText)
			}
			if strings.Contains(errText, "SENTINEL") {
				t.Fatalf("error record %q logged the raw error: %q", msg, errText)
			}
		}

		if size, ok := rec.fields["reqBytes"].(float64); ok && size <= 0 {
			t.Fatalf("log record %q reqBytes = %v, want the serialized size", msg, size)
		}
	}

	for msg := range requiredFields {
		if seen[msg] == 0 {
			t.Errorf("no %q log record was written into %s", msg, dir)
		}
	}
}
