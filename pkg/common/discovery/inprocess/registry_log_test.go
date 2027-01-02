package inprocess

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type inprocLogService interface{}

const (
	inprocLoggerPrefix  = "inprocess-log-guard"
	inprocLoggerService = "openim.inproclogtest.LogTest"
	inprocLoggerMethod  = "/openim.inproclogtest.LogTest/Echo"
	inprocSentinelJWT   = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJJTlBST0MtTE9HLVNFTlRJTkVMIiwiaWF0IjoxfQ.SENTINEL-INPROC-LOG-SIGNATURE"
	inprocReqSentinel   = "SENTINEL-INPROC-REQUEST-BODY-4e2b"
	inprocRespSentinel  = "SENTINEL-INPROC-RESPONSE-BODY-8c7d"
	inprocErrSecret     = "SENTINEL-INPROC-ERROR-SECRET"
	inprocErrJWT        = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJJTlBST0MtRVJST1ItSldUIn0.SENTINEL-INPROC-ERROR-SIG"
)

var inprocJWTPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

func resetInprocLogger() {
	_ = log.InitLoggerFromConfig(
		"DefaultLogger", "DefaultLoggerModule", "", "",
		log.LevelError, true, false, "./logs/", 1, 24, "undefined version", false)
}

// registerInprocEcho registers one unary method on registry so the local
// in-process connection executes a real registered handler.
func registerInprocEcho(registry grpc.ServiceRegistrar, handler func(context.Context, *wrapperspb.StringValue) (*wrapperspb.StringValue, error)) {
	desc := &grpc.ServiceDesc{
		ServiceName: inprocLoggerService,
		HandlerType: (*inprocLogService)(nil),
		Methods: []grpc.MethodDesc{{
			MethodName: "Echo",
			Handler: func(server any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				in := new(wrapperspb.StringValue)
				if err := dec(in); err != nil {
					return nil, err
				}
				if interceptor == nil {
					return handler(ctx, in)
				}
				info := &grpc.UnaryServerInfo{Server: server, FullMethod: inprocLoggerMethod}
				return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
					return handler(ctx, req.(*wrapperspb.StringValue))
				})
			},
		}},
	}
	registry.RegisterService(desc, struct{}{})
}

// TestInprocessConnLogsMetadataOnlyAndRedactsErrors guards the local in-process
// connection: the business call must still succeed and return the response, but
// neither the request payload (which carries a session JWT), nor the response
// payload, nor the raw handler error text may reach a log record. Only method,
// payload types, serialized sizes and a redacted error are allowed.
func TestInprocessConnLogsMetadataOnlyAndRedactsErrors(t *testing.T) {
	if err := os.MkdirAll("logs", 0o755); err != nil {
		t.Fatalf("create the capture directory: %v", err)
	}
	logDir, err := filepath.Abs("logs")
	if err != nil {
		t.Fatalf("resolve the capture directory: %v", err)
	}
	prefix := fmt.Sprintf("%s-%d", inprocLoggerPrefix, time.Now().UnixNano())
	if err := log.InitLoggerFromConfig(
		prefix, "inprocess-log-guard", "", "",
		log.LevelDebug, false, true, logDir, 1, 24, "test", false); err != nil {
		t.Fatalf("initialize the capturing logger: %v", err)
	}
	t.Cleanup(resetInprocLogger)

	registry := newServiceRegistry()
	registerInprocEcho(registry, func(_ context.Context, req *wrapperspb.StringValue) (*wrapperspb.StringValue, error) {
		if strings.HasPrefix(req.Value, "fail:") {
			return nil, errors.New("echo failed token=" + inprocErrJWT + ", secret=" + inprocErrSecret)
		}
		return wrapperspb.String(inprocRespSentinel + ":" + req.Value), nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := registry.GetConn(ctx, "test-service")
	if err != nil {
		t.Fatalf("GetConn: %v", err)
	}

	reqPayload := inprocReqSentinel + "|" + inprocSentinelJWT
	var reply wrapperspb.StringValue
	if err := conn.Invoke(ctx, inprocLoggerMethod, wrapperspb.String(reqPayload), &reply); err != nil {
		t.Fatalf("successful in-process invoke failed: %v", err)
	}
	if want := inprocRespSentinel + ":" + reqPayload; reply.Value != want {
		t.Fatalf("reply = %q, want %q", reply.Value, want)
	}
	err = conn.Invoke(ctx, inprocLoggerMethod, wrapperspb.String("fail:"+reqPayload), new(wrapperspb.StringValue))
	if err == nil {
		t.Fatal("failing in-process invoke must return the handler error")
	}

	log.Flush()
	records := readInprocLogRecords(t, logDir, prefix)
	if len(records) == 0 {
		t.Fatalf("no in-process log record was written into %s", logDir)
	}

	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "method": {}, "reqType": {}, "reqBytes": {},
		"respType": {}, "respBytes": {}, "cost": {}, "error": {},
	}
	forbiddenKeys := []string{"req", "resp", "request", "response", "body", "payload", "token", "secret"}
	sentinels := []string{inprocSentinelJWT, inprocReqSentinel, inprocRespSentinel, inprocErrSecret, inprocErrJWT}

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
		for _, sentinel := range sentinels {
			if strings.Contains(rec.raw, sentinel) {
				t.Fatalf("log record %q leaks %q: %s", msg, sentinel, rec.raw)
			}
			if encoded := base64.StdEncoding.EncodeToString([]byte(sentinel)); strings.Contains(rec.raw, encoded) {
				t.Fatalf("log record %q leaks the Base64 form of %q", msg, sentinel)
			}
		}
		if inprocJWTPattern.MatchString(rec.raw) {
			t.Fatalf("log record %q leaks a JWT-shaped value: %s", msg, rec.raw)
		}
		if got := rec.fields["method"]; got != inprocLoggerMethod {
			t.Fatalf("log record %q method = %v, want %v", msg, got, inprocLoggerMethod)
		}
		switch msg {
		case "inprocess rpc server request":
			if size, ok := rec.fields["reqBytes"].(float64); !ok || size <= 0 {
				t.Fatalf("request record %q reqBytes = %v, want the serialized size: %s", msg, rec.fields["reqBytes"], rec.raw)
			}
		case "inprocess rpc server response success":
			if size, ok := rec.fields["respBytes"].(float64); !ok || size <= 0 {
				t.Fatalf("success record %q respBytes = %v, want the serialized size: %s", msg, rec.fields["respBytes"], rec.raw)
			}
		case "inprocess rpc server response error":
			errText, _ := rec.fields["error"].(string)
			if errText == "" {
				t.Fatalf("error record %q logged no error text: %s", msg, rec.raw)
			}
			if !strings.Contains(errText, "REDACTED") {
				t.Fatalf("error record %q did not redact the error: %q", msg, errText)
			}
		}
	}
	for _, required := range []string{
		"inprocess rpc server request",
		"inprocess rpc server response success",
		"inprocess rpc server response error",
	} {
		if seen[required] == 0 {
			t.Errorf("no %q log record was written into %s", required, logDir)
		}
	}
}

type inprocLogRecord struct {
	fields map[string]any
	raw    string
}

func readInprocLogRecords(t *testing.T, dir, prefix string) []inprocLogRecord {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, prefix+".*"))
	if err != nil {
		t.Fatalf("glob log files: %v", err)
	}
	var records []inprocLogRecord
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
			records = append(records, inprocLogRecord{fields: fields, raw: line})
		}
	}
	return records
}
