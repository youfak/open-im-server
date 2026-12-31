package msggateway

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/openimsdk/tools/log"
)

const (
	handlerErrorLogPrefix   = "handlererrorlogtest"
	handlerErrorLogDirEnv   = "OPENIM_HANDLER_ERROR_LOG_TEST_DIR"
	handlerErrorLogSentinel = "SENTINEL-HANDLER-ERROR"
)

// handlerErrorWarnMessages are the two ZWarn log points of
// (*WsServer).handlerError. Both must keep their message string, WARN level,
// "error" argument and "respBytes" field, and must never carry the removed
// "respErr" field.
var handlerErrorWarnMessages = []string{"websocket upgrade failed", "WriteMessage failed"}

// hijackResponseWriter is the minimal http.ResponseWriter + http.Hijacker pair
// needed to let gorilla/websocket Upgrade complete over an in-memory pipe.
type hijackResponseWriter struct {
	header http.Header
	conn   net.Conn
	rw     *bufio.ReadWriter
}

func (w *hijackResponseWriter) Header() http.Header         { return w.header }
func (w *hijackResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *hijackResponseWriter) WriteHeader(int)             {}

func (w *hijackResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, w.rw, nil
}

func handlerErrorTestServer() *WsServer {
	return &WsServer{
		websocket: &websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}
}

func handlerErrorTestContext() *UserConnContext {
	return &UserConnContext{info: &UserConnContextInfo{SendResponse: true}}
}

func handlerErrorTestRequest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return req
}

// driveHandlerErrorUpgradeFailure triggers the "websocket upgrade failed" log
// point: a plain HTTP request is not a websocket handshake, so Upgrade fails
// before any connection is hijacked.
func driveHandlerErrorUpgradeFailure() {
	ws := handlerErrorTestServer()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	ws.handlerError(handlerErrorTestContext(), httptest.NewRecorder(), req, errors.New(handlerErrorLogSentinel))
}

// driveHandlerErrorWriteFailure triggers the "WriteMessage failed" log point.
// The upgrade succeeds over an in-memory pipe; the peer then closes so the
// handler's subsequent WriteMessage returns an error.
func driveHandlerErrorWriteFailure(t *testing.T) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	rw := bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn))
	w := &hijackResponseWriter{header: make(http.Header), conn: serverConn, rw: rw}
	ws := handlerErrorTestServer()

	done := make(chan struct{})
	go func() {
		defer close(done)
		ws.handlerError(handlerErrorTestContext(), w, handlerErrorTestRequest(), errors.New(handlerErrorLogSentinel))
	}()

	if err := clientConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("set pipe read deadline: %v", err)
	}
	handshake := make([]byte, 0, 512)
	one := make([]byte, 1)
	for !strings.HasSuffix(string(handshake), "\r\n\r\n") {
		n, err := clientConn.Read(one)
		if err != nil {
			t.Fatalf("read websocket handshake: %v (got %q)", err, string(handshake))
		}
		handshake = append(handshake, one[:n]...)
		if len(handshake) > 4096 {
			t.Fatalf("websocket handshake response is unexpectedly large: %q", string(handshake))
		}
	}
	// Upgrade has drained its 101 response; closing the peer makes the
	// handler's WriteMessage fail on the next write.
	_ = clientConn.Close()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("handlerError did not return after %q", string(handshake))
	}
}

func driveHandlerErrorLogging(t *testing.T, dir string) {
	t.Helper()
	if err := log.InitLoggerFromConfig(handlerErrorLogPrefix, handlerErrorLogPrefix, "", "", log.LevelDebug, false, true, dir, 1, 24, "test", false); err != nil {
		t.Fatalf("init logger in %s: %v", dir, err)
	}
	driveHandlerErrorUpgradeFailure()
	driveHandlerErrorWriteFailure(t)
	log.Flush()
}

func handlerErrorReadRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, handlerErrorLogPrefix+".*"))
	if err != nil {
		t.Fatalf("glob log files: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no log file was written into %s", dir)
	}
	var records []map[string]any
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
			records = append(records, fields)
		}
	}
	return records
}

// Both warning log points in handlerError used to pass a misleading
// "respErr" field: at the upgrade failure point it always held the nil result
// of json.Marshal, and at the WriteMessage point it duplicated the error
// already logged via the err argument. The fix removed the field; this test
// fails if it reappears or if the remaining error/respBytes information is lost.
func TestHandlerErrorWarningsDoNotLogRespErr(t *testing.T) {
	if dir := os.Getenv(handlerErrorLogDirEnv); dir != "" {
		driveHandlerErrorLogging(t, dir)
		return
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestHandlerErrorWarningsDoNotLogRespErr$")
	child.Env = append(os.Environ(), handlerErrorLogDirEnv+"="+dir)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("child process driving handlerError failed: %v\n%s", err, out)
	}

	records := handlerErrorReadRecords(t, dir)
	if len(records) < len(handlerErrorWarnMessages) {
		t.Fatalf("captured %d log records, want at least %d", len(records), len(handlerErrorWarnMessages))
	}

	// Fields expected on a WARN record emitted from handlerError with an
	// otherwise empty UserConnContext: logger metadata, the message, the
	// error argument and respBytes.
	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "error": {}, "respBytes": {},
	}

	seen := map[string]int{}
	for _, fields := range records {
		msg, _ := fields["msg"].(string)
		msg = strings.TrimSpace(msg)
		seen[msg]++

		if msg != handlerErrorWarnMessages[0] && msg != handlerErrorWarnMessages[1] {
			t.Fatalf("unexpected log message %q: %v", msg, fields)
		}
		if got := fields["level"]; got != "WARN" {
			t.Fatalf("log record %q level = %v, want WARN", msg, got)
		}
		if _, ok := fields["respErr"]; ok {
			t.Fatalf("log record %q must not carry the removed respErr field: %v", msg, fields)
		}
		errText, ok := fields["error"].(string)
		if !ok || errText == "" {
			t.Fatalf("log record %q lost the error argument: %v", msg, fields)
		}
		size, ok := fields["respBytes"].(float64)
		if !ok || size <= 0 {
			t.Fatalf("log record %q respBytes = %v, want a positive byte length", msg, fields["respBytes"])
		}
		for key := range fields {
			if _, ok := allowedKeys[key]; !ok {
				t.Fatalf("log record %q carries unexpected field %q: %v", msg, key, fields)
			}
		}
	}

	for _, msg := range handlerErrorWarnMessages {
		if seen[msg] == 0 {
			t.Fatalf("no %q log record was written into %s", msg, dir)
		}
	}
}
