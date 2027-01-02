package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/openimsdk/tools/log"
)

const (
	apiLoggerSentinelJWT    = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJBUEktTE9HLVNFTlRJTkVMIiwiaWF0IjoxfQ.SENTINEL-API-LOG-SIGNATURE"
	apiLoggerReqSentinel    = "SENTINEL-API-REQUEST-BODY-2c9f4a"
	apiLoggerRespSentinel   = "SENTINEL-API-RESPONSE-BODY-7ab4c1"
	apiLoggerQueryToken     = "SENTINEL-API-QUERY-TOKEN-9d1e"
	apiLoggerHeaderSentinel = "SENTINEL-API-HEADER-TOKEN-0b7c"
)

var apiLoggerJWTPattern = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

// resetAPILogger restores the default logger after the capture.
func resetAPILogger() {
	_ = log.InitLoggerFromConfig(
		"DefaultLogger", "DefaultLoggerModule", "", "",
		log.LevelError, true, false, "./logs/", 1, 24, "undefined version", false)
}

// TestAPILoggerDoesNotLogBodiesOrTokens guards the API request log middleware:
// the business handler must still receive the request body and return its
// response, but neither the request body, the response body, the session JWT
// in the token header, a JWT embedded in the body, nor a query string token may
// reach a log record.
func TestAPILoggerDoesNotLogBodiesOrTokens(t *testing.T) {
	if err := os.MkdirAll("logs", 0o755); err != nil {
		t.Fatalf("create the capture directory: %v", err)
	}
	logDir, err := filepath.Abs("logs")
	if err != nil {
		t.Fatalf("resolve the capture directory: %v", err)
	}
	prefix := fmt.Sprintf("api-log-guard-%d", time.Now().UnixNano())
	if err := log.InitLoggerFromConfig(
		prefix, "api-log-guard", "", "",
		log.LevelDebug, false, true, logDir, 1, 24, "test", false); err != nil {
		t.Fatalf("initialize the capturing logger: %v", err)
	}
	t.Cleanup(resetAPILogger)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(GinLogger())
	var handlerBody string
	r.POST("/test/echo", func(c *gin.Context) {
		data, err := io.ReadAll(c.Request.Body)
		if err != nil {
			t.Errorf("handler cannot read the request body: %v", err)
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		handlerBody = string(data)
		c.JSON(http.StatusOK, gin.H{"data": apiLoggerRespSentinel + ":" + handlerBody})
	})

	reqBody := fmt.Sprintf(`{"userID":"live_alice","token":"%s","sentinel":"%s"}`,
		apiLoggerSentinelJWT, apiLoggerReqSentinel)
	req := httptest.NewRequest(http.MethodPost, "/test/echo?token="+apiLoggerQueryToken, strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("operationID", "op-api-log-guard")
	req.Header.Set("token", apiLoggerHeaderSentinel)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("handler status = %d, want 200; body %q", w.Code, w.Body.String())
	}
	if handlerBody != reqBody {
		t.Fatalf("handler received a different request body: got %d bytes, want %d bytes", len(handlerBody), len(reqBody))
	}
	if w.Header().Get("X-HTTP-ID") == "" {
		t.Fatal("the middleware did not set the X-HTTP-ID response header")
	}
	if !strings.Contains(w.Body.String(), apiLoggerRespSentinel) {
		t.Fatal("the handler response was not passed through")
	}

	log.Flush()
	records := readAPILogRecords(t, logDir, prefix)
	if len(records) == 0 {
		t.Fatalf("no api log record was written into %s", logDir)
	}

	allowedKeys := map[string]struct{}{
		"time": {}, "level": {}, "caller": {}, "logger": {}, "PID": {}, "version": {},
		"msg": {}, "httpID": {}, "operationID": {}, "httpProto": {}, "remoteAddr": {},
		"forwardedFor": {}, "contentEncoding": {}, "contentType": {}, "contentLength": {},
		"method": {}, "host": {}, "path": {}, "status": {}, "cost": {}, "location": {},
	}
	forbiddenKeys := []string{"reqBody", "respBody", "body", "requestBody", "responseBody", "token", "headers", "header"}
	sentinels := []string{
		apiLoggerSentinelJWT, apiLoggerReqSentinel, apiLoggerRespSentinel,
		apiLoggerQueryToken, apiLoggerHeaderSentinel,
	}
	seenReceived, seenProcessed := false, false
	for _, rec := range records {
		msg, _ := rec.fields["msg"].(string)
		msg = strings.TrimSpace(msg)
		switch msg {
		case "http request received":
			seenReceived = true
		case "http request processed":
			seenProcessed = true
			if got := rec.fields["path"]; got != "/test/echo" {
				t.Errorf("processed record path = %v, want /test/echo", got)
			}
			if got := rec.fields["status"]; got != float64(http.StatusOK) {
				t.Errorf("processed record status = %v, want 200", got)
			}
			if got := rec.fields["method"]; got != http.MethodPost {
				t.Errorf("processed record method = %v, want POST", got)
			}
			if _, ok := rec.fields["status"]; !ok {
				t.Errorf("processed record is missing the status field: %s", rec.raw)
			}
		}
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
		if apiLoggerJWTPattern.MatchString(rec.raw) {
			t.Fatalf("log record %q leaks a JWT-shaped value: %s", msg, rec.raw)
		}
	}
	if !seenReceived {
		t.Fatal("no \"http request received\" log record was captured")
	}
	if !seenProcessed {
		t.Fatal("no \"http request processed\" log record was captured")
	}
	if strings.Contains(strings.Join(apiLogRaw(records), "\n"), apiLoggerSentinelJWT) {
		t.Fatal("the captured log contains the sentinel JWT")
	}
}

type apiLogRecord struct {
	fields map[string]any
	raw    string
}

func apiLogRaw(records []apiLogRecord) []string {
	out := make([]string, 0, len(records))
	for _, rec := range records {
		out = append(out, rec.raw)
	}
	return out
}

func readAPILogRecords(t *testing.T, dir, prefix string) []apiLogRecord {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, prefix+".*"))
	if err != nil {
		t.Fatalf("glob log files: %v", err)
	}
	var records []apiLogRecord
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
			records = append(records, apiLogRecord{fields: fields, raw: line})
		}
	}
	return records
}
