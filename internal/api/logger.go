package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// GinLogger returns the API request log middleware with the same log points,
// levels and X-HTTP-ID behaviour as the upstream tools/mw/api.GinLogger, but
// without reading or logging the request and response bodies and without
// logging the query string or any token header. Request bodies carry session
// JWTs (ParseTokenReq, KickTokensReq, InvalidateTokenReq, ...), message
// bodies and end-to-end encrypted envelopes; logging them violates DEC-81 B4
// (DEC-99 §二.4). Only request metadata and a sanitized path are logged, so the
// handler body is still delivered to the handler untouched.
func GinLogger(skipPath ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		httpID := uuid.New().String()
		c.Writer.Header().Set("X-HTTP-ID", httpID)
		operationID := c.Request.Header.Get(constant.OperationID)
		// URL.Path never carries the query string, so a token passed as a query
		// parameter (for example on media routes) cannot enter the log.
		path := c.Request.URL.Path
		log.ZDebug(c, "http request received",
			"httpID", httpID,
			"operationID", operationID,
			"httpProto", c.Request.Proto,
			"remoteAddr", c.Request.RemoteAddr,
			"forwardedFor", c.Request.Header.Get("X-Forwarded-For"),
			"contentEncoding", c.Request.Header.Get("Content-Encoding"),
			"contentType", c.Request.Header.Get("Content-Type"),
			"contentLength", c.Request.ContentLength,
			"method", c.Request.Method,
			"host", c.Request.Host,
			"path", path)
		if len(skipPath) > 0 {
			for _, skip := range skipPath {
				if path == skip {
					c.Next()
					return
				}
			}
		}
		c.Next()
		location := c.Writer.Header().Get("Location")
		fields := []any{
			"httpID", httpID,
			"operationID", operationID,
			"method", c.Request.Method,
			"path", path,
			"status", c.Writer.Status(),
			"cost", time.Since(start),
		}
		if location != "" {
			fields = append(fields, "location", location)
		}
		log.ZInfo(c, "http request processed", fields...)
	}
}

// ginPanicErr replaces the upstream mw.GinPanicErr recovery handler: it logs
// the redacted panic error and request metadata only, never a raw panic value
// that could embed a request body or credential, and keeps the 500 response.
func ginPanicErr(c *gin.Context, err any) {
	log.ZPanic(c, "GinPanicErr panic", logsafe.RedactedError(errs.ErrPanic(err)),
		"method", c.Request.Method,
		"path", c.Request.URL.Path)
	c.AbortWithStatus(http.StatusInternalServerError)
}
