// Package inprocess provides the in-memory service discovery registry used by
// the standalone deployment and by the single-process mode of the multi-process
// binaries.
//
// It replaces github.com/openimsdk/tools/discovery/inprocess with an equivalent
// implementation whose local connection never writes request or response
// payloads to the log. The published tools local connection logs the full
// request and response at info level ("req"/"resp" fields), which disclosed
// session JWTs (ParseTokenReq, MultiTerminalLoginCheckReq, KickTokensReq,
// InvalidateTokenReq), message bodies and E2EE envelopes (DEC-99 §二.4). This
// package keeps the same registration, startup wait, cross-instance wire
// protocol and in-memory KV behaviour, and logs only the method name, payload
// types, serialized byte lengths and redacted errors.
package inprocess
