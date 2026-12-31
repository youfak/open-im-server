// Package logsafe builds structured-log key/value pairs that describe a
// message, a raw payload or a push request without disclosing any of the
// sensitive material those objects carry.
//
// A log line may name a message (IDs, counters, byte lengths) so that an
// operator can correlate it with the message store, but it must never contain
// the message body, the extension blobs, the attached info, the offline push
// content, the at-user list, the end-to-end encrypted envelope or any push
// request payload. Every helper in this package therefore returns metadata
// only; none of them formats, serializes or prints the object itself.
//
// The package depends only on protocol types (sdkws, msg, push, group) and the
// protobuf runtime; it must never import an internal package.
package logsafe

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"

	"github.com/openimsdk/protocol/group"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/push"
	"github.com/openimsdk/protocol/sdkws"
	"google.golang.org/protobuf/proto"
)

// MaxLoggedClientMsgIDs bounds how many clientMsgID values MsgDataListFields
// emits, so that a large batch cannot turn one log line into an unbounded
// blob.
const MaxLoggedClientMsgIDs = 50

// MsgDataFields returns non-sensitive key/value pairs for m that can be spread
// into log.Z*(ctx, msg, err, fields...).
//
// Only identifiers, type/status enumerations, byte lengths, the at-user count
// and a boolean describing whether an offline push info is present are
// returned. The content, the ex field, the attached info, the offline push
// info, the at-user list and any protocol envelope are never returned, and m
// is never formatted through its String() method.
//
// MsgDataFields(nil) returns a safe zero-valued field set.
func MsgDataFields(m *sdkws.MsgData) []any {
	if m == nil {
		return []any{
			"sendID", "",
			"recvID", "",
			"groupID", "",
			"clientMsgID", "",
			"serverMsgID", "",
			"seq", int64(0),
			"sessionType", int32(0),
			"contentType", int32(0),
			"msgFrom", int32(0),
			"status", int32(0),
			"contentBytes", 0,
			"exBytes", 0,
			"attachedInfoBytes", 0,
			"atUserCount", 0,
			"hasOfflinePushInfo", false,
		}
	}
	return []any{
		"sendID", m.SendID,
		"recvID", m.RecvID,
		"groupID", m.GroupID,
		"clientMsgID", m.ClientMsgID,
		"serverMsgID", m.ServerMsgID,
		"seq", m.Seq,
		"sessionType", m.SessionType,
		"contentType", m.ContentType,
		"msgFrom", m.MsgFrom,
		"status", m.Status,
		"contentBytes", len(m.Content),
		"exBytes", len(m.Ex),
		"attachedInfoBytes", len(m.AttachedInfo),
		"atUserCount", len(m.AtUserIDList),
		"hasOfflinePushInfo", m.OfflinePushInfo != nil,
	}
}

// MsgDataListFields returns a non-sensitive summary of a message batch: the
// message count plus at most MaxLoggedClientMsgIDs clientMsgIDs. When the batch
// is longer than that, clientMsgIDsTruncated is true.
//
// No message content, extension, attached info or push content is returned;
// only the clientMsgID identifiers of the first messages in the batch.
func MsgDataListFields(msgs []*sdkws.MsgData) []any {
	limit := len(msgs)
	if limit > MaxLoggedClientMsgIDs {
		limit = MaxLoggedClientMsgIDs
	}
	clientMsgIDs := make([]string, 0, limit)
	for _, m := range msgs[:limit] {
		if m == nil {
			clientMsgIDs = append(clientMsgIDs, "")
			continue
		}
		clientMsgIDs = append(clientMsgIDs, m.ClientMsgID)
	}
	return []any{
		"msgCount", len(msgs),
		"clientMsgIDs", clientMsgIDs,
		"clientMsgIDsTruncated", len(msgs) > MaxLoggedClientMsgIDs,
	}
}

// BytesLenFields returns the key/value pair name -> byte length of b. It is
// meant to replace log arguments that printed a raw payload or a raw body as a
// string.
func BytesLenFields(name string, b []byte) []any {
	if name == "" {
		name = "bytes"
	}
	return []any{name, len(b)}
}

// MsgDataToMongoByMQFields returns non-sensitive key/value pairs for a
// MsgDataToMongoByMQ batch: its conversationID plus the summary of its message
// slice. The messages themselves are never returned.
func MsgDataToMongoByMQFields(m *msg.MsgDataToMongoByMQ) []any {
	if m == nil {
		return append([]any{"conversationID", ""}, MsgDataListFields(nil)...)
	}
	return append([]any{"conversationID", m.ConversationID}, MsgDataListFields(m.MsgData)...)
}

// PushMsgReqFields returns non-sensitive key/value pairs for a push request:
// the conversationID, the recipient count and the non-sensitive metadata of
// the carried message. The user IDs, the message content and the offline push
// content are never returned.
func PushMsgReqFields(m *push.PushMsgReq) []any {
	if m == nil {
		return append([]any{"conversationID", "", "userCount", 0}, MsgDataFields(nil)...)
	}
	fields := []any{"conversationID", m.ConversationID, "userCount", len(m.UserIDs)}
	return append(fields, MsgDataFields(m.MsgData)...)
}

// ProtoMessageFields returns a non-sensitive descriptor for an arbitrary
// protobuf message: its Go type name and its serialized size. The message is
// never serialized into the log line, so tips payloads that embed message
// content cannot be disclosed through it.
func ProtoMessageFields(m any) []any {
	return ProtoMessageFieldsAs("msgType", "msgBytes", m)
}

// ProtoMessageFieldsAs is ProtoMessageFields under caller-chosen key names, so
// that one log line can describe both a request and a response without the two
// descriptors colliding. Empty key names fall back to the ProtoMessageFields
// defaults.
func ProtoMessageFieldsAs(typeKey, bytesKey string, m any) []any {
	if typeKey == "" {
		typeKey = "msgType"
	}
	if bytesKey == "" {
		bytesKey = "msgBytes"
	}
	if m == nil {
		return []any{typeKey, "", bytesKey, 0}
	}
	var size int
	if pm, ok := m.(proto.Message); ok {
		size = proto.Size(pm)
	}
	return []any{typeKey, fmt.Sprintf("%T", m), bytesKey, size}
}

// Join concatenates several key/value field lists into a single slice.
//
// A Go call accepts at most one spread argument and it must supply the whole
// variadic parameter, so a log call that keeps non-sensitive literal fields
// next to a helper result must join them first:
//
//	log.ZInfo(ctx, "msg", logsafe.Join([]any{"key", v}, logsafe.MsgDataFields(m))...)
func Join(groups ...[]any) []any {
	size := 0
	for _, g := range groups {
		size += len(g)
	}
	out := make([]any, 0, size)
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// URLFields returns the name -> URL pair with any userinfo, query string and
// fragment removed, so a credential or token carried in the URL is never
// logged. When the URL cannot be parsed only the parse failure is reported.
func URLFields(name, rawURL string) []any {
	if name == "" {
		name = "url"
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return []any{name, "", name + "Parsed", false}
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return []any{name, u.String(), name + "Parsed", true}
}

// ValueBytesFields returns the name -> serialized byte length pair for an
// arbitrary value without returning the value itself. A nil value has length
// 0 and a value that cannot be sized reports -1.
func ValueBytesFields(name string, v any) []any {
	if name == "" {
		name = "value"
	}
	if v == nil {
		return []any{name, 0}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []any{name, -1}
	}
	return []any{name, len(b)}
}

// HTTPExchangeFields returns non-sensitive metadata for one outbound HTTP
// exchange: the URL with query, fragment and userinfo removed, the byte
// lengths of the serialized request and response bodies, and the timeout.
// Request headers (which carry the push token) and the bodies themselves are
// never returned.
func HTTPExchangeFields(rawURL string, input, output any, timeout int) []any {
	fields := URLFields("url", rawURL)
	fields = append(fields, ValueBytesFields("inputBytes", input)...)
	fields = append(fields, ValueBytesFields("outputBytes", output)...)
	return append(fields, "timeout", timeout)
}

// SecretFields returns a presence flag for a secret value such as a session
// token or a credential. The value itself is never returned, not even in a
// truncated, prefixed, suffixed or hashed form.
//
// SecretFields("token", "") returns {"tokenPresent", false}.
func SecretFields(name, value string) []any {
	if name == "" {
		name = "secret"
	}
	return []any{name + "Present", value != ""}
}

// RedactedError returns an error whose message is err.Error() with
// secret-looking values masked, so that an error carrying a credential (for
// example the published tools tokenverify wrapper, which appends
// "token=<jwt>" to the error context) cannot disclose it through a log call.
// It returns nil for a nil error and never returns the original error value.
//
// Masking is defence in depth on top of not logging payloads at all: it
// removes JWT-looking values and key/value pairs whose key names a credential.
// It is not a guarantee that an arbitrary secret shape is masked.
func RedactedError(err error) error {
	if err == nil {
		return nil
	}
	return redactedError{msg: RedactSecrets(err.Error())}
}

// RedactSecrets masks credential-shaped key/value pairs, JWT-looking values
// and "Bearer <token>" credentials in s.
//
// Key/value pairs are matched before the JWT shapes so that the value under a
// credential key is replaced as a whole: "token=<jwt>" becomes
// "token=[REDACTED]" instead of leaving a stray bracket behind. Key names are
// matched as whole identifiers built from a credential word with an optional
// prefix (refreshToken, accessToken, sessionToken) or one of a small set of
// suffixes (tokenMap), which keeps counters such as tokenMapCount untouched.
// A bare opaque secret that carries neither a credential key nor a Bearer
// scheme is not masked: there is no safe way to tell it apart from text.
func RedactSecrets(s string) string {
	s = kvSecretPattern.ReplaceAllString(s, "${1}${2}[REDACTED]")
	s = jwtPattern.ReplaceAllString(s, "[REDACTED_JWT]")
	s = extendedJWTSecretPattern.ReplaceAllString(s, "[REDACTED_JWT]")
	return bearerPattern.ReplaceAllString(s, "${1}${2}[REDACTED]")
}

var (
	// credentialKeyPattern matches a whole identifier that names a credential:
	// an optional prefix, the credential word (optionally plural) and only an
	// allowlisted suffix, so that "tokenMap" matches and a counter such as
	// "tokenMapCount" does not.
	credentialKeyPattern = `\b[A-Za-z0-9_-]*(?:token|secret|password|authorization|api[_-]?key|credential)(?:s)?(?:[_-]?(?:map|value|str|string|bytes|hash|json))?`
	// bearerValuePattern matches the two-part "Bearer <token>" value of an
	// authorization key, so the opaque token goes with the scheme word.
	bearerValuePattern = `bearer\s+[A-Za-z0-9._~+/=-]+`

	kvSecretPattern = regexp.MustCompile(
		`(?i)(` + credentialKeyPattern + `)\b("?\s*[=:]\s*)(` + bearerValuePattern + `|"[^"]*"|'[^']*'|[^\s,;)\]}]+)`)
	// bearerPattern masks a "Bearer <token>" credential that has no key name in
	// front of it. The token must be at least 16 characters so that ordinary
	// English prose such as "the bearer this message" is not masked. A keyed
	// "Authorization: Bearer <x>" is matched by kvSecretPattern through
	// bearerValuePattern, which has no length floor, so "Authorization: Bearer
	// short" is still fully redacted.
	bearerPattern = regexp.MustCompile(`(?i)\b(bearer)(\s+)([A-Za-z0-9._~+/=-]{16,})`)
	jwtPattern    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)
	// extendedJWTSecretPattern matches a JWT whose header is not base64url of
	// `{"` and therefore does not start with "eyJ". Requiring three base64url
	// segments of at least 16 characters keeps host names, version numbers, Go
	// package paths and other dotted identifiers such as
	// "openimsdk.protocol.constant.PlatformID" out of the mask: the header,
	// payload and signature of a real JWT are all far longer than 16 characters
	// (an HS256 signature alone is about 43 characters).
	extendedJWTSecretPattern = regexp.MustCompile(`\b[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)
)

type redactedError struct{ msg string }

func (e redactedError) Error() string { return e.msg }

// PushMessagesFields returns non-sensitive key/value pairs for a
// sdkws.PushMessages payload: the conversation count and IDs (the ID list is
// bounded by MaxLoggedClientMsgIDs), the total message count, the clientMsgID
// list (bounded by MaxLoggedClientMsgIDs) and whether each list was
// truncated. The messages, their content and their extensions are never
// returned.
func PushMessagesFields(m *sdkws.PushMessages) []any {
	if m == nil {
		return []any{
			"conversationCount", 0,
			"conversationIDs", []string{},
			"conversationIDsTruncated", false,
			"msgCount", 0,
			"clientMsgIDs", []string{},
			"clientMsgIDsTruncated", false,
		}
	}

	keySet := make(map[string]struct{}, len(m.Msgs)+len(m.NotificationMsgs))
	for id := range m.Msgs {
		keySet[id] = struct{}{}
	}
	for id := range m.NotificationMsgs {
		keySet[id] = struct{}{}
	}
	conversationIDs := make([]string, 0, len(keySet))
	for id := range keySet {
		conversationIDs = append(conversationIDs, id)
	}
	sort.Strings(conversationIDs)
	conversationCount := len(conversationIDs)

	msgCount := 0
	clientMsgIDs := make([]string, 0)
	clientMsgIDsTruncated := false
	collect := func(pull *sdkws.PullMsgs) {
		if pull == nil {
			return
		}
		for _, md := range pull.Msgs {
			msgCount++
			if len(clientMsgIDs) >= MaxLoggedClientMsgIDs {
				clientMsgIDsTruncated = true
				continue
			}
			if md == nil {
				clientMsgIDs = append(clientMsgIDs, "")
				continue
			}
			clientMsgIDs = append(clientMsgIDs, md.ClientMsgID)
		}
	}
	for _, id := range conversationIDs {
		collect(m.Msgs[id])
		collect(m.NotificationMsgs[id])
	}

	conversationIDsTruncated := conversationCount > MaxLoggedClientMsgIDs
	if conversationIDsTruncated {
		conversationIDs = conversationIDs[:MaxLoggedClientMsgIDs]
	}
	return []any{
		"conversationCount", conversationCount,
		"conversationIDs", conversationIDs,
		"conversationIDsTruncated", conversationIDsTruncated,
		"msgCount", msgCount,
		"clientMsgIDs", clientMsgIDs,
		"clientMsgIDsTruncated", clientMsgIDsTruncated,
	}
}

// GroupApplicationResponseReqFields returns non-sensitive key/value pairs for
// a group application response request: the request type name, the group ID,
// the applicant user ID, the handle result enumeration and the byte length of
// the handled message. The handled message text itself is never returned.
func GroupApplicationResponseReqFields(req *group.GroupApplicationResponseReq) []any {
	if req == nil {
		return []any{
			"reqType", "",
			"groupID", "",
			"fromUserID", "",
			"handleResult", int32(0),
			"handledMsgBytes", 0,
		}
	}
	return []any{
		"reqType", fmt.Sprintf("%T", req),
		"groupID", req.GroupID,
		"fromUserID", req.FromUserID,
		"handleResult", req.HandleResult,
		"handledMsgBytes", len(req.HandledMsg),
	}
}
