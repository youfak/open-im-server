// Copyright © 2023 OpenIM. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package outbox

// Envelope is the versioned, whitelist-only delivery payload of a task
// (ADR 0032 section 14.1, item 1; DEC-39).
//
// The outbox never stores an arbitrary MsgData. The whitelist is an upper
// bound, not a checklist: a field is listed here only when the consumer needs
// it to hand the message to the message queue. In particular the envelope
// carries no plaintext body, no ex or attachedInfo passthrough, no
// OfflinePushInfo text, no attachment key, no user private key, no session
// key, no atUserIDList, no acceptedTime, no serverMsgID and no seq:
//
//   - The body is end to end encrypted: Ciphertext is the opaque E2EE
//     envelope. This package never parses it and has no decryption capability.
//   - The acceptance time and the server message ID belong to the acceptance
//     ledger alone (DEC-35). A second copy here would be a second source of
//     truth, so they are deliberately absent: a publisher reads them from
//     Delivery.Record.
//   - The sequence number is assigned by the server at persistence time, after
//     delivery, so there is nothing to carry yet.
//
// The encoding is deterministic: the same Envelope always produces the same
// bytes, which is what EnvelopeDigest (SHA-256) is computed over. The format is
// a header (magic and version) followed by a strict, fixed-order sequence of
// tag/length/value fields:
//
//	magic   "OENV"            4 bytes
//	version uint32 big endian 4 bytes
//	field   tag(1) length(4) value(length)   length is uint32 big endian
//
// Every whitelist field is always present exactly once and in ascending tag
// order. An unknown tag, a missing tag, a duplicate tag, an out-of-order tag,
// a trailing byte or a non-canonical option order is refused by DecodeEnvelope:
// a payload outside the whitelist can never be decoded into an Envelope.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf8"
)

// EnvelopeVersion1 is the only envelope format version this package
// understands. A payload with any other version is refused, never guessed at.
const EnvelopeVersion1 uint32 = 1

// envelopeMagic identifies an encoded outbox envelope.
const envelopeMagic = "OENV"

// envelopeHeaderBytes is the fixed header: magic (4) plus version (4).
const envelopeHeaderBytes = 8

// envelopeFieldHeaderBytes is one field prefix: tag (1) plus length (4).
const envelopeFieldHeaderBytes = 5

// maxEnvelopeStringBytes bounds every identifier and option name, so the
// metadata overhead of an envelope is bounded independently of the ciphertext.
const maxEnvelopeStringBytes = 1024

// envelope field tags. A tag is the only way a field can be encoded, and there
// is no tag for a forbidden field, so a payload carrying one is rejected as an
// unknown (forbidden) field by DecodeEnvelope.
const (
	envelopeTagSendID      byte = 1
	envelopeTagClientMsgID byte = 2
	envelopeTagRecvID      byte = 3
	envelopeTagGroupID     byte = 4
	envelopeTagSessionType byte = 5
	envelopeTagContentType byte = 6
	envelopeTagOptions     byte = 7
	envelopeTagSendTime    byte = 8
	envelopeTagCiphertext  byte = 9
)

// envelopeSessionType* mirror the OpenIM session type values the consumer
// uses when it reconstructs the routing of the delivered message. They are
// repeated here as constants because this package must not import the OpenIM
// message protocol (no sdkws, no protobuf).
const (
	envelopeSessionSingle     int32 = 1 // OpenIM SingleChatType
	envelopeSessionGroupWrite int32 = 2 // OpenIM WriteGroupChatType
	envelopeSessionGroupRead  int32 = 3 // OpenIM ReadGroupChatType
)

// allowedEnvelopeOptions is the necessary subset of MsgData.Options this
// package is willing to carry: the delivery and synchronisation switches of an
// OpenIM message (pkg/constant of the SDK Core). None of them is content and
// none of them is a key. Any other option name is refused fail closed: an
// unknown switch must never be smuggled through the outbox, and a client must
// never be able to widen the whitelist by inventing one (DEC-39).
var allowedEnvelopeOptions = map[string]struct{}{
	"history":                  {},
	"persistent":               {},
	"unreadCount":              {},
	"conversationUpdate":       {},
	"offlinePush":              {},
	"senderSync":               {},
	"notPrivate":               {},
	"senderConversationUpdate": {},
}

// Envelope errors. Every one of them is also wrapped together with
// ErrInvalidRequest, because a malformed envelope is a malformed request that
// writes nothing.
var (
	// ErrInvalidEnvelope means the envelope is missing a required field, has
	// a field of the wrong shape or fails a routing rule.
	ErrInvalidEnvelope = errors.New("outbox: invalid envelope")
	// ErrEnvelopeVersion means the envelope declares a format version this
	// package does not understand. It is refused, never guessed at.
	ErrEnvelopeVersion = errors.New("outbox: unsupported envelope version")
	// ErrEnvelopeField means the encoded envelope carries a field outside the
	// whitelist (an unknown tag or an unknown option).
	ErrEnvelopeField = errors.New("outbox: forbidden or unknown envelope field")
	// ErrEnvelopeSize means the encoded envelope exceeds MaxEnvelopeBytes. It
	// is refused instead of being truncated.
	ErrEnvelopeSize = errors.New("outbox: envelope exceeds the size limit")
)

func invalidEnvelope(detail string) error {
	return fmt.Errorf("%w: %w: %s", ErrInvalidRequest, ErrInvalidEnvelope, detail)
}

func unsupportedEnvelopeVersion(version uint32) error {
	return fmt.Errorf("%w: %w: %w: %d", ErrInvalidRequest, ErrInvalidEnvelope, ErrEnvelopeVersion, version)
}

func forbiddenEnvelopeField(detail string) error {
	return fmt.Errorf("%w: %w: %w: %s", ErrInvalidRequest, ErrInvalidEnvelope, ErrEnvelopeField, detail)
}

func oversizedEnvelope(size int) error {
	return fmt.Errorf("%w: %w: %w: %d bytes exceeds %d", ErrInvalidRequest, ErrInvalidEnvelope, ErrEnvelopeSize, size, MaxEnvelopeBytes)
}

// Envelope is the only payload a delivery task stores. The fields are the
// complete whitelist; a field that is not listed here cannot be carried.
type Envelope struct {
	// Version is the envelope format version. It must be EnvelopeVersion1.
	Version uint32

	// SendID and ClientMsgID are the stable message identity. They must equal
	// the business key at enqueue time, so they cannot drift into a second
	// source of truth for the identity.
	SendID      string
	ClientMsgID string

	// RecvID and GroupID are the routing metadata: exactly one of them is set,
	// depending on SessionType.
	RecvID  string
	GroupID string

	// SessionType, ContentType and Options are the remaining routing metadata
	// the consumer needs to reconstruct the delivered message. Options is
	// limited to the allowedEnvelopeOptions whitelist.
	SessionType int32
	ContentType int32
	Options     map[string]bool

	// SendTime is the only lifecycle information delivery needs: the sender
	// declared send time, preserved so the delivered message keeps its
	// historical SendTime semantics. It is never the acceptance time; the
	// authoritative acceptance time comes from Delivery.Record (DEC-35).
	SendTime int64

	// Ciphertext is the opaque E2EE ciphertext envelope. It is never parsed,
	// rewritten or decrypted here.
	Ciphertext []byte
}

// Clone returns a deep copy, so a stored task can never be changed through a
// value that was handed out.
func (e Envelope) Clone() Envelope {
	cloned := e
	if len(e.Ciphertext) > 0 {
		cloned.Ciphertext = append([]byte(nil), e.Ciphertext...)
	} else {
		cloned.Ciphertext = nil
	}
	if len(e.Options) > 0 {
		cloned.Options = make(map[string]bool, len(e.Options))
		for name, enabled := range e.Options {
			cloned.Options[name] = enabled
		}
	} else {
		cloned.Options = nil
	}
	return cloned
}

// IsZero reports whether the envelope carries no field at all, which is the
// state of a task whose envelope was cleared after a terminal transition.
func (e Envelope) IsZero() bool {
	return e.Version == 0 &&
		e.SendID == "" &&
		e.ClientMsgID == "" &&
		e.RecvID == "" &&
		e.GroupID == "" &&
		e.SessionType == 0 &&
		e.ContentType == 0 &&
		len(e.Options) == 0 &&
		e.SendTime == 0 &&
		len(e.Ciphertext) == 0
}

// Equal reports whether two envelopes carry the same whitelist values. An
// absent option map and an empty option map are the same: an empty option set
// is encoded as no option entry and decodes back as an absent map.
func (e Envelope) Equal(other Envelope) bool {
	if e.Version != other.Version ||
		e.SendID != other.SendID ||
		e.ClientMsgID != other.ClientMsgID ||
		e.RecvID != other.RecvID ||
		e.GroupID != other.GroupID ||
		e.SessionType != other.SessionType ||
		e.ContentType != other.ContentType ||
		e.SendTime != other.SendTime ||
		!bytes.Equal(e.Ciphertext, other.Ciphertext) {
		return false
	}
	if len(e.Options) != len(other.Options) {
		return false
	}
	for name, enabled := range e.Options {
		otherEnabled, ok := other.Options[name]
		if !ok || otherEnabled != enabled {
			return false
		}
	}
	return true
}

// Encode returns the canonical, deterministic encoding of the envelope. The
// same Envelope always encodes to the same bytes, which is what
// EnvelopeDigest is computed over. Encode does not validate; call Validate or
// DecodeEnvelope for that.
func (e Envelope) Encode() []byte {
	buf := make([]byte, 0, envelopeHeaderBytes+64+len(e.Ciphertext))
	buf = append(buf, envelopeMagic...)
	buf = binary.BigEndian.AppendUint32(buf, e.Version)
	buf = appendEnvelopeField(buf, envelopeTagSendID, []byte(e.SendID))
	buf = appendEnvelopeField(buf, envelopeTagClientMsgID, []byte(e.ClientMsgID))
	buf = appendEnvelopeField(buf, envelopeTagRecvID, []byte(e.RecvID))
	buf = appendEnvelopeField(buf, envelopeTagGroupID, []byte(e.GroupID))

	var scalar [8]byte
	binary.BigEndian.PutUint32(scalar[:4], uint32(e.SessionType))
	buf = appendEnvelopeField(buf, envelopeTagSessionType, scalar[:4])
	binary.BigEndian.PutUint32(scalar[:4], uint32(e.ContentType))
	buf = appendEnvelopeField(buf, envelopeTagContentType, scalar[:4])
	buf = appendEnvelopeField(buf, envelopeTagOptions, encodeEnvelopeOptions(e.Options))
	binary.BigEndian.PutUint64(scalar[:], uint64(e.SendTime))
	buf = appendEnvelopeField(buf, envelopeTagSendTime, scalar[:])
	buf = appendEnvelopeField(buf, envelopeTagCiphertext, e.Ciphertext)
	return buf
}

func appendEnvelopeField(dst []byte, tag byte, value []byte) []byte {
	dst = append(dst, tag)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(value)))
	return append(dst, value...)
}

// encodeEnvelopeOptions encodes the option switches in ascending name order,
// so the encoding of a map never depends on map iteration order. Each entry is
// a uint32 name length, the name bytes and one byte 0/1.
func encodeEnvelopeOptions(options map[string]bool) []byte {
	if len(options) == 0 {
		return nil
	}
	names := make([]string, 0, len(options))
	for name := range options {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf []byte
	for _, name := range names {
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(name)))
		buf = append(buf, name...)
		var enabled byte
		if options[name] {
			enabled = 1
		}
		buf = append(buf, enabled)
	}
	return buf
}

// DecodeEnvelope parses an encoded envelope and validates it fail closed. A
// payload with an unknown version, an unknown (forbidden) field, a missing or
// reordered field, a malformed field or a non-canonical encoding is refused.
func DecodeEnvelope(data []byte) (Envelope, error) {
	if len(data) > MaxEnvelopeBytes {
		return Envelope{}, oversizedEnvelope(len(data))
	}
	if len(data) < envelopeHeaderBytes {
		return Envelope{}, invalidEnvelope("shorter than the envelope header")
	}
	if string(data[:4]) != envelopeMagic {
		return Envelope{}, invalidEnvelope("bad envelope magic")
	}
	version := binary.BigEndian.Uint32(data[4:envelopeHeaderBytes])
	if version != EnvelopeVersion1 {
		return Envelope{}, unsupportedEnvelopeVersion(version)
	}
	var env Envelope
	env.Version = version
	rest := data[envelopeHeaderBytes:]
	expected := envelopeTagSendID
	for len(rest) > 0 {
		if len(rest) < envelopeFieldHeaderBytes {
			return Envelope{}, invalidEnvelope("truncated field header")
		}
		tag := rest[0]
		length := binary.BigEndian.Uint32(rest[1:envelopeFieldHeaderBytes])
		rest = rest[envelopeFieldHeaderBytes:]
		if tag < envelopeTagSendID || tag > envelopeTagCiphertext {
			return Envelope{}, forbiddenEnvelopeField("tag " + strconv.Itoa(int(tag)))
		}
		if tag != expected {
			return Envelope{}, invalidEnvelope("missing, duplicate or out-of-order field tag " + strconv.Itoa(int(tag)))
		}
		if uint64(length) > uint64(len(rest)) {
			return Envelope{}, invalidEnvelope("field exceeds the envelope payload")
		}
		value := rest[:length]
		rest = rest[length:]
		switch tag {
		case envelopeTagSendID:
			env.SendID = string(value)
		case envelopeTagClientMsgID:
			env.ClientMsgID = string(value)
		case envelopeTagRecvID:
			env.RecvID = string(value)
		case envelopeTagGroupID:
			env.GroupID = string(value)
		case envelopeTagSessionType:
			if len(value) != 4 {
				return Envelope{}, invalidEnvelope("sessionType must be 4 bytes")
			}
			env.SessionType = int32(binary.BigEndian.Uint32(value))
		case envelopeTagContentType:
			if len(value) != 4 {
				return Envelope{}, invalidEnvelope("contentType must be 4 bytes")
			}
			env.ContentType = int32(binary.BigEndian.Uint32(value))
		case envelopeTagOptions:
			options, err := decodeEnvelopeOptions(value)
			if err != nil {
				return Envelope{}, err
			}
			env.Options = options
		case envelopeTagSendTime:
			if len(value) != 8 {
				return Envelope{}, invalidEnvelope("sendTime must be 8 bytes")
			}
			env.SendTime = int64(binary.BigEndian.Uint64(value))
		case envelopeTagCiphertext:
			env.Ciphertext = append([]byte(nil), value...)
		}
		expected++
	}
	if expected != envelopeTagCiphertext+1 {
		return Envelope{}, invalidEnvelope("the envelope is missing a whitelist field")
	}
	if err := env.Validate(); err != nil {
		return Envelope{}, err
	}
	if !bytes.Equal(env.Encode(), data) {
		return Envelope{}, invalidEnvelope("the encoding is not canonical")
	}
	return env, nil
}

// decodeEnvelopeOptions parses the option entries of the options field. The
// entries must be in strictly ascending name order, which both rejects a
// non-canonical order and catches a duplicate name.
func decodeEnvelopeOptions(value []byte) (map[string]bool, error) {
	if len(value) == 0 {
		return nil, nil
	}
	var options map[string]bool
	previous := ""
	first := true
	for len(value) > 0 {
		if len(value) < 4 {
			return nil, invalidEnvelope("truncated option name length")
		}
		nameLen := binary.BigEndian.Uint32(value[:4])
		value = value[4:]
		if nameLen == 0 || nameLen > maxEnvelopeStringBytes || uint64(nameLen)+1 > uint64(len(value)) {
			return nil, invalidEnvelope("malformed option entry")
		}
		name := string(value[:nameLen])
		value = value[nameLen:]
		enabled := value[0]
		value = value[1:]
		if enabled > 1 {
			return nil, invalidEnvelope("an option value must be 0 or 1")
		}
		if _, ok := allowedEnvelopeOptions[name]; !ok {
			return nil, forbiddenEnvelopeField("option " + strconv.Quote(name))
		}
		if !first && name <= previous {
			return nil, invalidEnvelope("option entries must be in strictly ascending order")
		}
		first = false
		previous = name
		if options == nil {
			options = make(map[string]bool)
		}
		options[name] = enabled == 1
	}
	return options, nil
}

// Validate enforces the whitelist rules fail closed. A returned error means
// the envelope must not be enqueued or published.
func (e Envelope) Validate() error {
	if e.Version != EnvelopeVersion1 {
		return unsupportedEnvelopeVersion(e.Version)
	}
	if err := validateEnvelopeString("sendID", e.SendID, true); err != nil {
		return err
	}
	if err := validateEnvelopeString("clientMsgID", e.ClientMsgID, true); err != nil {
		return err
	}
	if err := validateEnvelopeString("recvID", e.RecvID, false); err != nil {
		return err
	}
	if err := validateEnvelopeString("groupID", e.GroupID, false); err != nil {
		return err
	}
	switch e.SessionType {
	case envelopeSessionSingle:
		if e.RecvID == "" {
			return invalidEnvelope("a single chat envelope requires recvID")
		}
		if e.GroupID != "" {
			return invalidEnvelope("a single chat envelope must not carry groupID")
		}
	case envelopeSessionGroupWrite, envelopeSessionGroupRead:
		if e.GroupID == "" {
			return invalidEnvelope("a group envelope requires groupID")
		}
		if e.RecvID != "" {
			return invalidEnvelope("a group envelope must not carry recvID")
		}
	default:
		return invalidEnvelope("unsupported sessionType " + strconv.Itoa(int(e.SessionType)))
	}
	if e.ContentType <= 0 {
		return invalidEnvelope("contentType must be positive")
	}
	if err := validateEnvelopeOptions(e.Options); err != nil {
		return err
	}
	if e.SendTime <= 0 {
		return invalidEnvelope("sendTime must be positive")
	}
	if len(e.Ciphertext) == 0 {
		return invalidEnvelope("the ciphertext is empty")
	}
	if len(e.Ciphertext) > MaxEnvelopeBytes {
		return oversizedEnvelope(len(e.Ciphertext))
	}
	if encoded := len(e.Encode()); encoded > MaxEnvelopeBytes {
		return oversizedEnvelope(encoded)
	}
	return nil
}

func validateEnvelopeString(field, value string, required bool) error {
	if required && value == "" {
		return invalidEnvelope(field + " is required")
	}
	if len(value) > maxEnvelopeStringBytes {
		return invalidEnvelope(field + " is too long")
	}
	if !utf8.ValidString(value) {
		return invalidEnvelope(field + " is not valid UTF-8")
	}
	return nil
}

func validateEnvelopeOptions(options map[string]bool) error {
	for name := range options {
		if _, ok := allowedEnvelopeOptions[name]; !ok {
			return forbiddenEnvelopeField("option " + strconv.Quote(name))
		}
	}
	return nil
}

// validateEnvelopeForKey validates an envelope and requires its stable message
// identity to equal the business key, so the envelope can never disagree with
// the key it is stored under.
func validateEnvelopeForKey(key Key, env Envelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	if env.SendID != key.SendID || env.ClientMsgID != key.ClientMsgID {
		return invalidEnvelope("the envelope identity does not match the business key")
	}
	return nil
}

// validateTaskEnvelope re-validates the stored envelope of a task right before
// it is handed to the publisher: the envelope must still satisfy the whitelist
// rules and its canonical encoding must still match the digest the acceptance
// ledger recorded. Anything else fails closed and nothing is published.
func validateTaskEnvelope(task *Task) error {
	if task == nil {
		return invalidEnvelope("the task is nil")
	}
	if err := validateEnvelopeForKey(task.Key, task.Envelope); err != nil {
		return err
	}
	if envelopeDigest(task.Envelope.Encode()) != task.EnvelopeDigest {
		return invalidEnvelope("the stored envelope does not match its digest")
	}
	return nil
}
