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

// This file asserts the whitelist contract of the delivery envelope
// (ADR 0032 section 14.1, DEC-39): only the whitelisted fields can be carried,
// the encoding is canonical and deterministic, unknown versions and forbidden
// fields are refused fail closed, and the outbox package never touches the
// message protocol or any key material.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

func groupTestEnvelopeFor(key Key, ciphertext string) Envelope {
	return Envelope{
		Version:     EnvelopeVersion1,
		SendID:      key.SendID,
		ClientMsgID: key.ClientMsgID,
		GroupID:     "group-1",
		SessionType: envelopeSessionGroupWrite,
		ContentType: 101,
		Options: map[string]bool{
			"history":            true,
			"persistent":         true,
			"offlinePush":        false,
			"senderSync":         true,
			"conversationUpdate": false,
		},
		SendTime:   1700000000000,
		Ciphertext: []byte(ciphertext),
	}
}

// A valid envelope must survive a round trip and encode to exactly the same
// bytes every time, because EnvelopeDigest is computed over the encoding.
func TestEnvelopeRoundTripAndDeterministicEncoding(t *testing.T) {
	key := testKey("m1")
	envelopes := []Envelope{
		testEnvelopeFor(key, "ciphertext-1"),
		groupTestEnvelopeFor(key, "ciphertext-group"),
		func() Envelope {
			envelope := testEnvelopeFor(key, "ciphertext-empty-options")
			envelope.Options = map[string]bool{}
			return envelope
		}(),
		func() Envelope {
			envelope := testEnvelopeFor(key, "ciphertext-binary")
			envelope.Ciphertext = []byte{0, 1, 2, 255, 254, 10, 13}
			return envelope
		}(),
	}
	for i, envelope := range envelopes {
		if err := envelope.Validate(); err != nil {
			t.Fatalf("case %d: a valid envelope must validate, got %v", i, err)
		}
		encoded := envelope.Encode()
		for round := 0; round < 20; round++ {
			if again := envelope.Encode(); !bytes.Equal(encoded, again) {
				t.Fatalf("case %d round %d: the encoding must be deterministic", i, round)
			}
		}
		decoded, err := DecodeEnvelope(encoded)
		if err != nil {
			t.Fatalf("case %d: decoding a valid envelope failed: %v", i, err)
		}
		if !decoded.Equal(envelope) {
			t.Fatalf("case %d: a decoded envelope must equal the original, got %+v want %+v", i, decoded, envelope)
		}
		if !bytes.Equal(decoded.Encode(), encoded) {
			t.Fatalf("case %d: re-encoding a decoded envelope must be identical", i)
		}
		if got, want := envelopeDigest(decoded.Encode()), envelopeDigest(encoded); got != want {
			t.Fatalf("case %d: the digest must be stable across a round trip, got %q want %q", i, got, want)
		}
	}
}

// The option map must not make the encoding depend on Go map iteration order.
func TestEnvelopeOptionsEncodeInCanonicalOrder(t *testing.T) {
	envelope := groupTestEnvelopeFor(testKey("m1"), "ciphertext-1")
	first := envelope.Encode()
	for round := 0; round < 50; round++ {
		shuffled := envelope.Clone()
		// Rebuild the map so its iteration order differs from the original.
		shuffled.Options = map[string]bool{}
		for name, enabled := range envelope.Options {
			shuffled.Options[name] = enabled
		}
		if !bytes.Equal(first, shuffled.Encode()) {
			t.Fatalf("round %d: option encoding must not depend on map iteration order", round)
		}
	}
}

// The struct is the whitelist: a field outside it cannot be carried at all.
func TestEnvelopeCarriesOnlyWhitelistedFields(t *testing.T) {
	typ := reflect.TypeOf(Envelope{})
	want := []string{
		"Version", "SendID", "ClientMsgID", "RecvID", "GroupID",
		"SessionType", "ContentType", "Options", "SendTime", "Ciphertext",
	}
	if typ.NumField() != len(want) {
		t.Fatalf("an envelope must have exactly %d fields, got %d", len(want), typ.NumField())
	}
	for i, name := range want {
		if field := typ.Field(i); field.Name != name {
			t.Fatalf("field %d must be %s, got %s", i, name, field.Name)
		}
	}
	forbidden := []string{
		"Content", "Ex", "AttachedInfo", "OfflinePushInfo", "AtUserIDList",
		"AcceptedTime", "ServerMsgID", "Seq", "PrivateKey", "SessionKey",
		"AttachmentKey", "Plaintext", "Key", "MsgData",
	}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		for _, banned := range forbidden {
			if name == banned {
				t.Fatalf("an envelope must not carry the forbidden field %q", name)
			}
		}
		lower := strings.ToLower(name)
		for _, fragment := range []string{"accept", "servermsg", "secret", "private", "attachmentkey", "sessionkey", "plaintext"} {
			if strings.Contains(lower, fragment) {
				t.Fatalf("an envelope must not carry %q: the name mentions %q", name, fragment)
			}
		}
	}
	for _, banned := range forbidden {
		if _, ok := allowedEnvelopeOptions[strings.ToLower(banned)]; ok {
			t.Fatalf("the option whitelist must not accept the forbidden name %q", banned)
		}
	}
}

// A payload outside the whitelist must never decode into an Envelope.
func TestDecodeEnvelopeRejectsForbiddenAndMalformedFields(t *testing.T) {
	envelope := testEnvelopeFor(testKey("m1"), "ciphertext-1")
	encoded := envelope.Encode()
	fields := splitRawEnvelopeFields(t, encoded)
	header := encoded[:envelopeHeaderBytes]

	join := func(fields [][]byte) []byte {
		out := append([]byte(nil), header...)
		for _, field := range fields {
			out = append(out, field...)
		}
		return out
	}
	copyFields := func() [][]byte {
		out := make([][]byte, len(fields))
		for i, field := range fields {
			out[i] = append([]byte(nil), field...)
		}
		return out
	}

	cases := []struct {
		name   string
		raw    []byte
		target error
	}{
		{
			name:   "unknown field tag appended",
			raw:    append(append([]byte(nil), encoded...), rawEnvelopeField(10, []byte("body"))...),
			target: ErrEnvelopeField,
		},
		{
			name:   "zero field tag",
			raw:    append(append([]byte(nil), encoded...), rawEnvelopeField(0, []byte("x"))...),
			target: ErrEnvelopeField,
		},
		{
			name: "missing sendTime field",
			raw: func() []byte {
				f := copyFields()
				return join(append(f[:7], f[8]))
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "missing ciphertext field",
			raw: func() []byte {
				f := copyFields()
				return join(f[:len(f)-1])
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "duplicate field",
			raw: func() []byte {
				f := copyFields()
				return join(append(f, f[0]))
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "out of order fields",
			raw: func() []byte {
				f := copyFields()
				f[2], f[3] = f[3], f[2]
				return join(f)
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "sessionType of the wrong width",
			raw: func() []byte {
				f := copyFields()
				f[4] = rawEnvelopeField(envelopeTagSessionType, []byte{1, 2, 3})
				return join(f)
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "forbidden option name",
			raw: func() []byte {
				f := copyFields()
				f[6] = rawEnvelopeField(envelopeTagOptions, rawEnvelopeOption("content", true))
				return join(f)
			}(),
			target: ErrEnvelopeField,
		},
		{
			name: "non canonical option order",
			raw: func() []byte {
				f := copyFields()
				raw := append(rawEnvelopeOption("senderSync", true), rawEnvelopeOption("history", true)...)
				f[6] = rawEnvelopeField(envelopeTagOptions, raw)
				return join(f)
			}(),
			target: ErrInvalidEnvelope,
		},
		{
			name: "unknown version",
			raw: func() []byte {
				raw := append([]byte(nil), encoded...)
				binary.BigEndian.PutUint32(raw[4:envelopeHeaderBytes], EnvelopeVersion1+1)
				return raw
			}(),
			target: ErrEnvelopeVersion,
		},
		{
			name: "zero version",
			raw: func() []byte {
				raw := append([]byte(nil), encoded...)
				binary.BigEndian.PutUint32(raw[4:envelopeHeaderBytes], 0)
				return raw
			}(),
			target: ErrEnvelopeVersion,
		},
		{
			name:   "bad magic",
			raw:    append([]byte("XXXX"), encoded[4:]...),
			target: ErrInvalidEnvelope,
		},
		{
			name:   "truncated header",
			raw:    encoded[:3],
			target: ErrInvalidEnvelope,
		},
	}
	for _, tc := range cases {
		_, err := DecodeEnvelope(tc.raw)
		if err == nil {
			t.Fatalf("%s: decoding must fail closed", tc.name)
		}
		if !errors.Is(err, tc.target) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.target, err)
		}
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: an invalid envelope must also be ErrInvalidRequest, got %v", tc.name, err)
		}
	}
}

// Semantic validation is fail closed too: a missing or contradictory field is
// refused, never silently repaired.
func TestEnvelopeValidateRejectsMissingOrContradictoryFields(t *testing.T) {
	key := testKey("m1")
	base := testEnvelopeFor(key, "ciphertext-1")
	cases := []struct {
		name   string
		mutate func(*Envelope)
		target error
	}{
		{"unknown version", func(e *Envelope) { e.Version = 7 }, ErrEnvelopeVersion},
		{"zero version", func(e *Envelope) { e.Version = 0 }, ErrEnvelopeVersion},
		{"missing send id", func(e *Envelope) { e.SendID = "" }, ErrInvalidEnvelope},
		{"missing client message id", func(e *Envelope) { e.ClientMsgID = "" }, ErrInvalidEnvelope},
		{"missing single chat recv id", func(e *Envelope) { e.RecvID = "" }, ErrInvalidEnvelope},
		{"single chat carrying a group id", func(e *Envelope) { e.GroupID = "g1" }, ErrInvalidEnvelope},
		{"group chat missing group id", func(e *Envelope) {
			e.SessionType = envelopeSessionGroupRead
			e.RecvID = ""
		}, ErrInvalidEnvelope},
		{"group chat carrying a recv id", func(e *Envelope) {
			e.SessionType = envelopeSessionGroupRead
			e.GroupID = "g1"
		}, ErrInvalidEnvelope},
		{"unsupported session type", func(e *Envelope) { e.SessionType = 99 }, ErrInvalidEnvelope},
		{"zero content type", func(e *Envelope) { e.ContentType = 0 }, ErrInvalidEnvelope},
		{"zero send time", func(e *Envelope) { e.SendTime = 0 }, ErrInvalidEnvelope},
		{"negative send time", func(e *Envelope) { e.SendTime = -1 }, ErrInvalidEnvelope},
		{"empty ciphertext", func(e *Envelope) { e.Ciphertext = nil }, ErrInvalidEnvelope},
		{"invalid utf-8 send id", func(e *Envelope) { e.SendID = string([]byte{0xff, 0xfe}) }, ErrInvalidEnvelope},
		{"overlong recv id", func(e *Envelope) { e.RecvID = strings.Repeat("r", maxEnvelopeStringBytes+1) }, ErrInvalidEnvelope},
		{"forbidden option name", func(e *Envelope) { e.Options = map[string]bool{"content": true} }, ErrEnvelopeField},
		{"forbidden ex option", func(e *Envelope) { e.Options = map[string]bool{"ex": true} }, ErrEnvelopeField},
	}
	for _, tc := range cases {
		envelope := base.Clone()
		tc.mutate(&envelope)
		err := envelope.Validate()
		if err == nil {
			t.Fatalf("%s: validation must fail closed", tc.name)
		}
		if !errors.Is(err, tc.target) {
			t.Fatalf("%s: expected %v, got %v", tc.name, tc.target, err)
		}
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: validation must also wrap ErrInvalidRequest, got %v", tc.name, err)
		}
		// A payload that is invalid in memory must not decode either.
		if _, err := DecodeEnvelope(envelope.Encode()); !errors.Is(err, tc.target) {
			t.Fatalf("%s: the encoding must be refused on decode too, got %v", tc.name, err)
		}
	}
}

// The encoded envelope, header and metadata included, is bounded by
// MaxEnvelopeBytes. An envelope at the limit is accepted whole; one byte more
// is refused instead of truncated.
func TestEnvelopeSizeLimitIsEnforced(t *testing.T) {
	key := testKey("m1")
	atLimit := envelopeOfEncodedSize(t, key, MaxEnvelopeBytes)
	if err := atLimit.Validate(); err != nil {
		t.Fatalf("an envelope at the size limit must be valid, got %v", err)
	}
	if got := len(atLimit.Encode()); got != MaxEnvelopeBytes {
		t.Fatalf("the helper must build an envelope of exactly %d bytes, got %d", MaxEnvelopeBytes, got)
	}
	decoded, err := DecodeEnvelope(atLimit.Encode())
	if err != nil || !decoded.Equal(atLimit) {
		t.Fatalf("an envelope at the size limit must round trip: %v", err)
	}

	overLimit := atLimit.Clone()
	overLimit.Ciphertext = append(overLimit.Ciphertext, 0)
	if err := overLimit.Validate(); !errors.Is(err, ErrEnvelopeSize) {
		t.Fatalf("an oversized envelope must be ErrEnvelopeSize, got %v", err)
	}
	if _, err := DecodeEnvelope(make([]byte, MaxEnvelopeBytes+1)); !errors.Is(err, ErrEnvelopeSize) {
		t.Fatalf("decoding an oversized payload must be ErrEnvelopeSize, got %v", err)
	}

	box := newTestOutbox(t)
	if _, err := box.Enqueue(context.Background(), EnqueueRequest{Key: key, Envelope: overLimit, NowMs: 1000}); !errors.Is(err, ErrInvalidRequest) || !errors.Is(err, ErrEnvelopeSize) {
		t.Fatalf("an oversized envelope must be refused at enqueue, got %v", err)
	}
	if pending, err := box.CountPending(context.Background()); err != nil || pending != 0 {
		t.Fatalf("a refused oversized enqueue must write nothing, got %d (%v)", pending, err)
	}
}

// Every backend refuses an envelope outside the whitelist without writing
// anything: the validation is part of the storage contract, not of one
// implementation.
func TestOutboxRejectsInvalidEnvelopes(t *testing.T) {
	for _, backend := range contractBackends(t) {
		t.Run(backend.name, func(t *testing.T) {
			box := backend.open(t)
			key := testKey("invalid")
			cases := []struct {
				name     string
				envelope Envelope
				target   error
			}{
				{"unknown version", func() Envelope { e := testEnvelopeFor(key, "c"); e.Version = 2; return e }(), ErrEnvelopeVersion},
				{"forbidden option", func() Envelope {
					e := testEnvelopeFor(key, "c")
					e.Options = map[string]bool{"content": true}
					return e
				}(), ErrEnvelopeField},
				{"empty ciphertext", func() Envelope { e := testEnvelopeFor(key, "c"); e.Ciphertext = nil; return e }(), ErrInvalidEnvelope},
				{"empty identity", func() Envelope { e := testEnvelopeFor(key, "c"); e.SendID = ""; return e }(), ErrInvalidEnvelope},
				{"identity mismatch", func() Envelope {
					e := testEnvelopeFor(key, "c")
					e.ClientMsgID = "another-message"
					return e
				}(), ErrInvalidEnvelope},
				{"oversized", envelopeOfEncodedSize(t, key, MaxEnvelopeBytes+1), ErrEnvelopeSize},
			}
			for _, tc := range cases {
				_, err := box.Enqueue(context.Background(), EnqueueRequest{Key: key, Envelope: tc.envelope, NowMs: 1000})
				if err == nil {
					t.Fatalf("%s: enqueue must fail closed", tc.name)
				}
				if !errors.Is(err, ErrInvalidRequest) || !errors.Is(err, tc.target) {
					t.Fatalf("%s: expected ErrInvalidRequest and %v, got %v", tc.name, tc.target, err)
				}
			}
			if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a refused enqueue must write nothing, got %v", err)
			}
			if pending, err := box.CountPending(context.Background()); err != nil || pending != 0 {
				t.Fatalf("a refused enqueue must leave no pending task, got %d (%v)", pending, err)
			}
		})
	}
}

// A submission with an invalid envelope writes nothing, accepts nothing and
// publishes nothing.
func TestDriverRejectsInvalidEnvelopesBeforeWriting(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	cases := []struct {
		name     string
		envelope Envelope
		target   error
	}{
		{"unknown version", func() Envelope { e := testEnvelopeFor(key, "c"); e.Version = 3; return e }(), ErrEnvelopeVersion},
		{"forbidden option", func() Envelope {
			e := testEnvelopeFor(key, "c")
			e.Options = map[string]bool{"atUserIDList": true}
			return e
		}(), ErrEnvelopeField},
		{"identity mismatch", func() Envelope {
			e := testEnvelopeFor(key, "c")
			e.SendID = "someone-else"
			return e
		}(), ErrInvalidEnvelope},
		{"oversized", envelopeOfEncodedSize(t, key, MaxEnvelopeBytes+1), ErrEnvelopeSize},
	}
	for _, tc := range cases {
		_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: tc.envelope, NowMs: 1000})
		if !errors.Is(err, ErrInvalidRequest) || !errors.Is(err, tc.target) {
			t.Fatalf("%s: expected ErrInvalidRequest and %v, got %v", tc.name, tc.target, err)
		}
	}
	if publisher.count() != 0 {
		t.Fatalf("an invalid submission must publish nothing, got %d", publisher.count())
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an invalid submission must write nothing, got %v", err)
	}
	if _, err := ledger.Get(context.Background(), key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("an invalid submission must not accept anything, got %v", err)
	}
}

// The stored envelope is re-validated right before publishing: a task whose
// stored envelope carries a forbidden field must never reach the publisher.
type corruptingEnvelopeOutbox struct {
	Outbox
}

func corruptStoredEnvelope(task *Task) *Task {
	task.Envelope.Options = map[string]bool{"content": true}
	return task
}

func (b *corruptingEnvelopeOutbox) Get(ctx context.Context, key Key) (*Task, error) {
	task, err := b.Outbox.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	return corruptStoredEnvelope(task), nil
}

func (b *corruptingEnvelopeOutbox) ClaimDue(ctx context.Context, nowMs, leaseMs int64, owner string, limit int) ([]*Task, error) {
	tasks, err := b.Outbox.ClaimDue(ctx, nowMs, leaseMs, owner, limit)
	if err != nil {
		return nil, err
	}
	for _, task := range tasks {
		corruptStoredEnvelope(task)
	}
	return tasks, nil
}

func TestPublishRevalidatesTheStoredEnvelope(t *testing.T) {
	base := newTestOutbox(t)
	box := &corruptingEnvelopeOutbox{Outbox: base}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, base, key, envelope, 1000)

	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if !errors.Is(err, ErrEnvelopeField) {
		t.Fatalf("a forbidden stored field must be refused before publishing, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a corrupted stored envelope must never be published, got %d", publisher.count())
	}
	task := mustGet(t, base, key)
	if task.State != StatePending || task.Envelope.IsZero() {
		t.Fatalf("the task must stay pending with its envelope, got %q/%v", task.State, task.Envelope.IsZero())
	}
	if task.PublishStartedAt != 0 {
		t.Fatalf("a refused publish must not record a publish start, got %d", task.PublishStartedAt)
	}
}

func TestRecoverDoesNotPublishACorruptedStoredEnvelope(t *testing.T) {
	base := newTestOutbox(t)
	box := &corruptingEnvelopeOutbox{Outbox: base}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	mustEnqueue(t, base, key, testEnvelopeFor(key, "ciphertext-1"), 1000)

	report, err := driver.Recover(context.Background(), 1000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	assertRecoverInvariant(t, report)
	if report.Scanned != 1 || report.Failed != 1 || report.Published != 0 || report.Cancelled != 0 ||
		report.Skipped != 0 || report.Retried != 0 || report.Duplicated != 0 {
		t.Fatalf("a corrupted stored envelope must be counted as failed, got %+v", report)
	}
	if publisher.count() != 0 {
		t.Fatalf("a corrupted stored envelope must never be published, got %d", publisher.count())
	}
}

// The outbox package must stay free of the message protocol and of any
// decryption capability: the envelope is an opaque ciphertext payload, never
// a serialized MsgData.
func TestOutboxPackageStaysFreeOfTheMessageProtocolAndKeys(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read the package directory: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imported := range file.Imports {
			path := strings.Trim(imported.Path.Value, "\"")
			lower := strings.ToLower(path)
			for _, banned := range []string{"sdkws", "protobuf", "openimsdk/protocol"} {
				if strings.Contains(lower, banned) {
					t.Fatalf("%s must not import %q: the outbox must stay free of the message protocol", name, path)
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.Ident:
				lower := strings.ToLower(n.Name)
				if n.Name == "MsgData" {
					t.Fatalf("%s must not reference MsgData", name)
				}
				for _, banned := range []string{"decrypt", "privatekey", "sessionkey", "attachmentkey"} {
					if strings.Contains(lower, banned) {
						t.Fatalf("%s must not reference key material or decryption: %s", name, n.Name)
					}
				}
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "proto" && (n.Sel.Name == "Marshal" || n.Sel.Name == "Unmarshal") {
					t.Fatalf("%s must not call proto.%s", name, n.Sel.Name)
				}
			}
			return true
		})
	}
}

func rawEnvelopeField(tag byte, value []byte) []byte {
	out := []byte{tag}
	out = binary.BigEndian.AppendUint32(out, uint32(len(value)))
	return append(out, value...)
}

func rawEnvelopeOption(name string, enabled bool) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(name)))
	out = append(out, name...)
	if enabled {
		return append(out, 1)
	}
	return append(out, 0)
}

func splitRawEnvelopeFields(t *testing.T, encoded []byte) [][]byte {
	t.Helper()
	if len(encoded) < envelopeHeaderBytes {
		t.Fatalf("the encoded envelope is shorter than its header")
	}
	rest := encoded[envelopeHeaderBytes:]
	var fields [][]byte
	for len(rest) > 0 {
		if len(rest) < envelopeFieldHeaderBytes {
			t.Fatalf("malformed field header in the test fixture")
		}
		length := int(binary.BigEndian.Uint32(rest[1:envelopeFieldHeaderBytes]))
		end := envelopeFieldHeaderBytes + length
		if end > len(rest) {
			t.Fatalf("malformed field length in the test fixture")
		}
		fields = append(fields, append([]byte(nil), rest[:end]...))
		rest = rest[end:]
	}
	return fields
}
