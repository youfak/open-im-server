package convert

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
	"go.mongodb.org/mongo-driver/bson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// signalEnvelope is an envelope shaped like the one a Signal sender puts on a
// single chat message: one ciphertext per authorized device of the peer.
func signalEnvelope() *pbe2ee.EncryptedEnvelope {
	return &pbe2ee.EncryptedEnvelope{
		EnvelopeVersion: 1,
		Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL,
		CipherSuite:     "signal/pqxdh-triple-ratchet/v1",
		SenderUserID:    "live_bob",
		SenderDeviceID:  "device-b",
		ConversationID:  "si_live_alice_live_bob",
		Aad:             []byte("authenticated-additional-data"),
		DeviceCiphertexts: []*pbe2ee.DeviceCiphertext{
			{TargetDeviceID: "device-a", Ciphertext: []byte("ciphertext-for-device-a")},
		},
		SenderCounter: 7,
		SentAt:        1798812170559,
	}
}

// A message that carries an envelope must still carry it after the message
// store conversion. The server never reads the envelope, but it must store and
// return it unchanged: the receiving client refuses a message that arrives
// without one, so a conversion that drops it makes the message unreadable for
// every offline, history and multi-device read.
func TestMsgConversionCarriesTheEncryptedEnvelope(t *testing.T) {
	want := signalEnvelope()
	msg := &sdkws.MsgData{
		SendID:       "live_bob",
		RecvID:       "live_alice",
		ClientMsgID:  "client-1",
		Seq:          13,
		ContentType:  101,
		E2EeEnvelope: want,
	}

	stored, err := MsgPb2DB(msg)
	if err != nil {
		t.Fatalf("the message could not be stored: %v", err)
	}
	if len(stored.E2EEEnvelope) == 0 {
		t.Fatal("the stored message carries no envelope")
	}
	restored, err := MsgDB2Pb(stored)
	if err != nil {
		t.Fatalf("the stored message could not be read: %v", err)
	}

	if restored.GetE2EeEnvelope() == nil {
		t.Fatal("the envelope did not survive the message store conversion")
	}
	if !proto.Equal(restored.GetE2EeEnvelope(), want) {
		t.Fatalf("the envelope changed across the store: got %v, want %v", restored.GetE2EeEnvelope(), want)
	}
}

// A message without an envelope must stay without one, so a plaintext message
// keeps behaving exactly as before.
func TestMsgConversionKeepsAMessageWithoutAnEnvelope(t *testing.T) {
	msg := &sdkws.MsgData{
		SendID:      "live_bob",
		RecvID:      "live_alice",
		ClientMsgID: "client-2",
		Seq:         14,
		ContentType: 101,
		Content:     []byte("plain"),
	}

	stored, err := MsgPb2DB(msg)
	if err != nil {
		t.Fatalf("the message could not be stored: %v", err)
	}
	if stored.E2EEEnvelope != nil {
		t.Fatal("a message without an envelope gained stored envelope bytes")
	}
	restored, err := MsgDB2Pb(stored)
	if err != nil {
		t.Fatalf("the stored message could not be read: %v", err)
	}

	if restored.GetE2EeEnvelope() != nil {
		t.Fatal("a message without an envelope gained one")
	}
	if string(restored.Content) != "plain" {
		t.Fatalf("content = %q, want %q", restored.Content, "plain")
	}
}

// Stored bytes that are not an envelope must never be served as a message
// without one: that would look like plaintext to the receiving client.
func TestMsgConversionRefusesAnUnreadableStoredEnvelope(t *testing.T) {
	stored := &model.MsgDataModel{
		SendID:       "live_bob",
		RecvID:       "live_alice",
		ClientMsgID:  "client-3",
		Seq:          15,
		ContentType:  101,
		E2EEEnvelope: []byte{0xff, 0xff, 0xff, 0xff},
	}

	restored, err := MsgDB2Pb(stored)
	if err == nil {
		t.Fatal("an unreadable stored envelope must be refused")
	}
	if restored != nil {
		t.Fatal("a refused message must not be served")
	}
}

// The envelope travels through the document store and through the message
// cache, so both encodings must keep its bytes.
func TestStoredEnvelopeSurvivesTheDocumentAndCacheEncodings(t *testing.T) {
	want := signalEnvelope()
	stored, err := MsgPb2DB(&sdkws.MsgData{ClientMsgID: "client-4", E2EeEnvelope: want})
	if err != nil {
		t.Fatalf("the message could not be stored: %v", err)
	}

	var document model.MsgDataModel
	raw, err := bson.Marshal(stored)
	if err != nil {
		t.Fatalf("bson marshal: %v", err)
	}
	if err := bson.Unmarshal(raw, &document); err != nil {
		t.Fatalf("bson unmarshal: %v", err)
	}
	if !bytes.Equal(document.E2EEEnvelope, stored.E2EEEnvelope) {
		t.Fatal("the document encoding changed the envelope bytes")
	}

	var cached model.MsgInfoModel
	encoded, err := json.Marshal(&model.MsgInfoModel{Msg: stored})
	if err != nil {
		t.Fatalf("json marshal: %v", err)
	}
	if err := json.Unmarshal(encoded, &cached); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	if cached.Msg == nil || !bytes.Equal(cached.Msg.E2EEEnvelope, stored.E2EEEnvelope) {
		t.Fatal("the cache encoding changed the envelope bytes")
	}
}

// An envelope field a newer client added must reach the receiver unchanged:
// the server stores bytes it does not understand.
func TestMsgConversionKeepsUnknownEnvelopeFields(t *testing.T) {
	payload := []byte("added by a newer client")
	base, err := proto.Marshal(signalEnvelope())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	unknown := protowire.AppendTag(nil, 999, protowire.BytesType)
	unknown = protowire.AppendBytes(unknown, payload)
	raw := append(append([]byte{}, base...), unknown...)

	var envelope pbe2ee.EncryptedEnvelope
	if err := proto.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	stored, err := MsgPb2DB(&sdkws.MsgData{ClientMsgID: "client-5", E2EeEnvelope: &envelope})
	if err != nil {
		t.Fatalf("the message could not be stored: %v", err)
	}
	restored, err := MsgDB2Pb(stored)
	if err != nil {
		t.Fatalf("the stored message could not be read: %v", err)
	}
	roundTripped, err := proto.Marshal(restored.GetE2EeEnvelope())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(roundTripped, payload) {
		t.Fatal("an unknown envelope field was lost")
	}
}

func TestMsgConversionHandlesNil(t *testing.T) {
	stored, err := MsgPb2DB(nil)
	if stored != nil || err != nil {
		t.Fatalf("MsgPb2DB(nil) = (%v, %v), want (nil, nil)", stored, err)
	}
	restored, err := MsgDB2Pb(nil)
	if restored != nil || err != nil {
		t.Fatalf("MsgDB2Pb(nil) = (%v, %v), want (nil, nil)", restored, err)
	}
}
