package msg

import (
	"context"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// A control message of a group changes who holds the group secrets. It
// travels on the message path, it never carries chat content, and the server
// carries it even when the sender is muted.

const (
	kindCommit  = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT
	kindWelcome = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME
	kindApp     = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_APPLICATION
	kindProp    = pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_PROPOSAL
)

func controlMessage(kind pbe2ee.MLSMessageKind) *sdkws.MsgData {
	return &sdkws.MsgData{
		ClientMsgID: "control-1",
		SendID:      "alice",
		GroupID:     "group-1",
		SessionType: constant.ReadGroupChatType,
		ContentType: constant.GroupNotificationBegin,
		E2EeEnvelope: &pbe2ee.EncryptedEnvelope{
			EnvelopeVersion: 1,
			Protocol:        pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS,
			CipherSuite:     "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
			SenderUserID:    "alice",
			SenderDeviceID:  "device-a",
			ConversationID:  "g_group-1",
			Mls: &pbe2ee.MLSMessage{
				Message: []byte("mls-control-bytes"),
				GroupID: "group-id-bytes",
				Epoch:   3,
				Kind:    kind,
			},
		},
	}
}

func TestIsMLSControlDetectsCommitAndWelcome(t *testing.T) {
	if !IsMLSControl(controlMessage(kindCommit)) {
		t.Fatal("a commit is a control message")
	}
	if !IsMLSControl(controlMessage(kindWelcome)) {
		t.Fatal("a welcome is a control message")
	}
	if IsMLSControl(controlMessage(kindApp)) {
		t.Fatal("an application message is not a control message")
	}
	if IsMLSControl(controlMessage(kindProp)) {
		t.Fatal("a proposal is not a control message this server carries")
	}
	if IsMLSControl(&sdkws.MsgData{SendID: "alice"}) {
		t.Fatal("a message without an envelope is not a control message")
	}
	if IsMLSControl(nil) {
		t.Fatal("a missing message is not a control message")
	}
}

func TestValidateMLSControlAcceptsACommitWithoutABody(t *testing.T) {
	if err := validateMLSControl(controlMessage(kindCommit)); err != nil {
		t.Fatalf("a commit without a body must be carried: %v", err)
	}
	if err := validateMLSControl(controlMessage(kindWelcome)); err != nil {
		t.Fatalf("a welcome without a body must be carried: %v", err)
	}
}

func TestValidateMLSControlRefusesABody(t *testing.T) {
	data := controlMessage(kindCommit)
	data.Content = []byte("{\"text\":\"smuggled\"}")

	if err := validateMLSControl(data); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestValidateMLSControlRefusesASingleChat(t *testing.T) {
	data := controlMessage(kindCommit)
	data.SessionType = constant.SingleChatType
	data.GroupID = ""

	if err := validateMLSControl(data); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestValidateMLSControlRefusesAnApplicationKind(t *testing.T) {
	if err := validateMLSControl(controlMessage(kindApp)); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
	if err := validateMLSControl(controlMessage(kindProp)); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestValidateMLSControlRefusesAnotherSender(t *testing.T) {
	data := controlMessage(kindCommit)
	data.E2EeEnvelope.SenderUserID = "mallory"

	if err := validateMLSControl(data); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestValidateMLSControlRefusesAnEmptyMLSMessage(t *testing.T) {
	data := controlMessage(kindCommit)
	data.E2EeEnvelope.Mls.Message = nil

	if err := validateMLSControl(data); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestValidateMLSControlRefusesAnotherProtocol(t *testing.T) {
	data := controlMessage(kindCommit)
	data.E2EeEnvelope.Protocol = pbe2ee.ProtocolKind_PROTOCOL_KIND_SIGNAL

	if err := validateMLSControl(data); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

// The control gate runs before any group lookup: the server under test has no
// group cache at all, so reaching a lookup would panic.
func TestMessageVerificationRefusesAnInvalidControlMessageBeforeAnyLookup(t *testing.T) {
	m := &msgServer{}
	data := controlMessage(kindCommit)
	data.Content = []byte("{\"text\":\"smuggled\"}")

	err := m.messageVerification(context.Background(), &pbmsg.SendMsgReq{MsgData: data})
	if !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}