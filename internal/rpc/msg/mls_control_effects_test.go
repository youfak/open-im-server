package msg

import (
	"testing"

	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
)

// A control message of a group is not chat. The server therefore never lets
// it raise an unread count, produce a push or update a conversation, whatever
// the sending client asked for: a client that asks for chat side effects on a
// control message must not be able to produce them.

func sideEffectKeys() []string {
	return []string{
		constant.IsUnreadCount,
		constant.IsOfflinePush,
		constant.IsConversationUpdate,
		constant.IsSenderConversationUpdate,
	}
}

func controlMessageWithSideEffects() *sdkws.MsgData {
	data := controlMessage(kindCommit)
	data.Options = map[string]bool{
		constant.IsUnreadCount:              true,
		constant.IsOfflinePush:              true,
		constant.IsConversationUpdate:       true,
		constant.IsSenderConversationUpdate: true,
	}
	return data
}

// chatMessageWithSideEffects is an ordinary chat message that asks for every
// side effect.
func chatMessageWithSideEffects() *sdkws.MsgData {
	data := controlMessageWithSideEffects()
	data.E2EeEnvelope = nil
	data.ContentType = constant.Text
	return data
}

func TestSuppressControlSideEffectsClearsEveryChatSideEffect(t *testing.T) {
	data := controlMessageWithSideEffects()

	suppressControlSideEffects(data)

	for _, key := range sideEffectKeys() {
		if value, ok := data.Options[key]; !ok || value {
			t.Fatalf("option %q = %v (set %v), want false", key, value, ok)
		}
	}
}

func TestSuppressControlSideEffectsLeavesAChatMessageAlone(t *testing.T) {
	data := chatMessageWithSideEffects()

	suppressControlSideEffects(data)

	for _, key := range sideEffectKeys() {
		if !data.Options[key] {
			t.Fatalf("option %q of a chat message was changed", key)
		}
	}
}

// The suppression holds on the path that prepares every outgoing message, so a
// control message cannot reach a member with chat side effects.
func TestEncapsulateMsgDataSuppressesTheSideEffectsOfAControlMessage(t *testing.T) {
	m := &msgServer{}
	data := controlMessageWithSideEffects()

	m.encapsulateMsgData(data)

	for _, key := range sideEffectKeys() {
		if value, ok := data.Options[key]; !ok || value {
			t.Fatalf("option %q = %v (set %v), want false", key, value, ok)
		}
	}
}

func TestEncapsulateMsgDataLeavesTheSideEffectsOfAChatMessageAlone(t *testing.T) {
	m := &msgServer{}
	data := chatMessageWithSideEffects()

	m.encapsulateMsgData(data)

	for _, key := range sideEffectKeys() {
		if !data.Options[key] {
			t.Fatalf("option %q of a chat message was changed", key)
		}
	}
}