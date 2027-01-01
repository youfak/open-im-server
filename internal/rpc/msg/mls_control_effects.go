package msg

import (
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/utils/datautil"
)

// The chat side effects of a control message of a group.
//
// A control message changes who holds the group secrets. It is not chat, so it
// never raises an unread count, never produces a push and never updates a
// conversation, neither for the members nor for the sender.
//
// The sending client already asks for none of that, and this server does not
// take a client's word for it: a client that asks for chat side effects on a
// control message must not be able to produce them, because a control message
// would then be announced to a member as a message it never received.
//
// # Rules
//
//   - Every side effect of a control message is removed, whatever the client
//     asked for.
//   - A chat message is never touched: only a Commit and a Welcome of a group
//     are control messages.
//   - The options of an ordinary message stay exactly as the client set them.

// suppressControlSideEffects removes every chat side effect of a control
// message of a group.
func suppressControlSideEffects(data *sdkws.MsgData) {
	if !IsMLSControl(data) {
		return
	}
	if data.Options == nil {
		data.Options = make(map[string]bool, 4)
	}
	datautil.SetSwitchFromOptions(data.Options, constant.IsUnreadCount, false)
	datautil.SetSwitchFromOptions(data.Options, constant.IsOfflinePush, false)
	datautil.SetSwitchFromOptions(data.Options, constant.IsConversationUpdate, false)
	datautil.SetSwitchFromOptions(data.Options, constant.IsSenderConversationUpdate, false)
}