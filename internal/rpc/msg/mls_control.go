package msg

import (
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbe2ee "github.com/openimsdk/protocol/e2ee"
	"github.com/openimsdk/protocol/sdkws"
)

// Control messages of an end-to-end encrypted group.
//
// A change of the members of a group produces a Commit every existing member
// must apply and, when a device joins, a Welcome that device joins from. Both
// travel in the envelope of a group message, next to the chat messages of the
// same conversation, so a group stays consistent without a second transport.
//
// # Rules
//
//   - The server carries a control message without ever opening it: it holds
//     no group secret and it verifies no signature of the group.
//   - A control message never carries chat content. A message that carries
//     both is refused.
//   - A control message travels in a group chat only.
//   - The envelope sender must be the authenticated sending account.
//   - A control message must reach the members even when the sender is
//     muted, so its gate runs before the mute check. It does not skip the
//     membership check: the sender must still be a member of the group.
//   - A control message is not chat: every chat side effect is removed on the
//     gate and again on the path that prepares the outgoing message, whatever
//     the client asked for.
//
// # Known limits of this slice
//
//   - Ordering follows the sequence of the conversation. Concurrent Commits
//     are not arbitrated: two members that commit the same epoch are not
//     reconciled here.
//   - A control message this server accepted already is not delivered again;
//     see mls_control_idempotency.go.

// IsMLSControl reports whether a message carries an MLS control message: a
// Commit or a Welcome of a group.
func IsMLSControl(data *sdkws.MsgData) bool {
	if data == nil {
		return false
	}
	env := data.GetE2EeEnvelope()
	if env == nil || env.GetProtocol() != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS || env.GetMls() == nil {
		return false
	}
	switch env.GetMls().GetKind() {
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT,
		pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME:
		return true
	default:
		return false
	}
}

// validateMLSControl refuses a control message the server must not carry.
func validateMLSControl(data *sdkws.MsgData) error {
	if data == nil {
		return servererrs.ErrArgs.WrapMsg("the control message is missing")
	}
	env := data.GetE2EeEnvelope()
	if env == nil || env.GetMls() == nil {
		return servererrs.ErrArgs.WrapMsg("the control message carries no envelope")
	}
	if env.GetProtocol() != pbe2ee.ProtocolKind_PROTOCOL_KIND_MLS {
		return servererrs.ErrArgs.WrapMsg("a control message must carry an mls envelope")
	}
	switch env.GetMls().GetKind() {
	case pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_COMMIT,
		pbe2ee.MLSMessageKind_MLS_MESSAGE_KIND_WELCOME:
	default:
		return servererrs.ErrArgs.WrapMsg("the envelope does not carry a control message")
	}
	if len(env.GetMls().GetMessage()) == 0 {
		return servererrs.ErrArgs.WrapMsg("the control message carries no mls message")
	}
	if data.SessionType == constant.SingleChatType || data.GroupID == "" {
		return servererrs.ErrArgs.WrapMsg("a control message travels in a group chat only")
	}
	if len(data.Content) != 0 {
		return servererrs.ErrArgs.WrapMsg("a control message must not carry a body")
	}
	if data.SendID == "" || env.GetSenderUserID() != data.SendID {
		return servererrs.ErrArgs.WrapMsg("the envelope sender is not the sending account")
	}
	return nil
}