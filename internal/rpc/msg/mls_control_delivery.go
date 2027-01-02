package msg

import (
	"context"
	"errors"

	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	"github.com/openimsdk/protocol/sdkws"
)

// errControlMessageInFlight reports that another attempt is delivering this
// control message right now. It carries no identifier.
var errControlMessageInFlight = errors.New("msg: a control message is being delivered, send it again")

// deliverGroupMessage puts a group message on the queue unless the control
// ledger knows this control message already.
//
// It reports whether the message reached the queue. A control message that
// reached the queue already is not a failure: the sender lost the answer, not
// the message, so it is answered with a success and it is not delivered again.
// A control message that is being delivered is an error: that attempt may
// still fail, and a success here would lose the change of the members of the
// group.
func (m *msgServer) deliverGroupMessage(ctx context.Context, data *sdkws.MsgData) (bool, error) {
	switch m.beginControlMessage(ctx, data) {
	case controlDelivered:
		return false, nil
	case controlBusy:
		return false, errControlMessageInFlight
	}
	// The attachment objects of the message are bound before it reaches the
	// queue, so a recipient that receives the message can obtain a download
	// credential for every object it carries.
	if err := m.bindMessageAttachments(ctx, data); err != nil {
		m.abortControlMessage(ctx, data)
		return false, err
	}
	if err := m.MsgDatabase.MsgToMQ(ctx, conversationutil.GenConversationUniqueKeyForGroup(data.GroupID), data); err != nil {
		// A control message that was not delivered must stay deliverable: the
		// sender sends it again.
		m.abortControlMessage(ctx, data)
		return false, err
	}
	m.completeControlMessage(ctx, data)
	return true, nil
}
