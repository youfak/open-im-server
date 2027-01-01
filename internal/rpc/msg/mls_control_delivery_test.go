package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/controller"
	"github.com/openimsdk/protocol/sdkws"
)

// A sender retries a control message until the server accepted it. The server
// accepts a control message before any member applied it, so a retry of a
// control message that reached the queue must be answered with a success and
// must not reach the members a second time. A control message that is still
// on its way must never be answered with a success: that attempt may fail, and
// the change of the members of the group would be lost.

type stubGroupMsgDatabase struct {
	controller.CommonMsgDatabase
	calls int
	err   error
}

func (s *stubGroupMsgDatabase) MsgToMQ(_ context.Context, _ string, _ *sdkws.MsgData) error {
	s.calls++
	return s.err
}

func TestDeliverGroupMessagePutsAMessageOnTheQueue(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	m := &msgServer{MsgDatabase: db, controlLedger: newMemoryControlLedger()}

	delivered, err := m.deliverGroupMessage(context.Background(), controlMessage(kindCommit))
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("the first control message must be delivered")
	}
	if db.calls != 1 {
		t.Fatalf("MsgToMQ calls = %d, want 1", db.calls)
	}
}

func TestDeliverGroupMessageDeliversAControlMessageOnlyOnce(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	m := &msgServer{MsgDatabase: db, controlLedger: newMemoryControlLedger()}
	data := controlMessage(kindCommit)

	if delivered, err := m.deliverGroupMessage(context.Background(), data); err != nil || !delivered {
		t.Fatalf("the first control message must be delivered: delivered = %v, err = %v", delivered, err)
	}
	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("a control message that reached the queue must be answered with a success: %v", err)
	}
	if delivered {
		t.Fatalf("a control message that reached the queue was delivered again")
	}
	if db.calls != 1 {
		t.Fatalf("MsgToMQ calls = %d, want 1", db.calls)
	}
}

func TestDeliverGroupMessageReleasesAControlMessageThatWasNotDelivered(t *testing.T) {
	db := &stubGroupMsgDatabase{err: errors.New("the queue is unreachable")}
	m := &msgServer{MsgDatabase: db, controlLedger: newMemoryControlLedger()}
	data := controlMessage(kindCommit)

	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err == nil {
		t.Fatalf("a control message that was not delivered must report it")
	}
	if delivered {
		t.Fatalf("a control message that was not delivered must not be reported as delivered")
	}

	// The sender retries it once the queue answers again.
	db.err = nil
	delivered, err = m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("a control message that was not delivered must be deliverable again")
	}
	if db.calls != 2 {
		t.Fatalf("MsgToMQ calls = %d, want 2", db.calls)
	}
}

func TestDeliverGroupMessageRefusesAControlMessageThatIsBeingDelivered(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	ledger := newMemoryControlLedger()
	m := &msgServer{MsgDatabase: db, controlLedger: ledger}
	data := controlMessage(kindCommit)

	// Another attempt is delivering this control message right now.
	ledger.markInFlight(controlIdempotencyKey(data))

	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err == nil {
		t.Fatalf("a control message that is being delivered must not be answered with a success")
	}
	if delivered {
		t.Fatalf("a control message that is being delivered was delivered a second time")
	}
	if db.calls != 0 {
		t.Fatalf("MsgToMQ calls = %d, want 0", db.calls)
	}
}

func TestDeliverGroupMessageDeliversAfterTheInFlightEntryExpired(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	ledger := newMemoryControlLedger()
	m := &msgServer{MsgDatabase: db, controlLedger: ledger}
	data := controlMessage(kindCommit)

	ledger.markInFlight(controlIdempotencyKey(data))
	ledger.expireInFlight(controlIdempotencyKey(data))

	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("an attempt that never ended must not keep a control message from being delivered")
	}
	if db.calls != 1 {
		t.Fatalf("MsgToMQ calls = %d, want 1", db.calls)
	}
}

func TestDeliverGroupMessageNeverAnswersSuccessWithoutDelivering(t *testing.T) {
	db := &stubGroupMsgDatabase{err: errors.New("the queue is unreachable")}
	ledger := newMemoryControlLedger()
	ledger.failAbort = errors.New("redis is unreachable")
	m := &msgServer{MsgDatabase: db, controlLedger: ledger}
	data := controlMessage(kindCommit)

	if _, err := m.deliverGroupMessage(context.Background(), data); err == nil {
		t.Fatalf("a control message that was not delivered must report it")
	}
	if db.calls != 1 {
		t.Fatalf("MsgToMQ calls = %d, want 1", db.calls)
	}

	// The delivery failed and the ledger could not be told, so the entry that
	// is being delivered stays. A retry must not be answered with a success
	// while nothing was delivered.
	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err == nil && !delivered {
		t.Fatalf("a control message that reached nobody was answered with a success")
	}
	if delivered {
		t.Fatalf("a control message that is being delivered was delivered a second time")
	}

	// The entry expires and the sender retries once the queue answers again.
	ledger.failAbort = nil
	ledger.expireInFlight(controlIdempotencyKey(data))
	db.err = nil
	delivered, err = m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("a control message that was not delivered must be deliverable again")
	}
	if db.calls != 2 {
		t.Fatalf("MsgToMQ calls = %d, want 2", db.calls)
	}
}

func TestDeliverGroupMessageDeliversEveryChatMessage(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	m := &msgServer{MsgDatabase: db, controlLedger: newMemoryControlLedger()}
	data := chatMessageWithSideEffects()

	for i := 0; i < 3; i++ {
		delivered, err := m.deliverGroupMessage(context.Background(), data)
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if !delivered {
			t.Fatalf("a chat message must always be delivered")
		}
	}
	if db.calls != 3 {
		t.Fatalf("MsgToMQ calls = %d, want 3", db.calls)
	}
}

func TestDeliverGroupMessageDeliversAgainWhenTheCompletionFailed(t *testing.T) {
	db := &stubGroupMsgDatabase{}
	ledger := newMemoryControlLedger()
	ledger.failComplete = errors.New("redis is unreachable")
	m := &msgServer{MsgDatabase: db, controlLedger: ledger}
	data := controlMessage(kindCommit)

	// The message reached the queue, so it is delivered even though the
	// ledger could not remember it.
	delivered, err := m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("a control message that reached the queue must be reported as delivered")
	}

	// Nothing remembers it, so a retry must not be answered with a success
	// while the entry that is being delivered is still there.
	delivered, err = m.deliverGroupMessage(context.Background(), data)
	if err == nil && !delivered {
		t.Fatalf("a control message that reached nobody was answered with a success")
	}
	if delivered {
		t.Fatalf("a control message that is being delivered was delivered a second time")
	}

	// The entry expires and the sender sends it again: it reaches the members
	// twice, and the member that applied it already refuses the second one.
	ledger.failComplete = nil
	ledger.expireInFlight(controlIdempotencyKey(data))
	delivered, err = m.deliverGroupMessage(context.Background(), data)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !delivered {
		t.Fatalf("a control message that reached the queue must stay deliverable")
	}
	if db.calls != 2 {
		t.Fatalf("MsgToMQ calls = %d, want 2", db.calls)
	}
}
