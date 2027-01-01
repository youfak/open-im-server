package msg

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/openimsdk/protocol/sdkws"
)

// A change of the members of a group is delivered by sending its control
// messages again until the server accepted them. The server must tell a
// control message that reached the queue from one that is still on its way:
// answering a success for a message that is being delivered loses it when that
// delivery fails.

type memoryControlLedger struct {
	mu           sync.Mutex
	inFlight     map[string]bool
	delivered    map[string]bool
	fail         error
	failComplete error
	failAbort    error
}

func newMemoryControlLedger() *memoryControlLedger {
	return &memoryControlLedger{
		inFlight:  make(map[string]bool),
		delivered: make(map[string]bool),
	}
}

func (l *memoryControlLedger) Begin(_ context.Context, key string) (controlClaim, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return controlFree, l.fail
	}
	if l.delivered[key] {
		return controlDelivered, nil
	}
	if l.inFlight[key] {
		return controlBusy, nil
	}
	l.inFlight[key] = true
	return controlFree, nil
}

func (l *memoryControlLedger) Complete(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failComplete != nil {
		return l.failComplete
	}
	l.delivered[key] = true
	delete(l.inFlight, key)
	return nil
}

func (l *memoryControlLedger) Abort(_ context.Context, key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failAbort != nil {
		return l.failAbort
	}
	delete(l.inFlight, key)
	return nil
}

// markInFlight records that another attempt is delivering key.
func (l *memoryControlLedger) markInFlight(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inFlight[key] = true
}

// expireInFlight forgets that key is being delivered, as its time to live
// does.
func (l *memoryControlLedger) expireInFlight(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.inFlight, key)
}

// records reports whether the ledger holds any entry.
func (l *memoryControlLedger) records() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.inFlight) > 0 || len(l.delivered) > 0
}

func TestControlIdempotencyKeyIsStableAndCarriesNoIdentifier(t *testing.T) {
	data := controlMessage(kindCommit)
	first := controlIdempotencyKey(data)
	if first != controlIdempotencyKey(controlMessage(kindCommit)) {
		t.Fatalf("the key of one control message is not stable")
	}
	for _, identifier := range []string{data.GroupID, data.SendID, data.ClientMsgID} {
		if identifier != "" && strings.Contains(first, identifier) {
			t.Fatalf("the ledger key carries %q", identifier)
		}
	}
}

func TestControlIdempotencyKeySeparatesEveryField(t *testing.T) {
	base := controlIdempotencyKey(controlMessage(kindCommit))

	otherGroup := controlMessage(kindCommit)
	otherGroup.GroupID = "group-2"
	otherSender := controlMessage(kindCommit)
	otherSender.SendID = "mallory"
	otherMessage := controlMessage(kindCommit)
	otherMessage.ClientMsgID = "control-2"

	seen := map[string]string{base: "base"}
	for name, key := range map[string]string{
		"group":   controlIdempotencyKey(otherGroup),
		"sender":  controlIdempotencyKey(otherSender),
		"message": controlIdempotencyKey(otherMessage),
	} {
		if key == base {
			t.Fatalf("a different %s produced the same ledger key", name)
		}
		if _, ok := seen[key]; ok {
			t.Fatalf("two different control messages share a ledger key")
		}
		seen[key] = name
	}
}

func TestBeginControlMessageStartsTheFirstAndIsBusyForTheSecond(t *testing.T) {
	m := &msgServer{controlLedger: newMemoryControlLedger()}
	data := controlMessage(kindCommit)

	if claim := m.beginControlMessage(context.Background(), data); claim != controlFree {
		t.Fatalf("the first control message must start: claim = %d, want controlFree", claim)
	}
	if claim := m.beginControlMessage(context.Background(), data); claim != controlBusy {
		t.Fatalf("a control message that is being delivered must be busy: claim = %d, want controlBusy", claim)
	}
}

func TestBeginControlMessageReportsAControlMessageThatReachedTheQueue(t *testing.T) {
	m := &msgServer{controlLedger: newMemoryControlLedger()}
	data := controlMessage(kindCommit)

	m.beginControlMessage(context.Background(), data)
	m.completeControlMessage(context.Background(), data)

	if claim := m.beginControlMessage(context.Background(), data); claim != controlDelivered {
		t.Fatalf("claim = %d, want controlDelivered", claim)
	}
}

func TestBeginControlMessageRemembersADeliveredMessageAfterItsInFlightEntryExpired(t *testing.T) {
	ledger := newMemoryControlLedger()
	m := &msgServer{controlLedger: ledger}
	data := controlMessage(kindCommit)

	m.beginControlMessage(context.Background(), data)
	m.completeControlMessage(context.Background(), data)
	ledger.expireInFlight(controlIdempotencyKey(data))

	if claim := m.beginControlMessage(context.Background(), data); claim != controlDelivered {
		t.Fatalf("claim = %d, want controlDelivered", claim)
	}
}

func TestBeginControlMessageStartsAgainAfterAnAbort(t *testing.T) {
	m := &msgServer{controlLedger: newMemoryControlLedger()}
	data := controlMessage(kindCommit)

	m.beginControlMessage(context.Background(), data)
	m.abortControlMessage(context.Background(), data)

	if claim := m.beginControlMessage(context.Background(), data); claim != controlFree {
		t.Fatalf("claim = %d, want controlFree", claim)
	}
}

func TestBeginControlMessageNeverTouchesAChatMessage(t *testing.T) {
	ledger := newMemoryControlLedger()
	m := &msgServer{controlLedger: ledger}
	data := chatMessageWithSideEffects()

	for i := 0; i < 3; i++ {
		if claim := m.beginControlMessage(context.Background(), data); claim != controlFree {
			t.Fatalf("a chat message was held back by the control ledger: claim = %d", claim)
		}
	}
	m.completeControlMessage(context.Background(), data)
	m.abortControlMessage(context.Background(), data)
	if ledger.records() {
		t.Fatalf("a chat message reached the control ledger")
	}
}

func TestBeginControlMessageStartsWithoutALedger(t *testing.T) {
	m := &msgServer{}
	if claim := m.beginControlMessage(context.Background(), controlMessage(kindCommit)); claim != controlFree {
		t.Fatalf("claim = %d, want controlFree", claim)
	}
}

func TestBeginControlMessageStartsWhenTheLedgerFails(t *testing.T) {
	ledger := newMemoryControlLedger()
	ledger.fail = context.DeadlineExceeded
	m := &msgServer{controlLedger: ledger}

	if claim := m.beginControlMessage(context.Background(), controlMessage(kindCommit)); claim != controlFree {
		t.Fatalf("a ledger that cannot answer must not stop a change of the members of a group: claim = %d", claim)
	}
}

var _ sdkws.MsgData
