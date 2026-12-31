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

// This file asserts the rules of the Driver: the acceptance and the delivery
// of one message must form a unit a crash cannot split. Every test uses the
// real in-memory outbox and the real in-memory acceptance ledger, because the
// rules are about how the two work together, not about a mock of either.

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/acceptance"
)

// mutableRing is a marker key ring a test can break and repair, so the fail
// closed path of the ledger can be reached.
type mutableRing struct {
	mu      sync.Mutex
	current int
	keys    map[int][]byte
	dropped map[int]bool
}

func newMutableRing(version int) *mutableRing {
	material := make([]byte, 32)
	for i := range material {
		material[i] = byte(i + 1)
	}
	return &mutableRing{
		current: version,
		keys:    map[int][]byte{version: material},
		dropped: map[int]bool{},
	}
}

func (r *mutableRing) Current() (acceptance.MarkerKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	material, ok := r.keys[r.current]
	if !ok || r.dropped[r.current] {
		return acceptance.MarkerKey{}, acceptance.ErrKeyUnavailable
	}
	return acceptance.MarkerKey{Version: r.current, Key: append([]byte(nil), material...)}, nil
}

func (r *mutableRing) Key(version int) (acceptance.MarkerKey, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	material, ok := r.keys[version]
	if !ok || r.dropped[version] {
		return acceptance.MarkerKey{}, false
	}
	return acceptance.MarkerKey{Version: version, Key: append([]byte(nil), material...)}, true
}

func (r *mutableRing) drop(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropped[version] = true
}

func (r *mutableRing) restore(version int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.dropped, version)
}

// recordingPublisher records every delivery it accepted and can be told to
// fail a number of attempts first.
type recordingPublisher struct {
	mu         sync.Mutex
	deliveries []Delivery
	tries      int
	failures   int
}

func (p *recordingPublisher) Publish(ctx context.Context, delivery Delivery) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tries++
	if p.failures > 0 {
		p.failures--
		return errors.New("publisher: the message queue is unavailable")
	}
	p.deliveries = append(p.deliveries, delivery)
	return nil
}

func (p *recordingPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.deliveries)
}

func (p *recordingPublisher) attemptCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tries
}

func (p *recordingPublisher) failNext(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failures = n
}

func (p *recordingPublisher) last() Delivery {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.deliveries) == 0 {
		return Delivery{}
	}
	return p.deliveries[len(p.deliveries)-1]
}

func newTestLedger(t *testing.T, ring acceptance.KeyRing) acceptance.Ledger {
	t.Helper()
	ledger, err := acceptance.NewMemory(ring)
	if err != nil {
		t.Fatalf("new memory ledger: %v", err)
	}
	return ledger
}

func newTestOutbox(t *testing.T) Outbox {
	t.Helper()
	box, err := NewMemory()
	if err != nil {
		t.Fatalf("new memory outbox: %v", err)
	}
	return box
}

func testConfig() Config {
	return Config{Owner: "worker-1", MaxPending: 0, LeaseMs: 5000, RetryBaseMs: 1000, RetryMaxMs: 60000}
}

func newTestDriver(t *testing.T, box Outbox, ledger acceptance.Ledger, publisher Publisher, cfg Config) *Driver {
	t.Helper()
	driver, err := NewDriver(box, ledger, publisher, cfg)
	if err != nil {
		t.Fatalf("new driver: %v", err)
	}
	return driver
}

func TestSubmitAcceptsAndPublishesOnce(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if !res.Accepted || !res.Published {
		t.Fatalf("a first submission must be accepted and published, got %v/%v", res.Accepted, res.Published)
	}
	if res.Record == nil || res.Record.AcceptedTime != 1000 || res.Record.ServerMsgID == "" {
		t.Fatalf("the authoritative record must come back, got %+v", res.Record)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope must be published once, got %d", publisher.count())
	}
	if !publisher.last().Envelope.Equal(envelope) {
		t.Fatalf("the published envelope must be the submitted one")
	}
	task := mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the finished task must keep no ciphertext, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	record, err := ledger.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("the ledger must hold the acceptance: %v", err)
	}
	if record.State != acceptance.StateAccepted || record.AcceptedTime != 1000 {
		t.Fatalf("the ledger record must be the first acceptance, got %q/%d", record.State, record.AcceptedTime)
	}
}

func TestSubmitRetryDoesNotPublishAgain(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	first, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	second, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 5000})
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if second.Accepted || second.Published {
		t.Fatalf("a retry must neither accept nor publish again, got %v/%v", second.Accepted, second.Published)
	}
	if second.Record.AcceptedTime != first.Record.AcceptedTime || second.Record.ServerMsgID != first.Record.ServerMsgID {
		t.Fatalf("a retry must return the first acceptance, got %d/%q", second.Record.AcceptedTime, second.Record.ServerMsgID)
	}
	if publisher.count() != 1 {
		t.Fatalf("a retry must not publish a second time, got %d", publisher.count())
	}
}

func TestFailedPublishLeavesARecoverableTask(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	publisher.failNext(1)
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err == nil {
		t.Fatalf("a failed publish must be reported, not hidden")
	}
	if res == nil || res.Published {
		t.Fatalf("the submission must report that nothing was published")
	}
	if res.Record == nil || res.Record.AcceptedTime != 1000 {
		t.Fatalf("the acceptance must still be authoritative, got %+v", res.Record)
	}
	task := mustGet(t, box, key)
	if task.State != StatePending || !task.Envelope.Equal(envelope) {
		t.Fatalf("the task must stay recoverable with its envelope, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
	if task.Attempts != 1 || task.NextAttemptAt != 2000 {
		t.Fatalf("the failed attempt must be scheduled again, got %d/%d", task.Attempts, task.NextAttemptAt)
	}

	report, err := driver.Recover(context.Background(), 2000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Published != 1 || report.Scanned != 1 {
		t.Fatalf("recovery must deliver the task once, got %+v", report)
	}
	if publisher.count() != 1 || publisher.attemptCount() != 2 {
		t.Fatalf("recovery must publish exactly once after the failed attempt, got %d/%d", publisher.count(), publisher.attemptCount())
	}
	task = mustGet(t, box, key)
	if task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the recovered task must be finished without ciphertext")
	}

	if report, err = driver.Recover(context.Background(), 3000, 10); err != nil || report.Scanned != 0 {
		t.Fatalf("a finished task must not be recovered again, got %+v (%v)", report, err)
	}
	if publisher.count() != 1 {
		t.Fatalf("a finished task must never be published again, got %d", publisher.count())
	}
}

func TestCrashBetweenEnqueueAndAcceptIsRecovered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	// The process died after the task became durable and before the acceptance.
	mustEnqueue(t, box, key, envelope, 1000)
	if _, err := ledger.Get(context.Background(), key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("the ledger must not hold an acceptance yet, got %v", err)
	}

	report, err := driver.Recover(context.Background(), 1500, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Published != 1 {
		t.Fatalf("recovery must complete the submission, got %+v", report)
	}
	record, err := ledger.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("recovery must accept the message: %v", err)
	}
	if record.AcceptedTime != 1500 {
		t.Fatalf("the acceptance time must be the time of the first acceptance, got %d", record.AcceptedTime)
	}
	if publisher.count() != 1 {
		t.Fatalf("the envelope must be published once, got %d", publisher.count())
	}
}

func TestCompactedRecordIsNeverDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}
	if n, err := ledger.CompactEligible(context.Background(), 5000, 0, 10); err != nil || n != 1 {
		t.Fatalf("compaction: %d (%v)", n, err)
	}

	// A delivery task already exists for the key, so the driver re-drives it.
	mustEnqueue(t, box, key, envelope, 5500)

	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 6000})
	if !errors.Is(err, acceptance.ErrNotReacceptable) {
		t.Fatalf("a compacted record must refuse the submission, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a compacted record must never be delivered, got %d", publisher.count())
	}
	task := mustGet(t, box, key)
	if task.State != StateCancelled || !task.Envelope.IsZero() {
		t.Fatalf("the refused task must be cancelled without ciphertext, got %q/%d", task.State, len(task.Envelope.Ciphertext))
	}
}

func TestDifferentEnvelopeForAnAcceptedKeyIsNeverDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	first := testEnvelopeFor(key, "ciphertext-1")
	second := testEnvelopeFor(key, "ciphertext-2")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(first), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}

	mustEnqueue(t, box, key, second, 1500)

	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: second, NowMs: 2000})
	if !errors.Is(err, acceptance.ErrConflict) {
		t.Fatalf("a different envelope must be refused, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a conflicting envelope must never be delivered, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StateCancelled {
		t.Fatalf("the conflicting task must be cancelled, got %q", task.State)
	}
}

func TestMessageThatLeftTheAcceptedStateIsNeverDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if err := ledger.MarkTerminal(context.Background(), key, 2000); err != nil {
		t.Fatalf("mark terminal: %v", err)
	}

	mustEnqueue(t, box, key, envelope, 2500)

	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 3000})
	if !errors.Is(err, ErrNotDeliverable) {
		t.Fatalf("a message that left the accepted state must not be delivered, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a terminal message must never be delivered again, got %d", publisher.count())
	}
	if task := mustGet(t, box, key); task.State != StateCancelled {
		t.Fatalf("the task must be cancelled, got %q", task.State)
	}
}

func TestTaskScheduledInTheFutureIsNotRecovered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	publisher.failNext(1)
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-1"), NowMs: 1000}); err == nil {
		t.Fatalf("the failed publish must be reported")
	}
	report, err := driver.Recover(context.Background(), 1500, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Scanned != 0 {
		t.Fatalf("a task that is not due must not be scanned, got %+v", report)
	}
	if report, err = driver.Recover(context.Background(), 2000, 10); err != nil || report.Published != 1 {
		t.Fatalf("the task must be recovered once it is due, got %+v (%v)", report, err)
	}
}

func TestRecoveryRespectsTheLimitAndReports(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	for _, id := range []string{"a", "b", "c"} {
		mustEnqueue(t, box, testKey(id), testEnvelopeFor(testKey(id), "ciphertext-"+id), 1000)
	}
	report, err := driver.Recover(context.Background(), 1000, 2)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Scanned != 2 || report.Published != 2 || report.Cancelled != 0 || report.Retried != 0 {
		t.Fatalf("the report must count what the run did, got %+v", report)
	}
	if report, err = driver.Recover(context.Background(), 1000, 10); err != nil || report.Published != 1 {
		t.Fatalf("the remaining task must be recovered, got %+v (%v)", report, err)
	}
	if publisher.count() != 3 {
		t.Fatalf("every task must be published exactly once, got %d", publisher.count())
	}
}

func TestDeliveryCarriesTheAuthoritativeRecord(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-1"), NowMs: 1000}); err != nil {
		t.Fatalf("submit: %v", err)
	}
	delivery := publisher.last()
	if delivery.Record == nil {
		t.Fatalf("the delivery must carry the ledger record")
	}
	record, err := ledger.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if delivery.Record.AcceptedTime != record.AcceptedTime || delivery.Record.ServerMsgID != record.ServerMsgID {
		t.Fatalf("the delivery must carry the authoritative acceptance, got %d/%q", delivery.Record.AcceptedTime, delivery.Record.ServerMsgID)
	}
	if delivery.Key != key {
		t.Fatalf("the delivery must carry the business key")
	}
}

func TestUnavailableMarkerKeyVersionPublishesNothing(t *testing.T) {
	ring := newMutableRing(1)
	box := newTestOutbox(t)
	ledger := newTestLedger(t, ring)
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	// The first acceptance records the key version in the ledger.
	other := testKey("other")
	if _, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: other, EnvelopeDigest: digestOf(testEnvelopeFor(other, "x")), NowMs: 500}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	ring.drop(1)

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if !errors.Is(err, acceptance.ErrKeyUnavailable) {
		t.Fatalf("an unresolvable key version must fail closed, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published while the ledger fails closed, got %d", publisher.count())
	}
	// The driver reads the ledger before it writes anything, so a ledger that
	// fails closed leaves no task and no ciphertext behind: the client retries
	// the same message instead of a half-written delivery being recovered later.
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nothing may be written while the ledger fails closed, got %v", err)
	}

	ring.restore(1)
	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if err != nil {
		t.Fatalf("submit after the key is available again: %v", err)
	}
	if !res.Accepted || !res.Published || publisher.count() != 1 {
		t.Fatalf("the message must be delivered once the key is available again, got %v/%v/%d", res.Accepted, res.Published, publisher.count())
	}
}

// Concurrent submissions of one message must produce exactly one acceptance
// and exactly one publish. The rounds repeat the race, because a single round
// can pass by luck.
func TestConcurrentSubmissionsPublishOnce(t *testing.T) {
	const rounds = 25
	const workers = 16
	for round := 0; round < rounds; round++ {
		box := newTestOutbox(t)
		ledger := newTestLedger(t, newMutableRing(1))
		publisher := &recordingPublisher{}
		driver := newTestDriver(t, box, ledger, publisher, testConfig())

		key := testKey("m1")
		envelope := testEnvelopeFor(key, "ciphertext-1")
		var accepted, published atomic.Int64
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
				if err != nil {
					t.Errorf("round %d: submit: %v", round, err)
					return
				}
				if res.Accepted {
					accepted.Add(1)
				}
				if res.Published {
					published.Add(1)
				}
			}()
		}
		wg.Wait()
		if got := accepted.Load(); got != 1 {
			t.Fatalf("round %d: exactly one submission must be the acceptance, got %d", round, got)
		}
		if got := published.Load(); got != 1 {
			t.Fatalf("round %d: exactly one submission must publish, got %d", round, got)
		}
		if got := publisher.count(); got != 1 {
			t.Fatalf("round %d: the envelope must be published once, got %d", round, got)
		}
		if task := mustGet(t, box, key); task.State != StatePublished {
			t.Fatalf("round %d: the task must end published, got %q", round, task.State)
		}
	}
}

// A submission and a recovery run racing on the same message must still
// publish it once, and neither may cancel the delivery of the other.
func TestConcurrentSubmissionAndRecoveryPublishOnce(t *testing.T) {
	const rounds = 25
	for round := 0; round < rounds; round++ {
		box := newTestOutbox(t)
		ledger := newTestLedger(t, newMutableRing(1))
		publisher := &recordingPublisher{}
		driver := newTestDriver(t, box, ledger, publisher, testConfig())

		key := testKey("m1")
		envelope := testEnvelopeFor(key, "ciphertext-1")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000}); err != nil {
				t.Errorf("round %d: submit: %v", round, err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := driver.Recover(context.Background(), 1000, 10); err != nil {
				t.Errorf("round %d: recover: %v", round, err)
			}
		}()
		wg.Wait()
		if got := publisher.count(); got != 1 {
			t.Fatalf("round %d: the envelope must be published once, got %d", round, got)
		}
		if task := mustGet(t, box, key); task.State != StatePublished {
			t.Fatalf("round %d: the task must end published, got %q", round, task.State)
		}
	}
}

// An acceptance without a delivery task must never be delivered again: nothing
// here can tell whether the delivery of that acceptance already happened, so
// the driver refuses to make a second one and writes nothing at all.
func TestAnAcceptanceWithoutATaskIsNeverDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	first, err := ledger.Accept(context.Background(), acceptance.AcceptRequest{Key: key, EnvelopeDigest: digestOf(envelope), NowMs: 1000})
	if err != nil {
		t.Fatalf("accept: %v", err)
	}

	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if res.Accepted || res.Published {
		t.Fatalf("an acceptance without a task must not be delivered, got %v/%v", res.Accepted, res.Published)
	}
	if res.Record.AcceptedTime != first.Record.AcceptedTime || res.Record.ServerMsgID != first.Record.ServerMsgID {
		t.Fatalf("the first acceptance must be returned unchanged")
	}
	if publisher.count() != 0 {
		t.Fatalf("nothing may be published, got %d", publisher.count())
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the driver must write no task at all, got %v", err)
	}
}

func TestAFullOutboxRefusesTheSubmission(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	cfg := testConfig()
	cfg.MaxPending = 1
	driver := newTestDriver(t, box, ledger, publisher, cfg)

	mustEnqueue(t, box, testKey("other"), testEnvelopeFor(testKey("other"), "ciphertext-other"), 1000)
	key := testKey("m1")
	_, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: testEnvelopeFor(key, "ciphertext-1"), NowMs: 2000})
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("a full outbox must refuse the submission, got %v", err)
	}
	if _, err := box.Get(context.Background(), key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused submission must write nothing, got %v", err)
	}
	if _, err := ledger.Get(context.Background(), key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("a refused submission must not accept anything, got %v", err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a refused submission must publish nothing")
	}
}

func TestACancelledTaskIsNeverDelivered(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	mustEnqueue(t, box, key, envelope, 1000)
	if outcome, err := driver.Cancel(context.Background(), key, 1500, "deleted"); err != nil || outcome != CancelOutcomeCancelled {
		t.Fatalf("cancel: outcome %d (%v)", outcome, err)
	}
	if task := mustGet(t, box, key); task.State != StateCancelled || !task.Envelope.IsZero() {
		t.Fatalf("the cancelled task must keep no ciphertext")
	}
	report, err := driver.Recover(context.Background(), 2000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Scanned != 0 || publisher.count() != 0 {
		t.Fatalf("a cancelled task must never be recovered or published, got %+v", report)
	}
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 3000}); !errors.Is(err, ErrNotDeliverable) {
		t.Fatalf("a cancelled key must not be accepted again through the driver, got %v", err)
	}
	if _, err := ledger.Get(context.Background(), key); !errors.Is(err, acceptance.ErrNotFound) {
		t.Fatalf("a refused submission must not create an acceptance, got %v", err)
	}
}

func TestMalformedSubmissionWritesNothing(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	cases := []struct {
		name string
		req  SubmitRequest
	}{
		{"empty send id", SubmitRequest{Key: Key{ConversationID: "c1", ClientMsgID: "m1"}, Envelope: testEnvelopeFor(testKey("m1"), "x"), NowMs: 1000}},
		{"empty envelope", SubmitRequest{Key: testKey("m1"), Envelope: Envelope{}, NowMs: 1000}},
		{"zero time", SubmitRequest{Key: testKey("m1"), Envelope: testEnvelopeFor(testKey("m1"), "x"), NowMs: 0}},
		{"oversized envelope", SubmitRequest{Key: testKey("m1"), Envelope: envelopeOfEncodedSize(t, testKey("m1"), MaxEnvelopeBytes+1), NowMs: 1000}},
	}
	for _, tc := range cases {
		if _, err := driver.Submit(context.Background(), tc.req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s must be refused with ErrInvalidRequest, got %v", tc.name, err)
		}
	}
	pending, err := box.CountPending(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("a refused submission must write nothing, got %d (%v)", pending, err)
	}
	if publisher.count() != 0 {
		t.Fatalf("a refused submission must publish nothing")
	}
}

func TestNewDriverRejectsAnUnusableConfiguration(t *testing.T) {
	box := newTestOutbox(t)
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}

	if _, err := NewDriver(nil, ledger, publisher, testConfig()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a driver without an outbox must be refused, got %v", err)
	}
	if _, err := NewDriver(box, nil, publisher, testConfig()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a driver without a ledger must be refused, got %v", err)
	}
	if _, err := NewDriver(box, ledger, nil, testConfig()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a driver without a publisher must be refused, got %v", err)
	}
	cases := []struct {
		name string
		cfg  Config
	}{
		{"empty owner", Config{LeaseMs: 1000, RetryBaseMs: 1000, RetryMaxMs: 1000}},
		{"negative lease", Config{Owner: "w1", LeaseMs: -1, RetryBaseMs: 1000, RetryMaxMs: 1000}},
		{"zero lease", Config{Owner: "w1", LeaseMs: 0, RetryBaseMs: 1000, RetryMaxMs: 1000}},
		{"zero retry base", Config{Owner: "w1", LeaseMs: 1000, RetryBaseMs: 0, RetryMaxMs: 1000}},
		{"retry maximum below base", Config{Owner: "w1", LeaseMs: 1000, RetryBaseMs: 2000, RetryMaxMs: 1000}},
		{"negative capacity", Config{Owner: "w1", LeaseMs: 1000, RetryBaseMs: 1000, RetryMaxMs: 1000, MaxPending: -1}},
	}
	for _, tc := range cases {
		if _, err := NewDriver(box, ledger, publisher, tc.cfg); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s must be refused, got %v", tc.name, err)
		}
	}
}

// The driver must behave the same on the Mongo outbox. The ledger stays in
// memory: what is under test here is the driver against the real store.
func TestDriverWithMongoOutbox(t *testing.T) {
	if os.Getenv(outboxMongoURIVar) == "" {
		t.Skipf("%s is not set; skipping the driver run against Mongo", outboxMongoURIVar)
	}
	box, err := NewMongo(outboxMongoDatabase(t))
	if err != nil {
		t.Fatalf("new mongo outbox: %v", err)
	}
	ledger := newTestLedger(t, newMutableRing(1))
	publisher := &recordingPublisher{}
	driver := newTestDriver(t, box, ledger, publisher, testConfig())

	key := testKey("m1")
	envelope := testEnvelopeFor(key, "ciphertext-1")
	res, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 1000})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if !res.Accepted || !res.Published || publisher.count() != 1 {
		t.Fatalf("a first submission must be accepted and published once, got %v/%v/%d", res.Accepted, res.Published, publisher.count())
	}
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: key, Envelope: envelope, NowMs: 2000}); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if publisher.count() != 1 {
		t.Fatalf("a retry must not publish again, got %d", publisher.count())
	}

	// A failed publish must leave a task the recovery run can finish.
	other := testKey("m2")
	publisher.failNext(1)
	if _, err := driver.Submit(context.Background(), SubmitRequest{Key: other, Envelope: testEnvelopeFor(other, "ciphertext-2"), NowMs: 1000}); err == nil {
		t.Fatalf("the failed publish must be reported")
	}
	report, err := driver.Recover(context.Background(), 2000, 10)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.Published != 1 || publisher.count() != 2 {
		t.Fatalf("recovery must deliver the task once, got %+v and %d deliveries", report, publisher.count())
	}
	if task := mustGet(t, box, other); task.State != StatePublished || !task.Envelope.IsZero() {
		t.Fatalf("the recovered task must be finished without ciphertext")
	}
}
