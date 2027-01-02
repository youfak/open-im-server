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

package paidaccess

import (
	"errors"
	"testing"
)

const testNow = int64(1798850000000)

func testKey() Key {
	return Key{
		TenantID:       "tenant_demo",
		BuyerUserID:    "buyer_demo",
		PaidMessageID:  "pm_demo_01",
		ContentVersion: 1,
	}
}

func testOrigin() Origin {
	return Origin{TenantID: "tenant_demo", IssuerID: "issuer_demo"}
}

func grantEvent(eventID, orderItemID string, revision int64, expiresAt *int64) Event {
	return Event{
		Origin:          testOrigin(),
		EventID:         eventID,
		OrderID:         "order_demo_01",
		OrderItemID:     orderItemID,
		PaidMessageID:   "pm_demo_01",
		ContentVersion:  1,
		OfferID:         "offer_demo_01",
		BuyerUserID:     "buyer_demo",
		Action:          ActionGrant,
		Revision:        revision,
		PaidAt:          testNow - 1000,
		AccessExpiresAt: expiresAt,
	}
}

func revokeEvent(eventID, orderItemID string, revision int64, reason string) Event {
	event := grantEvent(eventID, orderItemID, revision, nil)
	event.Action = ActionRevoke
	event.ReasonCode = reason
	return event
}

func expiresAt(offset int64) *int64 {
	value := testNow + offset
	return &value
}

func apply(t *testing.T, state *State, event Event, policy Policy) (Outcome, error) {
	t.Helper()
	return state.Apply(event, policy)
}

func TestAGrantMakesTheEntitlementActive(t *testing.T) {
	state := NewState(testKey())
	if got := state.Status(testNow); got != StatusUnknown {
		t.Fatalf("a state without sources must be unknown, got %v", got)
	}

	outcome, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(60000)), Policy{})
	if err != nil {
		t.Fatalf("a well formed grant must be accepted: %v", err)
	}
	if outcome != OutcomeApplied {
		t.Fatalf("a first grant must be applied, got %v", outcome)
	}
	if got := state.Status(testNow); got != StatusActive {
		t.Fatalf("a granted and unexpired source must be active, got %v", got)
	}
}

func TestReplayingTheSameEventChangesNothing(t *testing.T) {
	state := NewState(testKey())
	event := grantEvent("evt_1", "item_1", 1, expiresAt(60000))
	if _, err := apply(t, state, event, Policy{}); err != nil {
		t.Fatalf("the first delivery must be accepted: %v", err)
	}

	outcome, err := apply(t, state, event, Policy{})
	if err != nil {
		t.Fatalf("a replayed delivery must not be an error: %v", err)
	}
	if outcome != OutcomeDuplicate {
		t.Fatalf("a replayed delivery must be reported as a duplicate, got %v", outcome)
	}
	if len(state.Sources()) != 1 {
		t.Fatalf("a replay must not add a source: %v", state.Sources())
	}
}

func TestTheSameEventIDWithDifferentContentIsRefused(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the first delivery must be accepted: %v", err)
	}

	changed := grantEvent("evt_1", "item_1", 1, expiresAt(120000))
	if _, err := apply(t, state, changed, Policy{}); !errors.Is(err, ErrEventConflict) {
		t.Fatalf("an identifier reused with different content must be refused, got %v", err)
	}
	if got := state.Status(testNow); got != StatusActive {
		t.Fatalf("a refused event must not change the state, got %v", got)
	}
}

func TestAnOlderRevisionDoesNotRollTheSourceBack(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_2", "item_1", 2, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the newer revision must be accepted: %v", err)
	}

	outcome, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(10)), Policy{})
	if err != nil {
		t.Fatalf("an older revision must not be an error: %v", err)
	}
	if outcome != OutcomeUnchanged {
		t.Fatalf("an older revision must leave the state unchanged, got %v", outcome)
	}
	sources := state.Sources()
	if len(sources) != 1 || sources[0].Revision != 2 {
		t.Fatalf("the newer revision must stay authoritative: %v", sources)
	}
}

func TestARevokeThatArrivesFirstKeepsTheSourceRevoked(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, revokeEvent("evt_revoke", "item_1", 2, "REFUND"), Policy{}); err != nil {
		t.Fatalf("a revoke must be accepted: %v", err)
	}

	outcome, err := apply(t, state, grantEvent("evt_grant", "item_1", 1, expiresAt(60000)), Policy{})
	if err != nil {
		t.Fatalf("a late payment event must not be an error: %v", err)
	}
	if outcome != OutcomeUnchanged {
		t.Fatalf("a late payment event must leave the state unchanged, got %v", outcome)
	}
	if got := state.Status(testNow); got != StatusRevoked {
		t.Fatalf("a revoke that arrived first must keep the source revoked, got %v", got)
	}
}

func TestARevokedSourceCannotBeGrantedAgain(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, revokeEvent("evt_revoke", "item_1", 1, "REFUND"), Policy{}); err != nil {
		t.Fatalf("a revoke must be accepted: %v", err)
	}

	if _, err := apply(t, state, grantEvent("evt_grant", "item_1", 2, expiresAt(60000)), Policy{}); !errors.Is(err, ErrSourceRevoked) {
		t.Fatalf("a later grant on a revoked source must be refused, got %v", err)
	}
	if got := state.Status(testNow); got != StatusRevoked {
		t.Fatalf("a refused grant must not restore the source, got %v", got)
	}
}

func TestTheSameRevisionWithDifferentContentIsRefused(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the first delivery must be accepted: %v", err)
	}

	changed := grantEvent("evt_2", "item_1", 1, expiresAt(120000))
	if _, err := apply(t, state, changed, Policy{}); !errors.Is(err, ErrEventConflict) {
		t.Fatalf("the same revision with different content must be refused, got %v", err)
	}
}

func TestRevokingOneSourceLeavesTheOtherActive(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the first grant must be accepted: %v", err)
	}
	if _, err := apply(t, state, grantEvent("evt_2", "item_2", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the second grant must be accepted: %v", err)
	}

	if _, err := apply(t, state, revokeEvent("evt_3", "item_1", 2, "REFUND"), Policy{}); err != nil {
		t.Fatalf("the revoke must be accepted: %v", err)
	}
	if got := state.Status(testNow); got != StatusActive {
		t.Fatalf("the second source must keep the entitlement active, got %v", got)
	}
}

func TestAnExpiredSourceIsNotActive(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, expiresAt(0)), Policy{}); err != nil {
		t.Fatalf("a grant that expires now must be accepted: %v", err)
	}
	if got := state.Status(testNow); got != StatusExpired {
		t.Fatalf("a source that expires at the current time must not be active, got %v", got)
	}

	if _, err := apply(t, state, grantEvent("evt_2", "item_2", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the second grant must be accepted: %v", err)
	}
	if got := state.Status(testNow); got != StatusActive {
		t.Fatalf("an unexpired source must make the entitlement active, got %v", got)
	}
}

func TestAnAbsentExpiryIsRefused(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, nil), Policy{}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("a grant without an expiry must be refused, got %v", err)
	}
	if len(state.Sources()) != 0 {
		t.Fatalf("a refused event must not add a source: %v", state.Sources())
	}
}

func TestUnlimitedAccessNeedsThePolicyToAllowIt(t *testing.T) {
	state := NewState(testKey())
	unlimited := int64(0)

	if _, err := apply(t, state, grantEvent("evt_1", "item_1", 1, &unlimited), Policy{}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("an unlimited grant must be refused unless the policy allows it, got %v", err)
	}

	outcome, err := apply(t, state, grantEvent("evt_1", "item_1", 1, &unlimited), Policy{AllowUnlimitedAccess: true})
	if err != nil {
		t.Fatalf("an unlimited grant must be accepted when the policy allows it: %v", err)
	}
	if outcome != OutcomeApplied {
		t.Fatalf("the grant must be applied, got %v", outcome)
	}
	if got := state.Status(testNow + 1000000); got != StatusActive {
		t.Fatalf("an unlimited grant must stay active, got %v", got)
	}
}

func TestARevokeNeedsAControlledReason(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, revokeEvent("evt_1", "item_1", 1, ""), Policy{}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("a revoke without a reason must be refused, got %v", err)
	}

	long := make([]byte, MaxReasonCodeLength+1)
	for i := range long {
		long[i] = 'A'
	}
	if _, err := apply(t, state, revokeEvent("evt_2", "item_1", 1, string(long)), Policy{}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("an unbounded reason must be refused, got %v", err)
	}
	if len(state.Sources()) != 0 {
		t.Fatalf("a refused event must not add a source: %v", state.Sources())
	}
}

func TestAnEventForAnotherBuyerOrContentIsRefused(t *testing.T) {
	otherBuyer := grantEvent("evt_1", "item_1", 1, expiresAt(60000))
	otherBuyer.BuyerUserID = "buyer_other"
	otherContent := grantEvent("evt_2", "item_1", 1, expiresAt(60000))
	otherContent.ContentVersion = 2
	otherTenant := grantEvent("evt_3", "item_1", 1, expiresAt(60000))
	otherTenant.Origin.TenantID = "tenant_other"

	state := NewState(testKey())
	for _, event := range []Event{otherBuyer, otherContent, otherTenant} {
		if _, err := apply(t, state, event, Policy{}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("an event of another aggregate must be refused, got %v", err)
		}
	}
	if len(state.Sources()) != 0 {
		t.Fatalf("a refused event must not add a source: %v", state.Sources())
	}
}

func TestAMalformedEventIsRefused(t *testing.T) {
	cases := map[string]func(Event) Event{
		"without an event identifier": func(e Event) Event { e.EventID = ""; return e },
		"without an order":            func(e Event) Event { e.OrderID = ""; return e },
		"without an order item":       func(e Event) Event { e.OrderItemID = ""; return e },
		"without an offer":            func(e Event) Event { e.OfferID = ""; return e },
		"without an issuer":           func(e Event) Event { e.Origin.IssuerID = ""; return e },
		"with a zero revision":        func(e Event) Event { e.Revision = 0; return e },
		"with a zero paid time":       func(e Event) Event { e.PaidAt = 0; return e },
		"with an unknown action":      func(e Event) Event { e.Action = Action("SOMETHING"); return e },
		"with a negative expiry":      func(e Event) Event { value := int64(-1); e.AccessExpiresAt = &value; return e },
	}

	for name, mutate := range cases {
		state := NewState(testKey())
		event := mutate(grantEvent("evt_1", "item_1", 1, expiresAt(60000)))
		if _, err := apply(t, state, event, Policy{}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("an event %s must be refused, got %v", name, err)
		}
		if len(state.Sources()) != 0 {
			t.Fatalf("an event %s must not add a source: %v", name, state.Sources())
		}
	}
}

func TestTheSourcesAreReportedInAStableOrder(t *testing.T) {
	state := NewState(testKey())
	if _, err := apply(t, state, grantEvent("evt_1", "item_b", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the first grant must be accepted: %v", err)
	}
	if _, err := apply(t, state, grantEvent("evt_2", "item_a", 1, expiresAt(60000)), Policy{}); err != nil {
		t.Fatalf("the second grant must be accepted: %v", err)
	}

	sources := state.Sources()
	if len(sources) != 2 || sources[0].OrderItemID != "item_a" || sources[1].OrderItemID != "item_b" {
		t.Fatalf("the sources must be ordered by their order item: %v", sources)
	}
}
