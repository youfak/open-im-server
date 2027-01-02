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

// Package paidaccess holds the server side rules of a paid message entitlement
// (AGENTS.md sections 115 to 121).
//
// An entitlement says that one buyer may read one content version of one paid
// message. It is a fact about a purchase, never about a key: this package
// never sees a content key, a passphrase, a message body or an attachment
// secret, and it must never be given one.
//
// The rules it implements:
//
//   - an event is identified by the tenant, the issuer and the event
//     identifier; the same event delivered again changes nothing, and the same
//     identifier with different content is refused;
//   - a source is one order item; within a source the highest revision is
//     authoritative, so an older event never rolls the state back;
//   - a revoked source is final: a late payment event does not restore it and a
//     later grant on it is refused, because a re-purchase has to arrive as a
//     new source;
//   - an entitlement is active while any granted source has not expired; a
//     source that expires at or before the current time does not count;
//   - an absent expiry is never read as unlimited access, and an explicit zero
//     is only accepted when the policy of the integration allows it;
//   - a revocation has to carry a controlled reason category rather than free
//     text.
//
// Scope of this slice: the rules, the authoritative model and a tested
// in-memory reference implementation. There is no production store, no
// protocol message, no RPC and no caller, so nothing in the server writes or
// reads this package today and no client may treat it as an active ledger.
//
// The payment integration does not exist. Every event in the tests of this
// package is a synthetic order, no money moves and no payment provider is
// contacted; the boundary of the simulation is this package.
//
// The service to service entry that would carry these events is deliberately
// not bound here: which credential may grant an entitlement is a trust
// boundary decision (AGENTS.md section 118.1) and is not made by this package.
//
// An event identifier is unique within one aggregate in this slice. A store
// that persists these aggregates needs a unique index across aggregates on the
// tenant, the issuer and the event identifier before it is used in production.
package paidaccess

import (
	"errors"
	"sort"
)

// MaxReasonCodeLength bounds the controlled reason category of a revocation.
const MaxReasonCodeLength = 64

// Errors returned by this package. Callers must distinguish them: collapsing
// ErrEventConflict into a duplicate would apply one identifier twice with
// different content, and collapsing ErrSourceRevoked into success would
// restore an entitlement that a refund removed.
var (
	// ErrInvalidEvent means a required field is missing, malformed or belongs
	// to another aggregate.
	ErrInvalidEvent = errors.New("paidaccess: the event is not acceptable")
	// ErrEventConflict means an identifier was already used with different
	// content. The event must be refused rather than applied.
	ErrEventConflict = errors.New("paidaccess: the identifier was already used with different content")
	// ErrSourceRevoked means a grant arrived for a source that was already
	// revoked. The source stays revoked and nothing may be written.
	ErrSourceRevoked = errors.New("paidaccess: the source was revoked and cannot be granted again")
)

// Origin is the authenticated caller of an event. It comes from the trusted
// authentication mapping, never from the payload of the event.
type Origin struct {
	TenantID string
	IssuerID string
}

// Key identifies the aggregate an entitlement belongs to.
type Key struct {
	TenantID       string
	BuyerUserID    string
	PaidMessageID  string
	ContentVersion int64
}

// Action is what an event does to a source.
type Action string

const (
	// ActionGrant records that a buyer may read the content.
	ActionGrant Action = "GRANT"
	// ActionRevoke records that a source no longer grants access.
	ActionRevoke Action = "REVOKE"
)

// Event is one authorisation notification of the business system.
type Event struct {
	Origin Origin
	// EventID identifies this delivery. Re-delivering it must change nothing.
	EventID string
	// OrderID and OrderItemID identify the purchase and the source.
	OrderID     string
	OrderItemID string
	// PaidMessageID and ContentVersion identify what was bought.
	PaidMessageID  string
	ContentVersion int64
	// OfferID identifies the commercial offer the order was priced against.
	OfferID string
	// BuyerUserID is the account the entitlement belongs to.
	BuyerUserID string
	Action      Action
	// Revision orders the events of one source.
	Revision int64
	// PaidAt is the payment time in Unix milliseconds.
	PaidAt int64
	// AccessExpiresAt is the end of the access in Unix milliseconds. A nil
	// value means the event did not say, which is never read as unlimited
	// access. A zero value means unlimited and is only accepted when the
	// policy allows it.
	AccessExpiresAt *int64
	// ReasonCode is the controlled reason category of a revocation.
	ReasonCode string
}

// Policy is what the integration allows.
type Policy struct {
	// AllowUnlimitedAccess accepts an explicit zero expiry. Without it an
	// entitlement always has an end.
	AllowUnlimitedAccess bool
}

// Outcome says what an accepted event did.
type Outcome int

const (
	// OutcomeApplied means the state changed.
	OutcomeApplied Outcome = iota
	// OutcomeDuplicate means this exact event was already applied.
	OutcomeDuplicate
	// OutcomeUnchanged means the event was accepted and left the state as it
	// was, because it is older than the authoritative revision or repeats it.
	OutcomeUnchanged
)

// Status is the state of an entitlement at one moment.
type Status int

const (
	// StatusUnknown means no source is known.
	StatusUnknown Status = iota
	// StatusActive means at least one granted source has not expired.
	StatusActive
	// StatusExpired means every granted source has expired.
	StatusExpired
	// StatusRevoked means every known source was revoked.
	StatusRevoked
)

// SourceRecord is the authoritative state of one order item.
type SourceRecord struct {
	OrderItemID     string
	OrderID         string
	OfferID         string
	IssuerID        string
	EventID         string
	Revision        int64
	Action          Action
	PaidAt          int64
	AccessExpiresAt *int64
	ReasonCode      string
}

// State is the aggregate of one entitlement. It is not safe for concurrent
// use: a store has to serialise the events of one aggregate.
type State struct {
	key     Key
	sources map[string]SourceRecord
	events  map[string]fingerprint
}

// NewState returns an empty aggregate.
func NewState(key Key) *State {
	return &State{
		key:     key,
		sources: make(map[string]SourceRecord),
		events:  make(map[string]fingerprint),
	}
}

// Key returns the aggregate this state belongs to.
func (s *State) Key() Key {
	return s.key
}

// Apply applies one event and reports what it did.
//
// An event of another aggregate, a malformed event and a revocation without a
// controlled reason are refused with ErrInvalidEvent and change nothing. An
// identifier that was already used with different content is refused with
// ErrEventConflict. A grant for a source that was already revoked is refused
// with ErrSourceRevoked.
func (s *State) Apply(event Event, policy Policy) (Outcome, error) {
	if err := s.validate(event, policy); err != nil {
		return OutcomeUnchanged, err
	}

	seen, known := s.events[eventKey(event)]
	if known {
		if seen == fingerprintOf(event) {
			return OutcomeDuplicate, nil
		}
		return OutcomeUnchanged, ErrEventConflict
	}

	record, exists := s.sources[event.OrderItemID]
	switch {
	case exists && record.Revision > event.Revision:
		// An older event never rolls the state back, and the fact that it
		// arrived is kept so a later replay is still recognised.
		s.events[eventKey(event)] = fingerprintOf(event)
		return OutcomeUnchanged, nil
	case exists && record.Revision == event.Revision:
		if sourceContentOfRecord(record) != sourceContentOf(event) {
			return OutcomeUnchanged, ErrEventConflict
		}
		s.events[eventKey(event)] = fingerprintOf(event)
		return OutcomeUnchanged, nil
	case exists && record.Action == ActionRevoke && event.Action == ActionGrant:
		return OutcomeUnchanged, ErrSourceRevoked
	}

	s.sources[event.OrderItemID] = sourceRecordOf(event)
	s.events[eventKey(event)] = fingerprintOf(event)
	return OutcomeApplied, nil
}

// Status returns the state of the entitlement at now, which is in Unix
// milliseconds. Active wins over expired, and expired over revoked.
func (s *State) Status(now int64) Status {
	if len(s.sources) == 0 {
		return StatusUnknown
	}
	granted := false
	revoked := false
	for _, record := range s.sources {
		switch record.Action {
		case ActionGrant:
			granted = true
			if record.AccessExpiresAt == nil {
				continue
			}
			if *record.AccessExpiresAt == 0 || *record.AccessExpiresAt > now {
				return StatusActive
			}
		case ActionRevoke:
			revoked = true
		}
	}
	if granted {
		return StatusExpired
	}
	if revoked {
		return StatusRevoked
	}
	return StatusUnknown
}

// Sources returns the sources ordered by their order item. The returned
// records are copies: a caller cannot change the state through them.
func (s *State) Sources() []SourceRecord {
	records := make([]SourceRecord, 0, len(s.sources))
	for _, record := range s.sources {
		copied := record
		if record.AccessExpiresAt != nil {
			value := *record.AccessExpiresAt
			copied.AccessExpiresAt = &value
		}
		records = append(records, copied)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].OrderItemID < records[j].OrderItemID
	})
	return records
}

func (s *State) validate(event Event, policy Policy) error {
	if event.Origin.TenantID == "" || event.Origin.IssuerID == "" {
		return ErrInvalidEvent
	}
	if event.EventID == "" || event.OrderID == "" || event.OrderItemID == "" || event.OfferID == "" {
		return ErrInvalidEvent
	}
	if event.BuyerUserID == "" || event.PaidMessageID == "" {
		return ErrInvalidEvent
	}
	if event.ContentVersion <= 0 || event.Revision <= 0 || event.PaidAt <= 0 {
		return ErrInvalidEvent
	}
	switch event.Action {
	case ActionGrant:
		if event.AccessExpiresAt == nil || *event.AccessExpiresAt < 0 {
			return ErrInvalidEvent
		}
		if *event.AccessExpiresAt == 0 && !policy.AllowUnlimitedAccess {
			return ErrInvalidEvent
		}
	case ActionRevoke:
		if !validReasonCode(event.ReasonCode) {
			return ErrInvalidEvent
		}
	default:
		return ErrInvalidEvent
	}
	if event.Origin.TenantID != s.key.TenantID ||
		event.BuyerUserID != s.key.BuyerUserID ||
		event.PaidMessageID != s.key.PaidMessageID ||
		event.ContentVersion != s.key.ContentVersion {
		return ErrInvalidEvent
	}
	return nil
}

// validReasonCode accepts a category token: letters, digits and underscores,
// bounded in length. Free text is refused because a reason travels to clients.
func validReasonCode(reason string) bool {
	if reason == "" || len(reason) > MaxReasonCodeLength {
		return false
	}
	for _, r := range reason {
		switch {
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '_':
		default:
			return false
		}
	}
	return true
}

func eventKey(event Event) string {
	return event.Origin.TenantID + "\x00" + event.Origin.IssuerID + "\x00" + event.EventID
}

// fingerprint is the whole content of an event, comparable by value.
type fingerprint struct {
	tenantID        string
	issuerID        string
	eventID         string
	orderID         string
	orderItemID     string
	paidMessageID   string
	contentVersion  int64
	offerID         string
	buyerUserID     string
	action          Action
	revision        int64
	paidAt          int64
	hasExpiry       bool
	accessExpiresAt int64
	reasonCode      string
}

func fingerprintOf(event Event) fingerprint {
	value := fingerprint{
		tenantID:       event.Origin.TenantID,
		issuerID:       event.Origin.IssuerID,
		eventID:        event.EventID,
		orderID:        event.OrderID,
		orderItemID:    event.OrderItemID,
		paidMessageID:  event.PaidMessageID,
		contentVersion: event.ContentVersion,
		offerID:        event.OfferID,
		buyerUserID:    event.BuyerUserID,
		action:         event.Action,
		revision:       event.Revision,
		paidAt:         event.PaidAt,
		reasonCode:     event.ReasonCode,
	}
	if event.AccessExpiresAt != nil {
		value.hasExpiry = true
		value.accessExpiresAt = *event.AccessExpiresAt
	}
	return value
}

// sourceContent is what one revision of a source says, without the identifier
// of the delivery that carried it.
type sourceContent struct {
	issuerID        string
	orderID         string
	offerID         string
	action          Action
	revision        int64
	paidAt          int64
	hasExpiry       bool
	accessExpiresAt int64
	reasonCode      string
}

func sourceContentOf(event Event) sourceContent {
	value := sourceContent{
		issuerID:   event.Origin.IssuerID,
		orderID:    event.OrderID,
		offerID:    event.OfferID,
		action:     event.Action,
		revision:   event.Revision,
		paidAt:     event.PaidAt,
		reasonCode: event.ReasonCode,
	}
	if event.AccessExpiresAt != nil {
		value.hasExpiry = true
		value.accessExpiresAt = *event.AccessExpiresAt
	}
	return value
}

func sourceContentOfRecord(record SourceRecord) sourceContent {
	value := sourceContent{
		issuerID:   record.IssuerID,
		orderID:    record.OrderID,
		offerID:    record.OfferID,
		action:     record.Action,
		revision:   record.Revision,
		paidAt:     record.PaidAt,
		reasonCode: record.ReasonCode,
	}
	if record.AccessExpiresAt != nil {
		value.hasExpiry = true
		value.accessExpiresAt = *record.AccessExpiresAt
	}
	return value
}

func sourceRecordOf(event Event) SourceRecord {
	record := SourceRecord{
		OrderItemID: event.OrderItemID,
		OrderID:     event.OrderID,
		OfferID:     event.OfferID,
		IssuerID:    event.Origin.IssuerID,
		EventID:     event.EventID,
		Revision:    event.Revision,
		Action:      event.Action,
		PaidAt:      event.PaidAt,
		ReasonCode:  event.ReasonCode,
	}
	if event.AccessExpiresAt != nil {
		value := *event.AccessExpiresAt
		record.AccessExpiresAt = &value
	}
	return record
}
