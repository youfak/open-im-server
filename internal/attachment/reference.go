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

package attachment

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// Errors of the reference model.
var (
	// ErrReclaimReasonRequired means a review was asked for without saying why a
	// reclamation is being considered. The blocking rules depend on the reason.
	ErrReclaimReasonRequired = errors.New("attachment: a reclamation review needs its reason")
	// ErrDerivedLinkInvalid means a derived link points at an object that cannot
	// be read, so the group cannot be determined.
	ErrDerivedLinkInvalid = errors.New("attachment: invalid derived link")
	// ErrDerivedSelfLink means an object was declared to derive from itself.
	ErrDerivedSelfLink = errors.New("attachment: an object cannot derive from itself")
	// ErrDerivedCrossAccount means a derived object belongs to another account.
	ErrDerivedCrossAccount = errors.New("attachment: a derived object must belong to the same account")
	// ErrDerivedCrossAttachment means a derived object does not derive from the
	// object it was linked to.
	ErrDerivedCrossAttachment = errors.New("attachment: a derived object must derive from the object it is linked to")
	// ErrGroupTooLarge means a derived group exceeded the reviewed bound. A group
	// that cannot be enumerated must never be reclaimed blindly.
	ErrGroupTooLarge = errors.New("attachment: derived group too large")
)

// maxGroupMembers bounds a derived group. It exists so a corrupted or hostile
// link graph cannot turn one review into an unbounded walk.
const maxGroupMembers = 512

// ReclaimReason says why a reclamation is being considered.
//
// The reason decides whether references block the reclamation, so it is
// mandatory: a review without a reason is refused.
type ReclaimReason int32

const (
	ReclaimReasonUnspecified ReclaimReason = 0
	// ReclaimReasonStorageExpiry is the end of the SERVER STORAGE lifetime
	// (AGENTS.md section 16.1).
	ReclaimReasonStorageExpiry ReclaimReason = 1
	// ReclaimReasonUnreferenced is an upload that no message ever referenced.
	ReclaimReasonUnreferenced ReclaimReason = 2
	// ReclaimReasonOrphan is a periodic orphan scan.
	ReclaimReasonOrphan ReclaimReason = 3
	// ReclaimReasonDestruction covers a revoke, a both-side deletion, a message
	// expiry, a burn-after-reading, a consumed one-time media and an explicit
	// attachment destruction deadline.
	ReclaimReasonDestruction ReclaimReason = 4
	// ReclaimReasonMigration is a migrated attachment whose old object was
	// verified.
	ReclaimReasonMigration ReclaimReason = 5
	// ReclaimReasonCompensation is a cleanup after a failed transaction.
	ReclaimReasonCompensation ReclaimReason = 6
)

// referencesBlock reports whether an authoritative reference blocks this kind
// of reclamation.
//
// Server storage expiry is the one reason that reclaims the remote copy while a
// message still references the attachment: the message keeps a placeholder, a
// client keeps the copy it already downloaded, and no local destruction is
// triggered. Keeping the object forever because a message still points at it is
// exactly what the requirement forbids. Every other reason needs an empty
// authoritative reference set.
func (r ReclaimReason) referencesBlock() bool {
	return r != ReclaimReasonStorageExpiry
}

// String returns a stable name for logs.
func (r ReclaimReason) String() string {
	switch r {
	case ReclaimReasonStorageExpiry:
		return "STORAGE_EXPIRY"
	case ReclaimReasonUnreferenced:
		return "UNREFERENCED"
	case ReclaimReasonOrphan:
		return "ORPHAN"
	case ReclaimReasonDestruction:
		return "DESTRUCTION"
	case ReclaimReasonMigration:
		return "MIGRATION"
	case ReclaimReasonCompensation:
		return "COMPENSATION"
	default:
		return fmt.Sprintf("UNSPECIFIED(%d)", int32(r))
	}
}

// RetentionPolicy reports a forced retention that blocks every reclamation.
//
// It covers the group and system policies of ADR 0009 section 2.15: a group
// dissolution policy, an account cancellation policy, a legal hold. It is an
// interface so the lifecycle domain does not depend on the policy domain.
type RetentionPolicy interface {
	// ForcedRetention reports whether the object must not be reclaimed now, and
	// why. The reason is for the operator; it must never contain attachment
	// content, a file name or a media property.
	ForcedRetention(ctx context.Context, o *e2eestore.AttachmentObject) (bool, string, error)
}

// ObjectReview is the authoritative answer for one object.
type ObjectReview struct {
	ObjectID string
	State    e2eestore.AttachmentState

	// References is the AUTHORITATIVE set, read with ListReferences. It holds
	// every stored row, including the tombstones of the references that were
	// revoked or destroyed.
	References []*e2eestore.AttachmentReference
	// Valid is the subset of References that still holds the object.
	Valid []*e2eestore.AttachmentReference
	// Invalid is the subset that no longer holds it: access was revoked, the
	// reference was destroyed, or its own access window ended.
	Invalid []*e2eestore.AttachmentReference
	// Blocking is the subset of Valid that blocks this reclamation.
	Blocking []*e2eestore.AttachmentReference

	// AdvisoryCount is what the counter says. It is never used for a decision.
	AdvisoryCount int64
	// AuthoritativeCount is len(References).
	AuthoritativeCount int64
	// CounterDrift is AdvisoryCount - AuthoritativeCount. Anything but zero is
	// an alarm for the reconciliation task.
	CounterDrift int64

	ForcedRetention       bool
	ForcedRetentionReason string
	// UnknownState is true when the stored state is not one of the twelve
	// reviewed states. Such an object is never reclaimed.
	UnknownState bool
	// DeadlineNotReached is true when the reason carries a deadline that has not
	// ended yet.
	DeadlineNotReached bool
	// StillAcceptsReferences is true when the object could still gain a new
	// reference, so the authoritative set read here could be invalidated before
	// the physical deletion.
	StillAcceptsReferences bool

	// MayReclaim is the decision. It is derived from the authoritative set, the
	// forced retention and the deadline, never from the counter.
	MayReclaim bool
}

// Review is the authoritative answer for one object or for a derived group.
type Review struct {
	Reason  ReclaimReason
	Objects []*ObjectReview
	// MayReclaim is true only when every reviewed object may be reclaimed.
	MayReclaim bool
}

// Reviewer answers "may this object be reclaimed" from the authoritative
// reference state.
//
// It is the mandatory path before any physical deletion: a counter must never
// be the basis of a deletion, and the upstream GetKeyCount(engine, key) style
// row count must not be used at all (ADR 0009 section 2.15).
//
// A review for a reason whose references block is only meaningful after access
// was revoked: the object must already be in a state that refuses new
// references, otherwise the review can be invalidated by a racing forward.
type Reviewer struct {
	store  e2eestore.AttachmentStore
	policy RetentionPolicy
	// now returns Unix milliseconds. It is injectable so a test can pin time.
	now func() int64
}

// NewReviewer returns a reviewer. A nil policy means no forced retention is
// configured; a nil now uses the wall clock.
func NewReviewer(store e2eestore.AttachmentStore, policy RetentionPolicy, now func() int64) *Reviewer {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Reviewer{store: store, policy: policy, now: now}
}

// Review answers for one object.
func (r *Reviewer) Review(ctx context.Context, objectID string, reason ReclaimReason) (*Review, error) {
	if reason == ReclaimReasonUnspecified {
		return nil, ErrReclaimReasonRequired
	}
	one, err := r.reviewObject(ctx, objectID, reason, map[string]bool{objectID: true})
	if err != nil {
		return nil, err
	}
	return &Review{Reason: reason, Objects: []*ObjectReview{one}, MayReclaim: one.MayReclaim}, nil
}

// reviewObject builds the authoritative review of one object.
func (r *Reviewer) reviewObject(
	ctx context.Context,
	objectID string,
	reason ReclaimReason,
	group map[string]bool,
) (*ObjectReview, error) {
	o, err := r.store.GetObject(ctx, objectID)
	if err != nil {
		return nil, err
	}
	// The authoritative query. Every decision below is derived from it.
	refs, err := r.store.ListReferences(ctx, objectID)
	if err != nil {
		return nil, err
	}
	// The advisory counter, read only so a drift can be reported.
	advisory, err := r.store.CountReferences(ctx, objectID)
	if err != nil {
		return nil, err
	}

	review := &ObjectReview{
		ObjectID:           objectID,
		State:              o.State,
		References:         refs,
		AdvisoryCount:      advisory,
		AuthoritativeCount: int64(len(refs)),
		CounterDrift:       advisory - int64(len(refs)),
		UnknownState:       !IsKnownState(o.State),
		MayReclaim:         true,
	}

	now := r.now()
	for _, ref := range refs {
		// Only a reference that still holds the object can block a physical
		// reclamation (ADR 0014 section 4.6). A revoked, destroyed or expired
		// reference is kept as a record of what happened and blocks nothing.
		if !ref.BlocksReclaim(now) {
			review.Invalid = append(review.Invalid, ref)
			continue
		}
		review.Valid = append(review.Valid, ref)
		// A derived link that points at a member of the reviewed group is the
		// group itself, not a blocker: it is reclaimed together with the group.
		if ref.Kind == e2eestore.AttachmentReferenceDerived && group[ref.HolderID] {
			continue
		}
		review.Blocking = append(review.Blocking, ref)
	}

	if reason.referencesBlock() && len(review.Blocking) > 0 {
		review.MayReclaim = false
	}
	// A review is only stable once the object can no longer gain a reference.
	// Otherwise a forward that lands between this review and the physical
	// deletion would be deleted with the object, which is exactly the race the
	// authoritative re-check exists to prevent. Access revocation therefore has
	// to come first (AGENTS.md section 16.7).
	//
	// Server storage expiry is the exception: it does not wait for references at
	// all, and an object whose storage lifetime ended must not become
	// downloadable again, so a late reference cannot resurrect it.
	if reason.referencesBlock() && o.State.AcceptsReferences() {
		review.StillAcceptsReferences = true
		review.MayReclaim = false
	}
	if review.UnknownState {
		// An object whose state cannot be read must never be reclaimed.
		review.MayReclaim = false
	}
	if !r.deadlineReached(o, reason) {
		review.DeadlineNotReached = true
		review.MayReclaim = false
	}
	if r.policy != nil {
		forced, why, err := r.policy.ForcedRetention(ctx, o)
		if err != nil {
			return nil, err
		}
		review.ForcedRetention = forced
		review.ForcedRetentionReason = why
		if forced {
			review.MayReclaim = false
		}
	}
	return review, nil
}

// deadlineReached reports whether the deadline that belongs to the reason has
// ended. A reason without a deadline always passes.
func (r *Reviewer) deadlineReached(o *e2eestore.AttachmentObject, reason ReclaimReason) bool {
	switch reason {
	case ReclaimReasonStorageExpiry:
		return StorageLifetimeEnded(o, r.now())
	case ReclaimReasonUnreferenced:
		return o.UnreferencedExpiresAt > 0 && o.UnreferencedExpiresAt <= r.now()
	default:
		return true
	}
}

// ReviewGroup answers for an object together with every object derived from it.
//
// A thumbnail, a cover and a waveform are reclaimed as a group with their
// original. Every member is reviewed on its own authoritative reference set,
// and the group may be reclaimed only when every member may be reclaimed.
func (r *Reviewer) ReviewGroup(ctx context.Context, objectID string, reason ReclaimReason) (*Review, error) {
	if reason == ReclaimReasonUnspecified {
		return nil, ErrReclaimReasonRequired
	}
	members, err := r.collectGroup(ctx, objectID)
	if err != nil {
		return nil, err
	}
	group := make(map[string]bool, len(members))
	for _, id := range members {
		group[id] = true
	}
	out := &Review{Reason: reason, Objects: make([]*ObjectReview, 0, len(members)), MayReclaim: true}
	for _, id := range members {
		one, err := r.reviewObject(ctx, id, reason, group)
		if err != nil {
			return nil, err
		}
		out.Objects = append(out.Objects, one)
		if !one.MayReclaim {
			out.MayReclaim = false
		}
	}
	return out, nil
}

// collectGroup returns the object and every object derived from it, following
// derived links transitively.
//
// Every link is validated: a link that crosses an account or an attachment is
// refused, because a group that cannot be trusted must never be reclaimed.
func (r *Reviewer) collectGroup(ctx context.Context, objectID string) ([]string, error) {
	seen := make(map[string]bool)
	order := make([]string, 0, 8)
	queue := []string{objectID}

	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(order) >= maxGroupMembers {
			return nil, ErrGroupTooLarge
		}

		o, err := r.store.GetObject(ctx, id)
		if err != nil {
			return nil, err
		}
		order = append(order, id)

		refs, err := r.store.ListReferences(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			if ref.Kind != e2eestore.AttachmentReferenceDerived {
				continue
			}
			// A derived link that no longer holds the object is not followed:
			// a destroyed link must never make an object part of a group
			// reclamation. The object is then left to its own review.
			if !ref.BlocksReclaim(r.now()) {
				continue
			}
			if seen[ref.HolderID] {
				continue
			}
			derived, err := r.store.GetObject(ctx, ref.HolderID)
			if err != nil {
				return nil, fmt.Errorf("%w: %s -> %s: %v", ErrDerivedLinkInvalid, id, ref.HolderID, err)
			}
			if err := ValidateDerivedLink(o, derived); err != nil {
				return nil, err
			}
			queue = append(queue, ref.HolderID)
		}
	}
	return order, nil
}

// ValidateDerivedLink checks that derived really is a derived object of original.
//
// A derived object must belong to the same account and must actually derive
// from the object it is linked to. A link that crosses an account or an
// attachment is refused, so a group reclamation can never reach an object that
// belongs to somebody else or to another attachment.
func ValidateDerivedLink(original, derived *e2eestore.AttachmentObject) error {
	if original == nil || derived == nil {
		return ErrDerivedLinkInvalid
	}
	if original.ObjectID == derived.ObjectID {
		return ErrDerivedSelfLink
	}
	if original.OwnerUserID != derived.OwnerUserID {
		return ErrDerivedCrossAccount
	}
	if derived.DerivedFromObjectID != original.ObjectID {
		return ErrDerivedCrossAttachment
	}
	return nil
}

// AddDerivedReference registers derived as a derived object of original.
//
// It is the only sanctioned way to create a derived link, because it validates
// the link before the authoritative set is written.
func (r *Reviewer) AddDerivedReference(
	ctx context.Context,
	originalID, derivedID string,
) (*e2eestore.AttachmentReference, error) {
	original, err := r.store.GetObject(ctx, originalID)
	if err != nil {
		return nil, err
	}
	derived, err := r.store.GetObject(ctx, derivedID)
	if err != nil {
		return nil, err
	}
	if err := ValidateDerivedLink(original, derived); err != nil {
		return nil, err
	}
	// The store generates the reference identifier and copies the attachment
	// identifier from the object record; a caller never supplies either.
	return r.store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:  originalID,
		Kind:      e2eestore.AttachmentReferenceDerived,
		HolderID:  derivedID,
		CreatedAt: r.now(),
	})
}

// RemoveUserReferences removes only the references held by one user.
//
// It is the primitive behind "delete for me only": it never touches a reference
// of another user, it never touches a derived link, and it never deletes an
// object. Whether the object may be reclaimed afterwards is a separate,
// authoritative review.
func (r *Reviewer) RemoveUserReferences(ctx context.Context, objectID, userID string) (int, error) {
	refs, err := r.store.ListReferences(ctx, objectID)
	if err != nil {
		return 0, err
	}
	removed := 0
	now := r.now()
	for _, ref := range refs {
		if ref.Kind == e2eestore.AttachmentReferenceDerived {
			continue
		}
		if ref.UserID != userID {
			continue
		}
		// A reference that no longer holds the object is left as it is: it
		// already blocks nothing, and its record is what a device needs in
		// order to learn what happened to it.
		if !ref.BlocksReclaim(now) {
			continue
		}
		if err := r.store.RemoveReference(ctx, ref); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// RemoveMessageReferences removes every reference produced by one message, for
// every user.
//
// It is the primitive behind a revoke and a both-side deletion: it clears the
// references that message produced, and nothing else. A forward into another
// conversation is an independent reference and is deliberately left alone; it
// blocks the reclamation until it is destroyed on its own.
func (r *Reviewer) RemoveMessageReferences(ctx context.Context, objectID, conversationID string, seq int64) (int, error) {
	refs, err := r.store.ListReferences(ctx, objectID)
	if err != nil {
		return 0, err
	}
	removed := 0
	now := r.now()
	for _, ref := range refs {
		if ref.Kind == e2eestore.AttachmentReferenceDerived {
			continue
		}
		if ref.ConversationID != conversationID || ref.Seq != seq {
			continue
		}
		// A reference that no longer holds the object is left as it is: it
		// already blocks nothing, and its record is what a device needs in
		// order to learn what happened to it.
		if !ref.BlocksReclaim(now) {
			continue
		}
		if err := r.store.RemoveReference(ctx, ref); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// Recount repairs a drifted advisory counter from the authoritative set and
// returns the authoritative count.
//
// The caller never supplies a number: the store counts its own authoritative
// set, so a repair cannot introduce a new drift.
func (r *Reviewer) Recount(ctx context.Context, objectID string) (int64, error) {
	return r.store.RecountReferences(ctx, objectID)
}
