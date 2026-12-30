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
	"errors"
	"fmt"
	"time"

	pbattachment "github.com/openimsdk/protocol/attachment"
)

// The lifetime policy of an attachment (T10.11).
//
// This file decides WHEN an attachment object must be gone and WHICH lifetime
// decides it. It never decides what a client has to do: that follows from the
// kind of the earliest deadline (projection.go).
//
// The three lifetimes stay independent and are never collapsed into one
// number. A server storage expiry reclaims only the REMOTE copy and keeps the
// chat message and an already downloaded local copy; a message expiration and
// an attachment destruction destroy every controlled copy. When several
// lifetimes apply, the earliest one decides WHEN something happens and its
// kind decides WHAT happens.

// Errors of the lifetime policy.
var (
	// ErrTierInvalid means a configured tier cannot be used: it has no name, a
	// duplicate name or a negative lifetime.
	ErrTierInvalid = errors.New("attachment: invalid storage lifetime tier")
	// ErrLifetimeNotAllowed means a requested fixed lifetime is outside the set
	// the deployment allows. It is refused instead of being silently replaced by
	// another lifetime.
	ErrLifetimeNotAllowed = errors.New("attachment: the requested storage lifetime is not allowed")
	// ErrFollowMessageUnresolved means FOLLOW_MESSAGE was asked for before the
	// object is bound to a message. The message lifetime is not known yet, so a
	// server that cannot honour the proposal must fail the call instead of
	// silently substituting another lifetime.
	ErrFollowMessageUnresolved = errors.New("attachment: FOLLOW_MESSAGE cannot be resolved before the object is bound to a message")
	// ErrUnknownStoragePolicy means the requested policy is not one of the
	// reviewed ones. An unknown policy is never treated as the default.
	ErrUnknownStoragePolicy = errors.New("attachment: unknown storage policy")
)

// MinStorageLifetime keeps a request from turning a storage lifetime into a
// value that expires before the upload can finish.
const MinStorageLifetime = time.Minute

// StorageTier is one policy-layer preset of the SERVER STORAGE lifetime.
//
// The protocol deliberately does not hard-code the tiers: the reviewed list
// (one hour, 24 hours, 3 days, 7 days, 15 days, 30 days, 90 days, permanent) is
// configuration, so a deployment can add or remove one without a protocol
// change. A tier name is never an authority: the server returns the
// authoritative deadline instead.
type StorageTier struct {
	Name string
	// TTL is the server storage lifetime of the tier. Zero means permanent.
	TTL time.Duration
}

// DeploymentPolicy is the deployment-wide policy of the SERVER STORAGE
// lifetime.
type DeploymentPolicy struct {
	// DefaultTTL is what a request gets when it asks for the default. It must be
	// positive.
	DefaultTTL time.Duration
	// MaxTTL is the deployment maximum. A sender may shorten the lifetime, never
	// extend it beyond this value. Zero means no deployment maximum.
	MaxTTL time.Duration
	// Tiers are the configured presets. When the list is not empty and
	// AllowCustom is false, a fixed request must match one of them.
	Tiers []StorageTier
	// AllowCustom allows a fixed lifetime that is not one of the tiers.
	AllowCustom bool
}

// GroupLifetimePolicy is the group-shared policy of one group.
//
// A nil policy means the conversation is not a group, or the group has no
// shared policy: only the deployment policy applies. Only a group owner and an
// administrator that holds the permission may change it; a member may shorten
// the lifetime of an attachment they send, never extend it.
type GroupLifetimePolicy struct {
	// DefaultTTL is what a member gets when it asks for the default. Zero means
	// the deployment default applies.
	DefaultTTL time.Duration
	// MaxTTL caps every request in this group. Zero means no group cap.
	MaxTTL time.Duration
}

// StorageLifetimeRequest is what a sender asked for.
type StorageLifetimeRequest struct {
	// Policy mirrors openim.attachment.AttachmentStoragePolicy.
	Policy pbattachment.AttachmentStoragePolicy
	// RequestedTTL is only read when Policy is FIXED_TTL.
	RequestedTTL time.Duration
}

// ValidateTiers checks a configured tier list. A tier with no name, a
// duplicate name or a negative lifetime makes the deployment refuse to start:
// a policy that cannot be resolved must never be applied.
func ValidateTiers(tiers []StorageTier) error {
	seen := make(map[string]bool, len(tiers))
	for _, tier := range tiers {
		if tier.Name == "" {
			return fmt.Errorf("%w: a tier needs a name", ErrTierInvalid)
		}
		if seen[tier.Name] {
			return fmt.Errorf("%w: duplicate tier %q", ErrTierInvalid, tier.Name)
		}
		if tier.TTL < 0 {
			return fmt.Errorf("%w: tier %q has a negative lifetime", ErrTierInvalid, tier.Name)
		}
		seen[tier.Name] = true
	}
	return nil
}

// tightestCap returns the tightest positive cap among the candidates. Zero
// means nothing caps the lifetime.
func tightestCap(candidates ...time.Duration) time.Duration {
	out := time.Duration(0)
	for _, one := range candidates {
		if one <= 0 {
			continue
		}
		if out == 0 || one < out {
			out = one
		}
	}
	return out
}

// clampToCap lowers a lifetime to the cap. A zero cap means no cap.
func clampToCap(ttl, limit time.Duration) time.Duration {
	if limit > 0 && ttl > limit {
		return limit
	}
	return ttl
}

// groupMax returns the group cap, or zero when there is no group policy.
func groupMax(group *GroupLifetimePolicy) time.Duration {
	if group == nil {
		return 0
	}
	return group.MaxTTL
}

// lifetimeAllowed reports whether a fixed lifetime may be accepted. An empty
// tier list, or a deployment that allows custom lifetimes, accepts any positive
// duration; otherwise the request must match a configured tier. A request
// outside the allowed set is refused instead of being silently replaced.
func lifetimeAllowed(requested time.Duration, dep DeploymentPolicy) bool {
	if len(dep.Tiers) == 0 || dep.AllowCustom {
		return true
	}
	for _, tier := range dep.Tiers {
		if tier.TTL == requested {
			return true
		}
	}
	return false
}

// ClampStorageLifetime returns the authoritative SERVER STORAGE lifetime of one
// request.
//
// A sender may shorten the lifetime, never extend it beyond the group or the
// deployment maximum. PERMANENT only takes effect when no forced expiry policy
// applies, and a configured maximum IS such a policy. A zero result with a nil
// error means the object is kept in object storage permanently.
//
// FOLLOW_MESSAGE is refused here: the message lifetime is not known before a
// message references the object, so it is resolved when the object is bound,
// not when the upload is initiated.
func ClampStorageLifetime(
	req StorageLifetimeRequest,
	dep DeploymentPolicy,
	group *GroupLifetimePolicy,
) (time.Duration, error) {
	if dep.DefaultTTL <= 0 {
		return 0, fmt.Errorf("%w: the deployment default storage lifetime must be positive", ErrLifetimeNotAllowed)
	}
	limit := tightestCap(dep.MaxTTL, groupMax(group))

	def := dep.DefaultTTL
	if group != nil && group.DefaultTTL > 0 {
		def = group.DefaultTTL
	}
	def = clampToCap(def, limit)

	switch req.Policy {
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_UNSPECIFIED,
		pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_DEFAULT:
		return def, nil
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FOLLOW_MESSAGE:
		return 0, ErrFollowMessageUnresolved
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_FIXED_TTL:
		if req.RequestedTTL <= 0 {
			return 0, fmt.Errorf("%w: a fixed storage lifetime needs a positive duration", ErrLifetimeNotAllowed)
		}
		if !lifetimeAllowed(req.RequestedTTL, dep) {
			return 0, fmt.Errorf("%w: %s is not a configured tier", ErrLifetimeNotAllowed, req.RequestedTTL)
		}
		requested := req.RequestedTTL
		if requested < MinStorageLifetime {
			requested = MinStorageLifetime
		}
		return clampToCap(requested, limit), nil
	case pbattachment.AttachmentStoragePolicy_ATTACHMENT_STORAGE_POLICY_PERMANENT:
		// Permanent only takes effect when no forced expiry policy applies. A
		// configured deployment or group maximum IS such a policy.
		if limit > 0 {
			return limit, nil
		}
		return 0, nil
	default:
		return 0, ErrUnknownStoragePolicy
	}
}

// DeadlineKind says which lifetime a deadline belongs to.
//
// The kind decides what happens when the deadline fires, so it is never
// collapsed into a single number: a server storage expiry reclaims only the
// remote copy, while a message expiration, a session lifetime and an attachment
// destruction destroy every controlled copy.
type DeadlineKind int32

const (
	// DeadlineNone is not a deadline.
	DeadlineNone DeadlineKind = 0
	// DeadlineServerStorage is the end of the SERVER STORAGE lifetime: the
	// remote object is reclaimed and no new download is granted, while the chat
	// message stays and an already downloaded local copy stays usable.
	DeadlineServerStorage DeadlineKind = 1
	// DeadlineForcedRetentionCap is a forced expiry imposed by a retention
	// policy. It caps the remote copy and does not by itself destroy a local one.
	DeadlineForcedRetentionCap DeadlineKind = 2
	// DeadlineSessionLifecycle is the end of the conversation lifetime.
	DeadlineSessionLifecycle DeadlineKind = 3
	// DeadlineMessageExpiration is the MESSAGE expiration.
	DeadlineMessageExpiration DeadlineKind = 4
	// DeadlineAttachmentDestruction is the ALL-DEVICE DESTRUCTION deadline.
	DeadlineAttachmentDestruction DeadlineKind = 5
	// DeadlineUnreferenced reclaims an upload that no message ever referenced.
	//
	// No client ever received such an object, so it removes the remote copy and
	// never obliges a client to destroy anything.
	DeadlineUnreferenced DeadlineKind = 6
)

// DestroysEveryCopy reports whether a deadline obliges a client to destroy its
// controlled local copy.
//
// A server storage expiry never does: it makes the remote copy unavailable and
// nothing else (AGENTS.md section 16.1).
func (k DeadlineKind) DestroysEveryCopy() bool {
	switch k {
	case DeadlineSessionLifecycle, DeadlineMessageExpiration, DeadlineAttachmentDestruction:
		return true
	default:
		return false
	}
}

// Deadline is one effective deadline. At is unix milliseconds; zero means the
// lifetime never ends, so it is not a candidate for "earliest".
type Deadline struct {
	Kind DeadlineKind
	At   int64
}

// StorageDeadline turns an authoritative server storage lifetime into a
// deadline at nowMs. A zero lifetime means the object is kept permanently, so
// it produces no deadline.
func StorageDeadline(nowMs int64, ttl time.Duration) Deadline {
	if ttl <= 0 {
		return Deadline{Kind: DeadlineServerStorage}
	}
	return Deadline{Kind: DeadlineServerStorage, At: nowMs + ttl.Milliseconds()}
}

// EarliestDeadline returns the earliest deadline among the candidates, and
// whether any of them ends at all.
//
// When several lifetimes apply, the earliest one decides WHEN something
// happens and its kind decides WHAT happens. A zero At is skipped: a lifetime
// that never ends cannot win over one that does. When two deadlines fall on the
// same instant, the one that destroys every controlled copy wins, so a
// destruction is never masked by a storage expiry.
func EarliestDeadline(candidates ...Deadline) (Deadline, bool) {
	var out Deadline
	found := false
	for _, one := range candidates {
		if one.Kind == DeadlineNone || one.At <= 0 {
			continue
		}
		if !found {
			out, found = one, true
			continue
		}
		if one.At < out.At {
			out = one
			continue
		}
		if one.At > out.At {
			continue
		}
		// Same instant. The kind that destroys every controlled copy wins, so a
		// destruction is never masked by a storage expiry. Among kinds of the
		// same strength the smaller kind value wins, so the answer never depends
		// on the order the candidates were passed in.
		oneDestroys, outDestroys := one.Kind.DestroysEveryCopy(), out.Kind.DestroysEveryCopy()
		if oneDestroys != outDestroys {
			if oneDestroys {
				out = one
			}
			continue
		}
		if one.Kind < out.Kind {
			out = one
		}
	}
	return out, found
}
