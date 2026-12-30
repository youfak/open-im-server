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
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// The deadlines a stored object record carries (T10.11).
//
// policy.go decides which lifetime a request gets and how several lifetimes
// combine. This file reads the deadlines back from a persisted record, so the
// collector acts on exactly the values the record holds instead of
// recomputing them.
//
// A record carries at most three lifetimes, and they stay separate:
//
//   - StorageExpiresAt is the SERVER STORAGE lifetime: it reclaims only the
//     remote copy, keeps the chat message and keeps an already downloaded
//     local copy;
//   - AttachmentDestroyAt is the ALL-DEVICE DESTRUCTION deadline: every
//     controlled copy has to go;
//   - UnreferencedExpiresAt reclaims an upload that no message ever
//     referenced.

// neverBound reports whether the object has never been referenced by a message.
//
// The unreferenced lifetime only means something while that is true. Once a
// message references the object, an old unreferenced deadline left on the
// record must not reclaim an attachment a conversation still uses.
//
// An unknown state is deliberately not "never bound": an object whose state
// cannot be read must not be reclaimed on the strength of a guess.
func neverBound(state e2eestore.AttachmentState) bool {
	switch state {
	case e2eestore.AttachmentStatePendingUpload,
		e2eestore.AttachmentStateUploading,
		e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateOrphaned:
		return true
	default:
		return false
	}
}

// ObjectDeadlines returns every deadline the record carries, in a fixed order.
//
// A zero timestamp means the lifetime never ends, so it produces no deadline:
// a lifetime that never ends can never be the earliest one.
func ObjectDeadlines(o *e2eestore.AttachmentObject) []Deadline {
	if o == nil {
		return nil
	}
	out := make([]Deadline, 0, 3)
	if o.StorageExpiresAt > 0 {
		out = append(out, Deadline{Kind: DeadlineServerStorage, At: o.StorageExpiresAt})
	}
	if o.AttachmentDestroyAt > 0 {
		out = append(out, Deadline{Kind: DeadlineAttachmentDestruction, At: o.AttachmentDestroyAt})
	}
	if o.UnreferencedExpiresAt > 0 && neverBound(o.State) {
		out = append(out, Deadline{Kind: DeadlineUnreferenced, At: o.UnreferencedExpiresAt})
	}
	return out
}

// EffectiveDeadline returns the earliest deadline the record carries, and
// whether any of its lifetimes ends at all.
func EffectiveDeadline(o *e2eestore.AttachmentObject) (Deadline, bool) {
	return EarliestDeadline(ObjectDeadlines(o)...)
}

// DeadlineFired reports whether a deadline has ended at nowMs.
func DeadlineFired(d Deadline, nowMs int64) bool {
	return d.Kind != DeadlineNone && d.At > 0 && d.At <= nowMs
}

// FiredDeadline returns the earliest deadline of the record that has ALREADY
// ended at nowMs, and whether any has.
//
// It is what the collector acts on: among the lifetimes that are already over,
// the earliest one decides WHEN something happens and its kind decides WHAT
// happens. A deadline that has not ended yet is not a candidate, because it
// must not make the collector act early.
func FiredDeadline(o *e2eestore.AttachmentObject, nowMs int64) (Deadline, bool) {
	candidates := ObjectDeadlines(o)
	fired := make([]Deadline, 0, len(candidates))
	for _, one := range candidates {
		if DeadlineFired(one, nowMs) {
			fired = append(fired, one)
		}
	}
	return EarliestDeadline(fired...)
}

// DestructionDue reports whether the record carries an all-device destruction
// deadline that has ended and whose destruction has not been announced yet.
//
// It is deliberately independent of the other lifetimes. A destruction
// deadline that ends after a storage expiry already reclaimed the remote copy
// still has to be announced, because a client that already downloaded the
// attachment must destroy its controlled copy. A record that already carries a
// destruction origin has been announced, so it is not due again.
func DestructionDue(o *e2eestore.AttachmentObject, nowMs int64) bool {
	if o == nil || o.AttachmentDestroyAt <= 0 || o.AttachmentDestroyAt > nowMs {
		return false
	}
	return o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction
}
