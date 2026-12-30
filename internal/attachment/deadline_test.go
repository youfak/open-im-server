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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// TestARecordCarriesEveryLifetimeSeparately pins that the three lifetimes stay
// separate values on a record and are never collapsed into one number.
func TestARecordCarriesEveryLifetimeSeparately(t *testing.T) {
	o := &e2eestore.AttachmentObject{
		State:                 e2eestore.AttachmentStateUploaded,
		StorageExpiresAt:      5_000,
		AttachmentDestroyAt:   3_000,
		UnreferencedExpiresAt: 9_000,
	}
	got := ObjectDeadlines(o)
	if len(got) != 3 {
		t.Fatalf("expected three deadlines, got %+v", got)
	}
	if got[0].Kind != DeadlineServerStorage || got[0].At != 5_000 {
		t.Fatalf("the storage lifetime must stay its own deadline, got %+v", got[0])
	}
	if got[1].Kind != DeadlineAttachmentDestruction || got[1].At != 3_000 {
		t.Fatalf("the destruction deadline must stay its own deadline, got %+v", got[1])
	}
	if got[2].Kind != DeadlineUnreferenced || got[2].At != 9_000 {
		t.Fatalf("the unreferenced lifetime must stay its own deadline, got %+v", got[2])
	}

	// A lifetime that never ends produces no deadline at all.
	permanent := &e2eestore.AttachmentObject{State: e2eestore.AttachmentStateActive}
	if d := ObjectDeadlines(permanent); len(d) != 0 {
		t.Fatalf("a record without any lifetime must carry no deadline, got %+v", d)
	}
	if _, found := EffectiveDeadline(permanent); found {
		t.Fatal("a record whose lifetimes never end must have no effective deadline")
	}

	if d := ObjectDeadlines(nil); d != nil {
		t.Fatalf("a missing record carries no deadline, got %+v", d)
	}
}

// TestTheEarliestDeadlineOfARecordDecidesWhen pins the earliest-deadline rule on
// a stored record.
func TestTheEarliestDeadlineOfARecordDecidesWhen(t *testing.T) {
	o := &e2eestore.AttachmentObject{
		State:               e2eestore.AttachmentStateActive,
		StorageExpiresAt:    5_000,
		AttachmentDestroyAt: 3_000,
	}
	d, found := EffectiveDeadline(o)
	if !found || d.Kind != DeadlineAttachmentDestruction || d.At != 3_000 {
		t.Fatalf("expected the destruction deadline, got %+v (found=%v)", d, found)
	}
	if !d.Kind.DestroysEveryCopy() {
		t.Fatal("the earliest deadline of this record destroys every controlled copy")
	}
}

// TestAnUnreferencedLifetimeStopsBeingACandidateOnceTheObjectIsBound pins that
// an old unreferenced deadline left on a bound record can never reclaim an
// attachment a conversation still uses.
func TestAnUnreferencedLifetimeStopsBeingACandidateOnceTheObjectIsBound(t *testing.T) {
	for _, state := range []e2eestore.AttachmentState{
		e2eestore.AttachmentStatePendingUpload,
		e2eestore.AttachmentStateUploading,
		e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateOrphaned,
	} {
		o := &e2eestore.AttachmentObject{State: state, UnreferencedExpiresAt: 1_000}
		if d := ObjectDeadlines(o); len(d) != 1 || d[0].Kind != DeadlineUnreferenced {
			t.Fatalf("%s: an object no message ever referenced keeps its unreferenced deadline, got %+v",
				StateName(state), d)
		}
	}

	for _, state := range []e2eestore.AttachmentState{
		e2eestore.AttachmentStateBound,
		e2eestore.AttachmentStateActive,
		e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleted,
		e2eestore.AttachmentStateUnspecified,
	} {
		o := &e2eestore.AttachmentObject{State: state, UnreferencedExpiresAt: 1_000}
		if d := ObjectDeadlines(o); len(d) != 0 {
			t.Fatalf("%s: a bound or unknown object must not be reclaimed as never referenced, got %+v",
				StateName(state), d)
		}
	}
}

// TestOnlyADeadlineThatAlreadyEndedIsFired pins that the collector never acts
// early: a deadline that has not ended yet is not a candidate.
func TestOnlyADeadlineThatAlreadyEndedIsFired(t *testing.T) {
	o := &e2eestore.AttachmentObject{
		State:               e2eestore.AttachmentStateActive,
		StorageExpiresAt:    1_000,
		AttachmentDestroyAt: 9_000,
	}
	d, fired := FiredDeadline(o, 2_000)
	if !fired || d.Kind != DeadlineServerStorage || d.At != 1_000 {
		t.Fatalf("only the storage lifetime has ended, got %+v (fired=%v)", d, fired)
	}

	if _, fired := FiredDeadline(o, 500); fired {
		t.Fatal("nothing has ended yet, so nothing may fire")
	}

	// On the same instant the destroying deadline wins, so a destruction is
	// never masked by a storage expiry.
	same := &e2eestore.AttachmentObject{
		State:               e2eestore.AttachmentStateActive,
		StorageExpiresAt:    1_000,
		AttachmentDestroyAt: 1_000,
	}
	d, fired = FiredDeadline(same, 2_000)
	if !fired || d.Kind != DeadlineAttachmentDestruction {
		t.Fatalf("on the same instant the destroying deadline must win, got %+v", d)
	}
}

// TestADestructionIsDueUntilItIsAnnounced pins that a destruction deadline is
// acted on exactly once.
func TestADestructionIsDueUntilItIsAnnounced(t *testing.T) {
	o := &e2eestore.AttachmentObject{
		State:               e2eestore.AttachmentStateActive,
		AttachmentDestroyAt: 1_000,
	}
	if DestructionDue(o, 500) {
		t.Fatal("a destruction deadline that has not ended yet is not due")
	}
	if !DestructionDue(o, 2_000) {
		t.Fatal("a destruction deadline that has ended must be due")
	}

	announced := *o
	announced.ReclaimOrigin = e2eestore.AttachmentReclaimOriginDestruction
	if DestructionDue(&announced, 2_000) {
		t.Fatal("an announced destruction must not be announced a second time")
	}

	// A storage-expiry origin is not an announcement: the client still holds a
	// copy it has to destroy.
	reclaimed := *o
	reclaimed.State = e2eestore.AttachmentStateDeleted
	reclaimed.ReclaimOrigin = e2eestore.AttachmentReclaimOriginStorageExpiry
	if !DestructionDue(&reclaimed, 2_000) {
		t.Fatal("a destruction deadline must still be due after a storage expiry")
	}

	if DestructionDue(nil, 2_000) {
		t.Fatal("a missing record is never due")
	}
	without := &e2eestore.AttachmentObject{State: e2eestore.AttachmentStateActive}
	if DestructionDue(without, 2_000) {
		t.Fatal("a record without a destruction deadline is never due")
	}
}
