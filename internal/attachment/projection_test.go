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
	pbattachment "github.com/openimsdk/protocol/attachment"
)

const (
	unspecified = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_UNSPECIFIED
	available   = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_AVAILABLE
	expired     = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_EXPIRED
	pending     = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_PENDING_DELETION
	destroyed   = pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_DESTROYED
)

// TestProjectionMatchesTheReviewedTable pins the mapping of
// docs/protocol/attachment-lifecycle.md section 5, including the reclaim
// origin.
func TestProjectionMatchesTheReviewedTable(t *testing.T) {
	noOrigin := e2eestore.AttachmentReclaimOriginUnspecified
	storage := e2eestore.AttachmentReclaimOriginStorageExpiry
	destruction := e2eestore.AttachmentReclaimOriginDestruction

	cases := []struct {
		state  e2eestore.AttachmentState
		origin e2eestore.AttachmentReclaimOrigin
		want   pbattachment.AttachmentRemoteAvailability
	}{
		// Not visible to a receiver yet.
		{e2eestore.AttachmentStatePendingUpload, noOrigin, unspecified},
		{e2eestore.AttachmentStateUploaded, noOrigin, unspecified},
		{e2eestore.AttachmentStateUploading, noOrigin, unspecified},
		{e2eestore.AttachmentStateOrphaned, noOrigin, unspecified},
		// Downloadable.
		{e2eestore.AttachmentStateBound, noOrigin, available},
		{e2eestore.AttachmentStateActive, noOrigin, available},
		{e2eestore.AttachmentStateExpired, noOrigin, expired},
		// A destruction.
		{e2eestore.AttachmentStateDeletePending, destruction, pending},
		{e2eestore.AttachmentStateDeleting, destruction, pending},
		{e2eestore.AttachmentStateDeleteFailed, destruction, pending},
		{e2eestore.AttachmentStateRetentionBlocked, destruction, pending},
		{e2eestore.AttachmentStateDeleted, destruction, destroyed},
		// A server storage expiry reclaims only the remote copy.
		{e2eestore.AttachmentStateDeletePending, storage, expired},
		{e2eestore.AttachmentStateDeleting, storage, expired},
		{e2eestore.AttachmentStateDeleteFailed, storage, expired},
		{e2eestore.AttachmentStateRetentionBlocked, storage, expired},
		{e2eestore.AttachmentStateDeleted, storage, expired},
		// An unknown origin must refuse a download and must never look like a
		// storage expiry.
		{e2eestore.AttachmentStateDeletePending, noOrigin, pending},
		{e2eestore.AttachmentStateRetentionBlocked, noOrigin, pending},
		{e2eestore.AttachmentStateDeleted, noOrigin, destroyed},
		// An unknown state must refuse a download.
		{e2eestore.AttachmentStateUnspecified, noOrigin, unspecified},
	}
	for _, c := range cases {
		if got := Project(c.state, c.origin); got != c.want {
			t.Errorf("%s (origin %d): got %s, want %s", StateName(c.state), c.origin, got, c.want)
		}
	}
}

// TestAStorageExpiryReclamationNeverRequiresALocalDestruction is the rule that
// keeps the three lifetimes apart: reclaiming the remote copy after a server
// storage expiry must never tell a client to destroy what it already downloaded.
func TestAStorageExpiryReclamationNeverRequiresALocalDestruction(t *testing.T) {
	storage := e2eestore.AttachmentReclaimOriginStorageExpiry
	destruction := e2eestore.AttachmentReclaimOriginDestruction
	for _, state := range AllStates() {
		if !reclaimStates[state] {
			continue
		}
		got := Project(state, storage)
		if RequiresLocalDestruction(got) {
			t.Errorf("%s with a storage expiry projects to %s, which would destroy a local copy", StateName(state), got)
		}
		if got == available {
			t.Errorf("%s with a storage expiry must not be downloadable", StateName(state))
		}
		if !RequiresLocalDestruction(Project(state, destruction)) {
			t.Errorf("%s: a destruction must oblige a client to destroy its controlled local copy", StateName(state))
		}
	}
}

// TestProjectionNeverLeaksAnOperationalState keeps the twelve server states
// server-side: a client only ever sees the reviewed projection values, and no
// operational state may look downloadable.
func TestProjectionNeverLeaksAnOperationalState(t *testing.T) {
	reviewed := map[pbattachment.AttachmentRemoteAvailability]bool{
		unspecified: true,
		available:   true,
		expired:     true,
		pending:     true,
		destroyed:   true,
	}
	origins := []e2eestore.AttachmentReclaimOrigin{
		e2eestore.AttachmentReclaimOriginUnspecified,
		e2eestore.AttachmentReclaimOriginStorageExpiry,
		e2eestore.AttachmentReclaimOriginDestruction,
	}
	for _, state := range AllStates() {
		for _, origin := range origins {
			got := Project(state, origin)
			if !reviewed[got] {
				t.Errorf("%s (origin %d) projected to the unreviewed value %d", StateName(state), origin, got)
			}
			if AccessRevoked(state) && got == available {
				t.Errorf("%s (origin %d) projected to AVAILABLE after access was revoked", StateName(state), origin)
			}
			if !StateGrantsDownload(state) && got == available {
				t.Errorf("%s (origin %d) projected to AVAILABLE without granting a download", StateName(state), origin)
			}
			if StateGrantsDownload(state) && got != available {
				t.Errorf("%s (origin %d) must project to AVAILABLE", StateName(state), origin)
			}
		}
	}
}

// TestDeleteFailedNeverRestoresADownload states the rule on its own, because it
// is the one a retry loop is most likely to break.
func TestDeleteFailedNeverRestoresADownload(t *testing.T) {
	for _, origin := range []e2eestore.AttachmentReclaimOrigin{
		e2eestore.AttachmentReclaimOriginUnspecified,
		e2eestore.AttachmentReclaimOriginStorageExpiry,
		e2eestore.AttachmentReclaimOriginDestruction,
	} {
		got := Project(e2eestore.AttachmentStateDeleteFailed, origin)
		if AvailabilityGrantsDownload(got) {
			t.Errorf("origin %d: a failed physical deletion must not restore a download", origin)
		}
	}
}

// TestOnlyAvailableGrantsADownload pins the client-side gate.
func TestOnlyAvailableGrantsADownload(t *testing.T) {
	for _, a := range []pbattachment.AttachmentRemoteAvailability{unspecified, available, expired, pending, destroyed} {
		if AvailabilityGrantsDownload(a) != (a == available) {
			t.Errorf("%s: AvailabilityGrantsDownload=%v", a, AvailabilityGrantsDownload(a))
		}
	}
}

// TestProjectObjectUsesThePersistedOrigin checks the record-level projection.
func TestProjectObjectUsesThePersistedOrigin(t *testing.T) {
	if got := ProjectObject(nil); got != unspecified {
		t.Errorf("a nil record projected to %s", got)
	}
	blockedExpiry := &e2eestore.AttachmentObject{
		State:         e2eestore.AttachmentStateRetentionBlocked,
		ReclaimOrigin: e2eestore.AttachmentReclaimOriginStorageExpiry,
	}
	if got := ProjectObject(blockedExpiry); got != expired {
		t.Errorf("a blocked storage expiry projected to %s, want EXPIRED", got)
	}
	blockedDestruction := &e2eestore.AttachmentObject{
		State:         e2eestore.AttachmentStateRetentionBlocked,
		ReclaimOrigin: e2eestore.AttachmentReclaimOriginDestruction,
	}
	if got := ProjectObject(blockedDestruction); got != pending {
		t.Errorf("a blocked destruction projected to %s, want PENDING_DELETION", got)
	}
}

// TestStorageLifetimeEnded pins the helper a download authorization must also
// consult: the projection follows the state, the lifetime is checked
// separately.
func TestStorageLifetimeEnded(t *testing.T) {
	const now = int64(2_000)
	if StorageLifetimeEnded(nil, now) {
		t.Error("a nil record has no ended lifetime")
	}
	cases := []struct {
		name      string
		expiresAt int64
		want      bool
	}{
		{name: "permanent", expiresAt: 0, want: false},
		{name: "still valid", expiresAt: 3_000, want: false},
		{name: "ends now", expiresAt: 2_000, want: true},
		{name: "ended", expiresAt: 1_500, want: true},
	}
	for _, c := range cases {
		o := &e2eestore.AttachmentObject{StorageExpiresAt: c.expiresAt}
		if got := StorageLifetimeEnded(o, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
