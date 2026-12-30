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
// docs/protocol/attachment-lifecycle.md section 5.
func TestProjectionMatchesTheReviewedTable(t *testing.T) {
	unspecifiedOrigin := e2eestore.AttachmentRetentionOriginUnspecified
	cases := []struct {
		state  e2eestore.AttachmentState
		origin e2eestore.AttachmentRetentionOrigin
		want   pbattachment.AttachmentRemoteAvailability
	}{
		{e2eestore.AttachmentStatePendingUpload, unspecifiedOrigin, unspecified},
		{e2eestore.AttachmentStateUploading, unspecifiedOrigin, unspecified},
		{e2eestore.AttachmentStateUploaded, unspecifiedOrigin, unspecified},
		{e2eestore.AttachmentStateOrphaned, unspecifiedOrigin, unspecified},
		{e2eestore.AttachmentStateBound, unspecifiedOrigin, available},
		{e2eestore.AttachmentStateActive, unspecifiedOrigin, available},
		{e2eestore.AttachmentStateExpired, unspecifiedOrigin, expired},
		{e2eestore.AttachmentStateDeletePending, unspecifiedOrigin, pending},
		{e2eestore.AttachmentStateDeleting, unspecifiedOrigin, pending},
		{e2eestore.AttachmentStateDeleteFailed, unspecifiedOrigin, pending},
		{e2eestore.AttachmentStateDeleted, unspecifiedOrigin, destroyed},
		{e2eestore.AttachmentStateRetentionBlocked, e2eestore.AttachmentRetentionOriginStorageExpiry, expired},
		{e2eestore.AttachmentStateRetentionBlocked, e2eestore.AttachmentRetentionOriginDestroyRequest, pending},
		// An unknown origin must refuse a download, never grant one.
		{e2eestore.AttachmentStateRetentionBlocked, unspecifiedOrigin, pending},
		// An unknown state must refuse a download, never grant one.
		{e2eestore.AttachmentStateUnspecified, unspecifiedOrigin, unspecified},
	}
	for _, c := range cases {
		if got := Project(c.state, c.origin); got != c.want {
			t.Errorf("%s (origin %d): got %s, want %s", StateName(c.state), c.origin, got, c.want)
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
	origins := []e2eestore.AttachmentRetentionOrigin{
		e2eestore.AttachmentRetentionOriginUnspecified,
		e2eestore.AttachmentRetentionOriginStorageExpiry,
		e2eestore.AttachmentRetentionOriginDestroyRequest,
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
	got := Project(e2eestore.AttachmentStateDeleteFailed, e2eestore.AttachmentRetentionOriginUnspecified)
	if got != pending {
		t.Errorf("DELETE_FAILED projected to %s, want PENDING_DELETION", got)
	}
	if AvailabilityGrantsDownload(got) {
		t.Error("a failed physical deletion must not restore a download")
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
	blocked := &e2eestore.AttachmentObject{
		State:           e2eestore.AttachmentStateRetentionBlocked,
		RetentionOrigin: e2eestore.AttachmentRetentionOriginStorageExpiry,
	}
	if got := ProjectObject(blocked); got != expired {
		t.Errorf("a blocked storage expiry projected to %s, want EXPIRED", got)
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
