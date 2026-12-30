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
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// Project maps a server-side state to the only thing a client may ever see: the
// four-value AttachmentRemoteAvailability projection.
//
// The twelve server states are operational. ORPHANED, DELETE_FAILED and
// RETENTION_BLOCKED must never reach a client, so this function is the single
// place that translates them (docs/protocol/attachment-lifecycle.md section 5).
//
// The reclaim origin decides what a reclamation looks like to a client:
//
//   - a storage expiry reclaims only the REMOTE copy. Every state of that
//     reclamation, including DELETED, still projects to EXPIRED, so a client
//     keeps the copy it already downloaded and never destroys it;
//   - a destruction projects to PENDING_DELETION and finally to DESTROYED, so a
//     client destroys its controlled local copy.
//
// An unknown state, and an unknown origin, project to the value that refuses a
// download.
func Project(
	state e2eestore.AttachmentState,
	origin e2eestore.AttachmentReclaimOrigin,
) pbattachment.AttachmentRemoteAvailability {
	storageExpiry := origin == e2eestore.AttachmentReclaimOriginStorageExpiry

	switch state {
	case e2eestore.AttachmentStatePendingUpload,
		e2eestore.AttachmentStateUploading,
		e2eestore.AttachmentStateUploaded,
		e2eestore.AttachmentStateOrphaned:
		// Not visible to a receiver yet.
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_UNSPECIFIED
	case e2eestore.AttachmentStateBound, e2eestore.AttachmentStateActive:
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_AVAILABLE
	case e2eestore.AttachmentStateExpired:
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_EXPIRED
	case e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleting,
		e2eestore.AttachmentStateDeleteFailed,
		e2eestore.AttachmentStateRetentionBlocked:
		if storageExpiry {
			return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_EXPIRED
		}
		// A destruction, and an unknown origin, refuse a download.
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_PENDING_DELETION
	case e2eestore.AttachmentStateDeleted:
		if storageExpiry {
			return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_EXPIRED
		}
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_DESTROYED
	default:
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_UNSPECIFIED
	}
}

// ProjectObject projects a stored object record.
func ProjectObject(o *e2eestore.AttachmentObject) pbattachment.AttachmentRemoteAvailability {
	if o == nil {
		return pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_UNSPECIFIED
	}
	return Project(o.State, o.ReclaimOrigin)
}

// AvailabilityGrantsDownload reports whether a projection allows a download
// attempt at all. It is not an authorization: the download authorization of
// T10.9 still has to check the caller, the device, the conversation, the
// message visibility and the object ownership.
func AvailabilityGrantsDownload(a pbattachment.AttachmentRemoteAvailability) bool {
	return a == pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_AVAILABLE
}

// RequiresLocalDestruction reports whether a projection obliges a client to
// destroy its controlled local copy.
//
// It is true only for a destruction: DESTROYED, and PENDING_DELETION for a
// destruction that is still in flight. A server storage expiry never obliges a
// client to destroy anything, which is why every state of a storage-expiry
// reclamation projects to EXPIRED.
func RequiresLocalDestruction(a pbattachment.AttachmentRemoteAvailability) bool {
	switch a {
	case pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_PENDING_DELETION,
		pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_DESTROYED:
		return true
	default:
		return false
	}
}

// StorageLifetimeEnded reports whether the SERVER STORAGE lifetime of the object
// has ended at nowMs.
//
// The projection is derived from the state, but a download authorization must
// also check this: an object whose state has not been flipped yet must not be
// handed out after its storage lifetime ended. A zero StorageExpiresAt means
// the object is kept permanently, so its storage lifetime never ends.
func StorageLifetimeEnded(o *e2eestore.AttachmentObject, nowMs int64) bool {
	if o == nil || o.StorageExpiresAt <= 0 {
		return false
	}
	return o.StorageExpiresAt <= nowMs
}
