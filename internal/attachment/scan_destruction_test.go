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
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

// TestADueDestructionRevokesAccessAndAnnouncesIt is the rule the destruction
// deadline exists for: when it ends, access is revoked at once, every client is
// told to destroy its controlled copy, and the physical deletion is planned.
func TestADueDestructionRevokesAccessAndAnnouncesIt(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "obj-1",
		CiphertextLength:    4096,
		State:               e2eestore.AttachmentStateActive,
		StorageExpiresAt:    9_000,
		AttachmentDestroyAt: 1_500,
	})

	report, err := scanner.ScanDestructionDue(ctx, 10)
	if err != nil {
		t.Fatalf("scan destruction due: %v", err)
	}
	if report.Announced != 1 || report.Planned != 1 || report.Tasks != 1 || report.Blocked != 0 {
		t.Fatalf("unexpected scan report: %+v", report)
	}

	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("object state = %v, want DELETE_PENDING", o.State)
	}
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Fatalf("reclaim origin = %v, want DESTRUCTION", o.ReclaimOrigin)
	}
	projection := ProjectObject(o)
	if projection != pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_PENDING_DELETION {
		t.Fatalf("projection = %v, want PENDING_DELETION", projection)
	}
	if !RequiresLocalDestruction(projection) {
		t.Fatal("a destruction must oblige a client to destroy its controlled copy")
	}
	if AvailabilityGrantsDownload(projection) {
		t.Fatal("a revoked object must refuse a download")
	}

	kinds := eventKinds(t, store)
	if len(kinds) != 1 || kinds[0] != kindDestroyRequested {
		t.Fatalf("expected exactly one DESTROY_REQUESTED event, got %v", kinds)
	}
}

// TestADestructionIsAnnouncedEvenAfterTheRemoteCopyWasReclaimed pins that a
// destruction deadline which ends after a storage expiry already reclaimed and
// verified the remote copy still reaches the clients that downloaded it.
func TestADestructionIsAnnouncedEvenAfterTheRemoteCopyWasReclaimed(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "obj-1",
		State:               e2eestore.AttachmentStateDeleted,
		ReclaimOrigin:       e2eestore.AttachmentReclaimOriginStorageExpiry,
		StorageExpiresAt:    1_200,
		AttachmentDestroyAt: 1_800,
	})

	report, err := scanner.ScanDestructionDue(ctx, 10)
	if err != nil {
		t.Fatalf("scan destruction due: %v", err)
	}
	if report.Announced != 1 {
		t.Fatalf("the destruction must be announced, got %+v", report)
	}
	if report.Planned != 0 || report.Tasks != 0 {
		t.Fatalf("a verified deletion must not get a second physical deletion, got %+v", report)
	}

	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateDeleted {
		t.Fatalf("a terminal state must stay terminal, got %v", o.State)
	}
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Fatalf("the origin must become a destruction, got %v", o.ReclaimOrigin)
	}
	projection := ProjectObject(o)
	if projection != pbattachment.AttachmentRemoteAvailability_ATTACHMENT_REMOTE_AVAILABILITY_DESTROYED {
		t.Fatalf("projection = %v, want DESTROYED", projection)
	}
	if !RequiresLocalDestruction(projection) {
		t.Fatal("a client that downloaded the attachment must destroy its copy")
	}

	kinds := eventKinds(t, store)
	if len(kinds) != 1 || kinds[0] != kindDestroyRequested {
		t.Fatalf("expected exactly one DESTROY_REQUESTED event, got %v", kinds)
	}

	// A second pass must be a no-op: the destruction was already announced.
	again, err := scanner.ScanDestructionDue(ctx, 10)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if again.Examined != 0 || again.Announced != 0 {
		t.Fatalf("an announced destruction must not be announced again, got %+v", again)
	}
}

// TestAStorageExpiryNeverMasksADueDestruction pins the earliest-deadline rule on
// the execution path: when both lifetimes have ended, the destruction decides
// what happens.
func TestAStorageExpiryNeverMasksADueDestruction(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "obj-1",
		State:               e2eestore.AttachmentStateActive,
		StorageExpiresAt:    1_500,
		AttachmentDestroyAt: 1_500,
	})

	expired, err := scanner.ScanExpired(ctx, 10)
	if err != nil {
		t.Fatalf("scan expired: %v", err)
	}
	if expired.Planned != 0 || expired.Skipped != 1 {
		t.Fatalf("the expiry sweep must not act on a due destruction, got %+v", expired)
	}
	if got := objectState(t, store, "obj-1").State; got != e2eestore.AttachmentStateActive {
		t.Fatalf("object state = %v, want ACTIVE", got)
	}

	due, err := scanner.ScanDestructionDue(ctx, 10)
	if err != nil {
		t.Fatalf("scan destruction due: %v", err)
	}
	if due.Announced != 1 {
		t.Fatalf("the destruction sweep must announce it, got %+v", due)
	}
	o := objectState(t, store, "obj-1")
	if o.ReclaimOrigin != e2eestore.AttachmentReclaimOriginDestruction {
		t.Fatalf("reclaim origin = %v, want DESTRUCTION", o.ReclaimOrigin)
	}
	for _, kind := range eventKinds(t, store) {
		if kind == kindStorageExpired {
			t.Fatal("a due destruction must not be announced as a storage expiry")
		}
	}
}

// TestADueDestructionRevokesAccessEvenWhileAReferenceStillBlocksIt pins that a
// destruction takes effect immediately and never waits for the physical
// deletion or for the references that still block it.
func TestADueDestructionRevokesAccessEvenWhileAReferenceStillBlocksIt(t *testing.T) {
	ctx := context.Background()
	provider := newFullProvider("minio")
	store, _, scanner, _ := newScanFixture(t, provider)
	newScanObject(t, store, &e2eestore.AttachmentObject{
		ObjectID:            "obj-1",
		State:               e2eestore.AttachmentStateBound,
		AttachmentDestroyAt: 1_500,
	})
	if _, err := store.AddReference(ctx, &e2eestore.AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           e2eestore.AttachmentReferenceMessage,
		ConversationID: "c1",
		Seq:            7,
		UserID:         "user-b",
		CreatedAt:      1_000,
	}); err != nil {
		t.Fatalf("add reference: %v", err)
	}

	report, err := scanner.ScanDestructionDue(ctx, 10)
	if err != nil {
		t.Fatalf("scan destruction due: %v", err)
	}
	if report.Announced != 1 || report.Blocked != 1 || report.Planned != 0 {
		t.Fatalf("access must be revoked while the deletion stays blocked, got %+v", report)
	}
	o := objectState(t, store, "obj-1")
	if o.State != e2eestore.AttachmentStateDeletePending {
		t.Fatalf("object state = %v, want DELETE_PENDING", o.State)
	}
	if AvailabilityGrantsDownload(ProjectObject(o)) {
		t.Fatal("a revoked object must refuse a download even while the deletion is blocked")
	}

	// The event is routed to the conversation that still references the object.
	events, _, err := store.ListLifecycleEvents(ctx, 0, 10)
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events) != 1 || events[0].ConversationID != "c1" || events[0].Seq != 7 {
		t.Fatalf("the destruction event must name the referencing message, got %+v", events)
	}
}
