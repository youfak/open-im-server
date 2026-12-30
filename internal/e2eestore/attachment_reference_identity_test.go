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

package e2eestore

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
)

// identifierShape is the reviewed shape of every server generated identifier:
// 16 random bytes in lowercase hex, which is 128 bits of randomness.
var identifierShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

// TestIdentifiersAreServerGeneratedOpaqueAndIndependent pins ADR 0014 section
// 4.1 and 4.2 and ADR 0015 section 4.1 and 4.2.
func TestIdentifiersAreServerGeneratedOpaqueAndIndependent(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	object, err := m.GetObject(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if !identifierShape.MatchString(object.AttachmentID) {
		t.Fatalf("the attachment identifier must be 32 hex characters, got %q", object.AttachmentID)
	}

	seen := map[string]bool{object.AttachmentID: true}
	refs := make([]*AttachmentReference, 0, 32)
	for i := 0; i < 32; i++ {
		stored, err := m.AddReference(ctx, &AttachmentReference{
			ObjectID:       "obj-1",
			Kind:           AttachmentReferenceMessage,
			ConversationID: "conv-1",
			Seq:            int64(i),
			UserID:         "user-a",
		})
		if err != nil {
			t.Fatalf("reference %d: %v", i, err)
		}
		if !identifierShape.MatchString(stored.ReferenceID) {
			t.Fatalf("the reference identifier must be 32 hex characters, got %q", stored.ReferenceID)
		}
		refs = append(refs, stored)
		seen[stored.ReferenceID] = true
	}
	if len(seen) != 33 {
		t.Fatalf("every identifier must be distinct, got %d distinct values for 33 identifiers", len(seen))
	}

	// The three identifiers must never be derived from, reused in, or encoded
	// into one another, and none of them may encode a property of the
	// attachment.
	for _, ref := range refs {
		if ref.ReferenceID == object.ObjectID || ref.ReferenceID == object.AttachmentID {
			t.Fatalf("a reference identifier reused another identifier: %q", ref.ReferenceID)
		}
		if strings.Contains(ref.ReferenceID, object.ObjectID) ||
			strings.Contains(ref.ReferenceID, object.AttachmentID) ||
			strings.Contains(object.AttachmentID, object.ObjectID) {
			t.Fatalf("an identifier encodes another identifier: %q / %q / %q",
				ref.ReferenceID, object.AttachmentID, object.ObjectID)
		}
		if ref.AttachmentID != object.AttachmentID {
			t.Fatalf("a reference must carry the attachment identifier of its object, got %q want %q",
				ref.AttachmentID, object.AttachmentID)
		}
	}
}

// TestReferenceCreationIsIdempotentAndReturnsTheAuthoritativeRecord pins
// ADR 0014 section 4.5.
func TestReferenceCreationIsIdempotentAndReturnsTheAuthoritativeRecord(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	ref := &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            7,
		UserID:         "user-a",
		ClientMsgID:    "cm-1",
	}
	first, err := m.AddReference(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != AttachmentReferenceStateActive {
		t.Fatalf("a new reference must be born active, got %d", first.State)
	}
	for i := 0; i < 3; i++ {
		again, err := m.AddReference(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if again.ReferenceID != first.ReferenceID {
			t.Fatalf("a retried submission must reuse the same reference, got %q want %q",
				again.ReferenceID, first.ReferenceID)
		}
	}
	list, err := m.ListReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("a repeated submission must not create a second reference, got %d", len(list))
	}

	// A reference that was revoked must never be revived by a retry.
	if _, err := m.RevokeReferenceAccess(ctx, first.ReferenceID,
		AttachmentReferenceReasonDestruction, 2_000); err != nil {
		t.Fatal(err)
	}
	revived, err := m.AddReference(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if revived.State != AttachmentReferenceStateAccessRevoked {
		t.Fatalf("a retry must not revive a revoked reference, got state %d", revived.State)
	}
}

// TestASuppliedIdentifierIsRefused keeps the identifiers server generated.
func TestASuppliedIdentifierIsRefused(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	withID := &AttachmentReference{
		ObjectID:    "obj-1",
		Kind:        AttachmentReferenceMessage,
		ReferenceID: "0123456789abcdef0123456789abcdef",
	}
	if _, err := m.AddReference(ctx, withID); !errors.Is(err, ErrReferenceIDNotServerGenerated) {
		t.Errorf("a supplied reference identifier: got %v, want ErrReferenceIDNotServerGenerated", err)
	}
	wrongAttachment := &AttachmentReference{
		ObjectID:     "obj-1",
		Kind:         AttachmentReferenceMessage,
		AttachmentID: "ffffffffffffffffffffffffffffffff",
	}
	if _, err := m.AddReference(ctx, wrongAttachment); !errors.Is(err, ErrReferenceIdentityMismatch) {
		t.Errorf("a supplied attachment identifier: got %v, want ErrReferenceIdentityMismatch", err)
	}
	bornDestroyed := &AttachmentReference{
		ObjectID: "obj-1",
		Kind:     AttachmentReferenceMessage,
		State:    AttachmentReferenceStateDestroyed,
	}
	if _, err := m.AddReference(ctx, bornDestroyed); !errors.Is(err, ErrReferenceStateInvalid) {
		t.Errorf("a reference that is not born active: got %v, want ErrReferenceStateInvalid", err)
	}

	supplied := newAttachmentObject("obj-2", "user-a")
	supplied.AttachmentID = "0123456789abcdef0123456789abcdef"
	if err := m.CreateObject(ctx, supplied); !errors.Is(err, ErrAttachmentIDNotServerGenerated) {
		t.Errorf("a supplied attachment identifier on an object: got %v, want ErrAttachmentIDNotServerGenerated", err)
	}

	stored, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID: "obj-1",
		Kind:     AttachmentReferenceMessage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.RevokeReferenceAccess(ctx, stored.ReferenceID, "because", 2_000); !errors.Is(err, ErrReferenceStateInvalid) {
		t.Errorf("an unknown revoke reason: got %v, want ErrReferenceStateInvalid", err)
	}
	if _, err := m.GetReference(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown reference identifier: got %v, want ErrNotFound", err)
	}
	if _, err := m.GetReference(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("an empty reference identifier: got %v, want ErrNotFound", err)
	}
}

// TestReferenceLevelStateDecidesBlockingAndAccess pins the two directions of
// the reference level predicates: a reclamation is blocked fail safe, while an
// authorization is granted fail closed.
func TestReferenceLevelStateDecidesBlockingAndAccess(t *testing.T) {
	const now = int64(2_000)
	cases := []struct {
		name   string
		ref    *AttachmentReference
		blocks bool
		grants bool
	}{
		{"active", &AttachmentReference{State: AttachmentReferenceStateActive}, true, true},
		{"active with a future window", &AttachmentReference{State: AttachmentReferenceStateActive, ExpiresAt: 3_000}, true, true},
		{"active with an ended window", &AttachmentReference{State: AttachmentReferenceStateActive, ExpiresAt: 2_000}, false, false},
		{"unspecified", &AttachmentReference{State: AttachmentReferenceStateUnspecified}, true, false},
		{"unknown state", &AttachmentReference{State: AttachmentReferenceState(9)}, true, false},
		{"access revoked", &AttachmentReference{State: AttachmentReferenceStateAccessRevoked}, false, false},
		{"destroyed", &AttachmentReference{State: AttachmentReferenceStateDestroyed}, false, false},
		{"nil", nil, false, false},
	}
	for _, c := range cases {
		if got := c.ref.BlocksReclaim(now); got != c.blocks {
			t.Errorf("%s: BlocksReclaim = %v, want %v", c.name, got, c.blocks)
		}
		if got := c.ref.GrantsAccess(now); got != c.grants {
			t.Errorf("%s: GrantsAccess = %v, want %v", c.name, got, c.grants)
		}
	}
}

// TestRevokeAndDestroyAreIdempotentAndMonotonic keeps a device from being told
// to apply a destruction twice.
func TestRevokeAndDestroyAreIdempotentAndMonotonic(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	stored, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            7,
	})
	if err != nil {
		t.Fatal(err)
	}

	revoked, err := m.RevokeReferenceAccess(ctx, stored.ReferenceID,
		AttachmentReferenceReasonStorageExpiry, 2_000)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.State != AttachmentReferenceStateAccessRevoked ||
		revoked.RevokeReason != AttachmentReferenceReasonStorageExpiry {
		t.Fatalf("the revocation was not recorded: %+v", revoked)
	}
	again, err := m.RevokeReferenceAccess(ctx, stored.ReferenceID,
		AttachmentReferenceReasonDestruction, 3_000)
	if err != nil {
		t.Fatal(err)
	}
	if again.RevokeReason != AttachmentReferenceReasonStorageExpiry || again.UpdatedAt != revoked.UpdatedAt {
		t.Fatalf("a repeated revocation must not rewrite the record: %+v", again)
	}

	destroyed, err := m.DestroyReference(ctx, stored.ReferenceID, 4_000)
	if err != nil {
		t.Fatal(err)
	}
	if destroyed.State != AttachmentReferenceStateDestroyed || destroyed.DestroyVersion != 1 {
		t.Fatalf("the destruction was not recorded: %+v", destroyed)
	}
	twice, err := m.DestroyReference(ctx, stored.ReferenceID, 5_000)
	if err != nil {
		t.Fatal(err)
	}
	if twice.DestroyVersion != 1 || twice.DestroyedAt != destroyed.DestroyedAt {
		t.Fatalf("a repeated destruction must not advance the version: %+v", twice)
	}
	// A destroyed reference stays destroyed, even when a revocation arrives
	// afterwards.
	after, err := m.RevokeReferenceAccess(ctx, stored.ReferenceID,
		AttachmentReferenceReasonDestruction, 6_000)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != AttachmentReferenceStateDestroyed {
		t.Fatalf("a revocation must not resurrect a destroyed reference: %+v", after)
	}
}

// TestMigrationBackfillsIdentifiersWithoutChangingState pins the migration
// choice of ADR 0014 section 7 and ADR 0015 section 7: the identifiers are
// backfilled, and a migrated row keeps a state that still blocks a reclamation
// and still grants no access.
func TestMigrationBackfillsIdentifiersWithoutChangingState(t *testing.T) {
	ctx := context.Background()
	m := NewAttachmentMemory()
	if err := m.CreateObject(ctx, newAttachmentObject("obj-1", "user-a")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddReference(ctx, &AttachmentReference{
		ObjectID:       "obj-1",
		Kind:           AttachmentReferenceMessage,
		ConversationID: "conv-1",
		Seq:            7,
	}); err != nil {
		t.Fatal(err)
	}

	// Rewrite both rows the way a record written before the identifiers
	// existed looks.
	m.mu.Lock()
	m.objects["obj-1"].AttachmentID = ""
	m.refs["obj-1"][0].ReferenceID = ""
	m.refs["obj-1"][0].AttachmentID = ""
	m.refs["obj-1"][0].State = AttachmentReferenceStateUnspecified
	m.mu.Unlock()

	objects, references, err := m.MigrateReferenceIdentity(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if objects != 1 || references != 1 {
		t.Fatalf("migration counts: objects=%d references=%d, want 1 and 1", objects, references)
	}

	object, err := m.GetObject(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if !identifierShape.MatchString(object.AttachmentID) {
		t.Fatalf("the migrated object must carry an identifier, got %q", object.AttachmentID)
	}
	list, err := m.ListReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("the authoritative set must survive the migration, got %d rows", len(list))
	}
	migrated := list[0]
	if !identifierShape.MatchString(migrated.ReferenceID) {
		t.Fatalf("the migrated reference must carry an identifier, got %q", migrated.ReferenceID)
	}
	if migrated.AttachmentID != object.AttachmentID {
		t.Fatalf("a migrated reference must carry the identifier of its object, got %q want %q",
			migrated.AttachmentID, object.AttachmentID)
	}
	// The migration never activates anything.
	if migrated.State != AttachmentReferenceStateUnspecified {
		t.Fatalf("the migration must not change a state, got %d", migrated.State)
	}
	if !migrated.BlocksReclaim(2_000) {
		t.Fatal("a migrated reference must still block a reclamation")
	}
	if migrated.GrantsAccess(2_000) {
		t.Fatal("a migrated reference must not authorize a download before it is reviewed")
	}

	// The migration is idempotent.
	objects, references, err = m.MigrateReferenceIdentity(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if objects != 0 || references != 0 {
		t.Fatalf("a second run must migrate nothing, got objects=%d references=%d", objects, references)
	}
	count, err := m.CountReferences(ctx, "obj-1")
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("the advisory counter must match the authoritative set, got %d", count)
	}
}
