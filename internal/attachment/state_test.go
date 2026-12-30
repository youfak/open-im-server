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
)

// newTestObject stores one object in the requested state.
func newTestObject(t *testing.T, store e2eestore.AttachmentStore, objectID string, state e2eestore.AttachmentState) *e2eestore.AttachmentObject {
	t.Helper()
	o := &e2eestore.AttachmentObject{
		ObjectID:         objectID,
		OwnerUserID:      "owner-1",
		OwnerDeviceID:    "device-1",
		Provider:         "minio",
		Bucket:           "isolated-test-bucket",
		ObjectKey:        "objects/" + objectID,
		State:            state,
		LifecycleVersion: 1,
		CreatedAt:        1_000,
		UpdatedAt:        1_000,
	}
	if err := store.CreateObject(context.Background(), o); err != nil {
		t.Fatalf("create object in %s: %v", StateName(state), err)
	}
	return o
}

// TestTableCoversExactlyTheTwelveReviewedStates pins the reviewed state set.
func TestTableCoversExactlyTheTwelveReviewedStates(t *testing.T) {
	if len(allStates) != 12 {
		t.Fatalf("the machine must have exactly twelve states, got %d", len(allStates))
	}
	if len(legalTransitions) != 12 {
		t.Fatalf("the transition table must cover exactly twelve states, got %d", len(legalTransitions))
	}
	seen := make(map[e2eestore.AttachmentState]bool, len(allStates))
	for _, s := range allStates {
		if !IsKnownState(s) {
			t.Errorf("state %s is missing from the transition table", StateName(s))
		}
		if seen[s] {
			t.Errorf("state %s is listed twice", StateName(s))
		}
		seen[s] = true
	}
	if IsKnownState(e2eestore.AttachmentStateUnspecified) {
		t.Error("the unspecified state must never be a known state")
	}
}

// TestDeletedIsTheOnlyTerminalState keeps the one irreversible state terminal.
func TestDeletedIsTheOnlyTerminalState(t *testing.T) {
	for _, s := range AllStates() {
		terminal := len(legalTransitions[s]) == 0
		if terminal != IsTerminal(s) {
			t.Errorf("state %s: terminal=%v but IsTerminal=%v", StateName(s), terminal, IsTerminal(s))
		}
	}
	if !IsTerminal(e2eestore.AttachmentStateDeleted) {
		t.Error("DELETED must be terminal")
	}
}

// TestNoTransitionRestoresADownloadAfterAccessWasRevoked is the invariant that
// makes a failed or blocked deletion safe: once access is revoked, no path may
// lead back to a state that grants a download.
func TestNoTransitionRestoresADownloadAfterAccessWasRevoked(t *testing.T) {
	for from, targets := range legalTransitions {
		if !AccessRevoked(from) {
			continue
		}
		for _, to := range targets {
			if StateGrantsDownload(to) {
				t.Errorf("%s -> %s restores a download after access was revoked", StateName(from), StateName(to))
			}
			if !AccessRevoked(to) {
				t.Errorf("%s -> %s leaves the revoked set", StateName(from), StateName(to))
			}
		}
	}
}

// TestNoTransitionRestoresAReference keeps the store rule and the machine rule
// consistent: an object that no longer accepts references must never reach a
// state that accepts them again, otherwise a racing forward could undo a
// deletion.
func TestNoTransitionRestoresAReference(t *testing.T) {
	for from, targets := range legalTransitions {
		if from.AcceptsReferences() {
			continue
		}
		for _, to := range targets {
			if to.AcceptsReferences() {
				t.Errorf("%s -> %s makes the object accept references again", StateName(from), StateName(to))
			}
		}
	}
}

// TestOnlyBoundAndActiveGrantADownload pins the download-granting set.
func TestOnlyBoundAndActiveGrantADownload(t *testing.T) {
	for _, s := range AllStates() {
		want := s == e2eestore.AttachmentStateBound || s == e2eestore.AttachmentStateActive
		if StateGrantsDownload(s) != want {
			t.Errorf("state %s: StateGrantsDownload=%v, want %v", StateName(s), StateGrantsDownload(s), want)
		}
	}
}
