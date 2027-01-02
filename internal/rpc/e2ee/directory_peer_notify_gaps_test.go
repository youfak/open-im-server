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

package e2ee

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
)

// The tests of this file pin what the peer trigger of a publish must not do
// when the publish itself could not be completed, and when the published view
// of the account could not be read. Every one of them covers a branch that no
// other test reaches.

// failingDirectoryWriteStore refuses to write a directory entry, so a test can
// pin that a publish whose entry was never stored announces nothing.
type failingDirectoryWriteStore struct {
	e2eestore.Store
}

func (failingDirectoryWriteStore) UpsertDirectoryEntry(context.Context, *e2eestore.DirectoryEntry) error {
	return errors.New("the directory store is unavailable")
}

// TestAPublishWhoseWriteFailedTellsNoPeer pins that a publish whose entry was
// never stored announces nothing: the peers would be told to look at a
// directory that does not hold the change.
func TestAPublishWhoseWriteFailedTellsNoPeer(t *testing.T) {
	env := newTestEnvWithStore(t, failingDirectoryWriteStore{Store: e2eestore.NewMemory()})
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err == nil {
		t.Fatal("a publish whose entry could not be stored must be refused")
	}
	if calls := peers.snapshot(); len(calls) != 0 {
		t.Fatalf("a publish whose entry could not be stored must tell no peer, got %v", calls)
	}
}

// failingDirectoryReadStore refuses to read the published directory of an
// account.
type failingDirectoryReadStore struct {
	e2eestore.Store
}

func (failingDirectoryReadStore) DirectoryEntries(context.Context, string, int64, int) ([]*e2eestore.DirectoryEntry, bool, error) {
	return nil, false, errors.New("the directory cannot be read")
}

// TestAPublishWhoseDirectoryCouldNotBeReadTellsNoPeer pins that a publish
// whose published view could not be read still succeeds and announces
// nothing: whether this publish changed what a peer can read is unknown, and
// an announcement built on an unknown is not sent. The peers still read the
// authoritative directory before every message they send or accept.
func TestAPublishWhoseDirectoryCouldNotBeReadTellsNoPeer(t *testing.T) {
	env := newTestEnvWithStore(t, failingDirectoryReadStore{Store: e2eestore.NewMemory()})
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("a directory that cannot be read must not fail the publish: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 0 {
		t.Fatalf("a publish whose published view is unknown must tell no peer, got %v", calls)
	}
}

// endlessDirectoryStore reports another page for ever and never holds the
// device that publishes, so the read of the published view runs out of its
// page budget.
type endlessDirectoryStore struct {
	e2eestore.Store
}

func (endlessDirectoryStore) DirectoryEntries(_ context.Context, _ string, since int64, _ int) ([]*e2eestore.DirectoryEntry, bool, error) {
	return []*e2eestore.DirectoryEntry{{DeviceID: "another-device", Sequence: since + 1}}, true, nil
}

// TestAPublishWhoseDirectoryDoesNotFitThePageBudgetTellsNoPeer pins that a
// directory that does not fit in the page budget of the published view is
// treated like a directory that could not be read: the publish succeeds and
// no peer is told.
func TestAPublishWhoseDirectoryDoesNotFitThePageBudgetTellsNoPeer(t *testing.T) {
	env := newTestEnvWithStore(t, endlessDirectoryStore{Store: e2eestore.NewMemory()})
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("a directory that does not fit the page budget must not fail the publish: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 0 {
		t.Fatalf("a published view that could not be read must tell no peer, got %v", calls)
	}
}

// TestARepublishOfAnotherSignedPreKeyTellsNoPeer pins the current decision
// that a renewed signed pre key of an identity that is already published
// announces nothing: what is compared is the identity public key a peer binds
// a session to, and a device renews its signed pre key far more often than it
// changes its identity.
func TestARepublishOfAnotherSignedPreKeyTellsNoPeer(t *testing.T) {
	env := newTestEnv(t)
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	// What a peer can read right now publishes the same identity with another
	// signed pre key.
	if err := env.store.UpsertDirectoryEntry(context.Background(), &e2eestore.DirectoryEntry{
		UserID:            d.userID,
		DeviceID:          d.deviceID,
		IdentityPublicKey: d.identity,
		SignedPreKey:      bytesOf(0x66, 32),
		SignedPreKeyID:    7,
		DirectoryVersion:  1,
		Sequence:          1,
		SigningPublicKey:  d.signingPublicKey(),
		KeyVersion:        d.keyVersion,
		ExpiresAt:         env.now + 60000,
		TenantID:          "tenant-1",
	}); err != nil {
		t.Fatalf("seed the published entry: %v", err)
	}

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 0 {
		t.Fatalf("a renewed signed pre key of the same identity must tell no peer, got %v", calls)
	}
}

// pagedDirectoryStore answers a directory that spans pages and holds one
// device on one given page of the page budget.
type pagedDirectoryStore struct {
	e2eestore.Store
	deviceID   string
	identity   []byte
	targetPage int
}

func (s pagedDirectoryStore) DirectoryEntries(_ context.Context, _ string, since int64, limit int) ([]*e2eestore.DirectoryEntry, bool, error) {
	if limit <= 0 {
		limit = 1
	}
	page := int(since / int64(limit))
	entry := &e2eestore.DirectoryEntry{DeviceID: "another-device", Sequence: int64(page+1) * int64(limit)}
	if page == s.targetPage {
		entry.DeviceID = s.deviceID
		entry.IdentityPublicKey = s.identity
	}
	// The directory spans targetPage+1 pages whatever the budget of the
	// implementation is, so a budget that is one page short cannot find the
	// device.
	return []*e2eestore.DirectoryEntry{entry}, page < s.targetPage, nil
}

// TestAPublishedIdentityOnTheLastPageOfTheBudgetIsFound pins that a device
// whose published entry sits on the last page of the page budget is still
// read: a budget that is one page short would silently turn every change of
// such a device into an unknown, and its peers would never be told.
func TestAPublishedIdentityOnTheLastPageOfTheBudgetIsFound(t *testing.T) {
	env := newTestEnvWithStore(t, pagedDirectoryStore{
		Store:    e2eestore.NewMemory(),
		deviceID: "device-1",
		identity: bytesOf(0x99, 32),
		// A literal page, not a value derived from the budget: a budget that
		// is one page short must fail this test instead of moving the device
		// with it.
		targetPage: 31,
	})
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 1 {
		t.Fatalf("an identity published on the last page of the budget must still be read, got %v", calls)
	}
}
