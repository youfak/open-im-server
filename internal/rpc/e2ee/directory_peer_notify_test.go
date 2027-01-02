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
	"errors"
	"testing"

	pbdevice "github.com/openimsdk/protocol/device"
)

// newPublishingEnv returns an environment with one registered device and a
// recording peer notifier.
func newPublishingEnv(t *testing.T) (*testEnv, *testDevice, *recordingPeerNotifier) {
	t.Helper()
	env := newTestEnv(t)
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	return env, d, peers
}

// TestAFirstPublishTellsThePeersOfTheAccount pins that a device that was not
// published before changes what every peer of the account can read, and that
// the peers are told.
func TestAFirstPublishTellsThePeersOfTheAccount(t *testing.T) {
	env, d, peers := newPublishingEnv(t)

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 1 || calls[0] != d.userID {
		t.Fatalf("peer triggers = %v, want exactly one for %q", calls, d.userID)
	}
}

// TestARepublishOfTheSameIdentityTellsNoPeer pins that renewing the lifetime of
// an entry that already publishes the same identity changes nothing a peer can
// see, so nothing is announced: a device renews its entry for as long as it
// lives, and every renewal would otherwise wake every peer of the account.
func TestARepublishOfTheSameIdentityTellsNoPeer(t *testing.T) {
	env, d, peers := newPublishingEnv(t)

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	if _, err := env.publish(t, d, "op-3", nil); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 1 {
		t.Fatalf("a renewal must tell no peer, got %v", calls)
	}
}

// TestAPublishOfAnotherIdentityTellsThePeers pins that a device which now
// publishes another identity key changes what every peer can read, and that
// the peers are told.
func TestAPublishOfAnotherIdentityTellsThePeers(t *testing.T) {
	env, d, peers := newPublishingEnv(t)

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	_, newKey := env.rotateKeys(t, d, "op-rotate")
	d.signingKey = newKey
	d.identity = bytesOf(0x77, 32)
	d.mls = bytesOf(0x78, 32)
	d.keyVersion++

	if _, err := env.publish(t, d, "op-3", nil); err != nil {
		t.Fatalf("publish after rotation: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 2 {
		t.Fatalf("a changed identity must tell the peers again, got %v", calls)
	}
}

// TestAFailingPeerTriggerNeverFailsAPublish pins that a trigger that cannot be
// handed to the peers is recorded and never fails a publish that already took
// effect.
func TestAFailingPeerTriggerNeverFailsAPublish(t *testing.T) {
	env, d, peers := newPublishingEnv(t)
	peers.err = errors.New("the message service is unavailable")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("a peer trigger that cannot be delivered must not fail the publish: %v", err)
	}
}

// TestAPublishWithoutAPeerNotifierStillSucceeds pins that a deployment that
// wired no peer notifier still publishes.
func TestAPublishWithoutAPeerNotifierStillSucceeds(t *testing.T) {
	env := newTestEnv(t)
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")

	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("publish: %v", err)
	}
}

// TestARefusedPublishTellsNoPeer pins that a publish that was refused changes
// nothing and announces nothing.
func TestARefusedPublishTellsNoPeer(t *testing.T) {
	env, d, peers := newPublishingEnv(t)

	if _, err := env.publish(t, d, "op-2", func(e *pbdevice.PublicKeyDirectoryEntry) {
		e.ExpiresAt = 0
	}); err == nil {
		t.Fatal("a publish that must be refused was accepted")
	}
	if calls := peers.snapshot(); len(calls) != 0 {
		t.Fatalf("a refused publish must tell no peer, got %v", calls)
	}
}
