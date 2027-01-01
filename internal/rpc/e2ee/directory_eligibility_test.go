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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/tools/errs"
	"google.golang.org/protobuf/encoding/protojson"
)

// The directory hands out only the devices that may take part in encrypted
// communication. A device that may no longer act leaves the directory, and
// nothing about why it left is handed out with it.
func TestDirectoryOmitsDevicesThatMayNoLongerAct(t *testing.T) {
	env := newTestEnv(t)
	first, second := twoTrustedDevices(t, env)

	if _, err := env.publish(t, first, "op-pub-1", nil); err != nil {
		t.Fatalf("publish first: %v", err)
	}
	if _, err := env.publish(t, second, "op-pub-2", nil); err != nil {
		t.Fatalf("publish second: %v", err)
	}

	read, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	if len(read.Entries) != 2 {
		t.Fatalf("two devices that may act must both be published, got %d", len(read.Entries))
	}

	// A trust revocation takes the device out of the directory.
	if _, err := env.revoke(t, first, second.deviceID, "revocation-reason-must-not-leak", true, "op-rev"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	read, err = env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries after the revocation: %v", err)
	}
	if len(read.Entries) != 1 {
		t.Fatalf("a revoked device must leave the directory, got %d entries", len(read.Entries))
	}
	if read.Entries[0].DeviceID != first.deviceID {
		t.Fatalf("the remaining entry = %q, want %q", read.Entries[0].DeviceID, first.deviceID)
	}
	acceptVerifyCheckpoint(t, env, "user-1", read.Checkpoint)
	if read.Checkpoint.DirectoryVersion != read.DirectoryVersion {
		t.Fatalf("checkpoint version = %d, response version = %d",
			read.Checkpoint.DirectoryVersion, read.DirectoryVersion)
	}
}

// The reason a device left, its trust state and its login history stay inside
// the server: a reader learns only which devices may be reached.
func TestDirectoryResponseCarriesNoTrustStateOrReason(t *testing.T) {
	env := newTestEnv(t)
	first, second := twoTrustedDevices(t, env)
	if _, err := env.publish(t, first, "op-pub-1", nil); err != nil {
		t.Fatalf("publish first: %v", err)
	}
	if _, err := env.publish(t, second, "op-pub-2", nil); err != nil {
		t.Fatalf("publish second: %v", err)
	}
	if _, err := env.revoke(t, first, second.deviceID, "revocation-reason-must-not-leak", true, "op-rev"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	read, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	if err != nil {
		t.Fatalf("GetDirectoryEntries: %v", err)
	}
	encoded, err := protojson.Marshal(read)
	if err != nil {
		t.Fatalf("marshal the response: %v", err)
	}
	for _, forbidden := range []string{
		"revocation-reason-must-not-leak",
		"DEVICE_TRUST_STATE",
		"trustState",
		"loginRecord",
	} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("the directory response carries %q", forbidden)
		}
	}
}

// A page that holds only devices that left the directory still advances the
// cursor, so a reader never re-reads the same page forever and never concludes
// that it holds the whole directory.
func TestDirectoryCursorAdvancesOverDevicesThatLeftTheDirectory(t *testing.T) {
	env := newTestEnv(t)
	first, second := twoTrustedDevices(t, env)

	firstPublish, err := env.publish(t, first, "op-pub-1", nil)
	if err != nil {
		t.Fatalf("publish first: %v", err)
	}
	if _, err := env.publish(t, second, "op-pub-2", nil); err != nil {
		t.Fatalf("publish second: %v", err)
	}
	// The first device leaves the directory; its entry keeps the lowest
	// sequence, so the first page of size one holds only a filtered entry.
	if _, err := env.revoke(t, second, first.deviceID, "lost", true, "op-rev"); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	page, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", Limit: 1,
	})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(page.Entries) != 0 {
		t.Fatalf("the first page holds only a device that left, got %d entries", len(page.Entries))
	}
	if !page.HasMore {
		t.Fatal("a filtered page must still report that more entries remain")
	}
	if page.Checkpoint == nil || page.Checkpoint.Sequence != firstPublish.Sequence {
		t.Fatalf("the cursor must advance over the filtered entry: checkpoint = %+v, want sequence %d",
			page.Checkpoint, firstPublish.Sequence)
	}
	acceptVerifyCheckpoint(t, env, "user-1", page.Checkpoint)

	next, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{
		UserID: "user-1", SinceSequence: page.Checkpoint.Sequence, Limit: 1,
	})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(next.Entries) != 1 || next.Entries[0].DeviceID != second.deviceID {
		t.Fatalf("the next page = %+v, want only %q", next.Entries, second.deviceID)
	}
	if next.HasMore {
		t.Fatal("the last page must report no more remaining")
	}
}

// unstableDirectoryStore reports a different directory version on every read,
// so no page can ever be tied to a stable view of the directory.
type unstableDirectoryStore struct {
	e2eestore.Store
	reads int64
}

func (s *unstableDirectoryStore) DirectoryVersion(ctx context.Context, userID string) (int64, error) {
	version, err := s.Store.DirectoryVersion(ctx, userID)
	if err != nil {
		return 0, err
	}
	return version + atomic.AddInt64(&s.reads, 1), nil
}

// A page and the version it belongs to must be one view. A directory that
// changes while it is read is refused instead of being answered with a page
// and a checkpoint that never described the same state.
func TestDirectoryReadRefusesAnUnstableDirectoryVersion(t *testing.T) {
	env := newTestEnvWithStore(t, &unstableDirectoryStore{Store: e2eestore.NewMemory()})
	d := newTestDevice(t, "user-1", "device-1", 1)
	env.register(t, d, "op-1")
	if _, err := env.publish(t, d, "op-2", nil); err != nil {
		t.Fatalf("PublishDirectoryEntry: %v", err)
	}

	_, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
	acceptRequireCode(t, "a directory that changes while it is read", err, errs.ErrArgs,
		"the directory changed while it was read")
}

// The directory publishes exactly the devices that may take part in encrypted
// communication. A device that is pending, suspended or in a terminal state is
// not published, whatever the reason of its state.
func TestDirectoryPublishesOnlyTheDevicesThatMayAct(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     e2eestore.TrustState
		published bool
	}{
		{"trusted", e2eestore.TrustStateTrusted, true},
		{"active", e2eestore.TrustStateActive, true},
		{"inactive", e2eestore.TrustStateInactive, true},
		{"pending", e2eestore.TrustStatePending, false},
		{"suspended", e2eestore.TrustStateSuspended, false},
		{"revoked", e2eestore.TrustStateRevoked, false},
		{"expired", e2eestore.TrustStateExpired, false},
		{"unspecified", e2eestore.TrustStateUnspecified, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			first, second := twoTrustedDevices(t, env)
			if _, err := env.publish(t, first, "op-pub-1", nil); err != nil {
				t.Fatalf("publish first: %v", err)
			}
			if _, err := env.publish(t, second, "op-pub-2", nil); err != nil {
				t.Fatalf("publish second: %v", err)
			}

			target := acceptDeviceState(t, env, "user-1", second.deviceID)
			target.TrustState = tc.state
			target.TrustVersion++
			if err := env.store.UpdateDevice(context.Background(), target); err != nil {
				t.Fatalf("UpdateDevice: %v", err)
			}

			read, err := env.server.GetDirectoryEntries(ctxFor("user-2"), &pbdevice.GetDirectoryEntriesReq{UserID: "user-1"})
			if err != nil {
				t.Fatalf("GetDirectoryEntries: %v", err)
			}
			published := map[string]bool{}
			for _, entry := range read.Entries {
				published[entry.DeviceID] = true
			}
			if published[second.deviceID] != tc.published {
				t.Fatalf("state %q: device %q published = %v, want %v",
					tc.name, second.deviceID, published[second.deviceID], tc.published)
			}
			if !published[first.deviceID] {
				t.Fatalf("state %q: the device that may act must stay published", tc.name)
			}
		})
	}
}
