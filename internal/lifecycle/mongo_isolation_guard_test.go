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

package lifecycle

import (
	"context"
	"strings"
	"testing"
)

// TestLifecycleITDatabaseNameUnique guards the isolation contract: two test
// invocations must never share one database name, because each test drops the
// database it owns and a shared name would delete a concurrent run's data.
func TestLifecycleITDatabaseNameUnique(t *testing.T) {
	first := lifecycleITDatabase()
	second := lifecycleITDatabase()
	prefix := lifecycleITDatabaseBase + "_"
	for _, name := range []string{first, second} {
		if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
			t.Fatalf("test database name %q must carry the %q prefix plus a unique suffix", name, prefix)
		}
	}
	if first == second {
		t.Fatalf("two test invocations shared the fixed database name %q; concurrent runs would drop each other's data", first)
	}
	if first == lifecycleITDatabaseBase || second == lifecycleITDatabaseBase {
		t.Fatalf("test database must never be the shared legacy name %q", lifecycleITDatabaseBase)
	}
}

// TestLifecycleITDatabaseIsolation reproduces the cross-process interference:
// another process running this suite drops the legacy shared database name. A
// test that keeps using that fixed name loses its own data here; a test that
// owns a unique name is unaffected.
func TestLifecycleITDatabaseIsolation(t *testing.T) {
	ctx := context.Background()
	db := lifecycleMongoDatabaseForTest(t)
	store, err := NewMongoStore(db)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	first, err := store.Append(ctx, forMe("op1", 1, 2))
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := db.Client().Database(lifecycleITDatabaseBase).Drop(ctx); err != nil {
		t.Fatalf("drop shared legacy database: %v", err)
	}
	version, err := store.CurrentVersion(ctx)
	if err != nil {
		t.Fatalf("current version after foreign drop: %v", err)
	}
	if version != first.DeleteVersion {
		t.Fatalf("dropping the legacy shared database %q destroyed this test's data: version = %d, want %d", lifecycleITDatabaseBase, version, first.DeleteVersion)
	}
}
