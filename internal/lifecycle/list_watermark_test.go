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
	"testing"
)

// List must never return a record of a version above the committed watermark:
// the caller advances its cursor to Page.DeleteVersion after applying a page,
// so a record listed before its version commits could be skipped forever.
// These tests cover MemoryStore; mongo_list_watermark_integration_test.go
// asserts the same rules against the real storage.

func TestListSkipsUncommittedVersion(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := forEveryone("op2", 2, 3)
	version := crashAfterWrite(t, s, op)

	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Tombstones) != 1 || page.Tombstones[0].Seq != 1 {
		t.Fatalf("an uncommitted version must not be listed, got %+v", page.Tombstones)
	}
	if page.DeleteVersion != 1 || page.NextSince != 1 {
		t.Fatalf("the page cursor must never pass the committed watermark 1, got DeleteVersion=%d NextSince=%d", page.DeleteVersion, page.NextSince)
	}
	if page.HasMore {
		t.Fatalf("skipping an uncommitted version must not set HasMore, got %+v", page)
	}

	// Pulling from the cursor must not see the uncommitted version either, and
	// must not error or claim more work.
	empty, err := s.List(ctx, "c1", "u1", 1, 10)
	if err != nil {
		t.Fatalf("list from cursor: %v", err)
	}
	if len(empty.Tombstones) != 0 || len(empty.Ranges) != 0 {
		t.Fatalf("an uncommitted version must stay invisible, got %+v", empty)
	}
	if empty.DeleteVersion != 1 || empty.NextSince != 1 || empty.HasMore {
		t.Fatalf("an empty page must keep the requested cursor and HasMore false, got %+v", empty)
	}

	// Once the version commits, the next pull sees it whole.
	res, err := s.Append(ctx, op)
	if err != nil {
		t.Fatalf("complete the commit: %v", err)
	}
	if res.DeleteVersion != version {
		t.Fatalf("completed version = %d, want %d", res.DeleteVersion, version)
	}
	after, err := s.List(ctx, "c1", "u1", 1, 10)
	if err != nil {
		t.Fatalf("list after commit: %v", err)
	}
	if len(after.Tombstones) != 2 || after.DeleteVersion != version || after.NextSince != version || after.HasMore {
		t.Fatalf("a committed version must be listed whole, got %+v", after)
	}
}

func TestListSkipsUncommittedRange(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	if _, err := s.Append(ctx, forEveryone("op1", 1)); err != nil {
		t.Fatalf("append: %v", err)
	}
	op := clearForEveryone("op2", 1, 100)
	version := crashAfterWrite(t, s, op)

	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Ranges) != 0 {
		t.Fatalf("an uncommitted range must not be listed, got %+v", page.Ranges)
	}
	if page.DeleteVersion != 1 || page.NextSince != 1 || page.HasMore {
		t.Fatalf("the cursor must stay at the committed watermark 1, got %+v", page)
	}

	if _, err := s.Append(ctx, op); err != nil {
		t.Fatalf("complete the commit: %v", err)
	}
	after, err := s.List(ctx, "c1", "u1", 1, 10)
	if err != nil {
		t.Fatalf("list after commit: %v", err)
	}
	if len(after.Ranges) != 1 || after.Ranges[0].DeleteVersion != version {
		t.Fatalf("a committed range must be listed, got %+v", after.Ranges)
	}
	if after.DeleteVersion != version || after.NextSince != version || after.HasMore {
		t.Fatalf("the page must advance to the committed version %d, got %+v", version, after)
	}
}

func TestListEmptyWhenOnlyAnUncommittedVersionExists(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	crashAfterWrite(t, s, forMe("op1", 1))

	page, err := s.List(ctx, "c1", "u1", 0, 10)
	if err != nil {
		t.Fatalf("skipping an uncommitted version must not be an error: %v", err)
	}
	if len(page.Tombstones) != 0 || len(page.Ranges) != 0 {
		t.Fatalf("no record above the committed watermark may be listed, got %+v", page)
	}
	if page.DeleteVersion != 0 || page.NextSince != 0 || page.HasMore {
		t.Fatalf("an empty page must equal the requested cursor and not report more, got %+v", page)
	}
}
