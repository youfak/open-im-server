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

package msg

import (
	"context"
	"errors"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/lifecycle"
	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/conversation"
	pblifecycle "github.com/openimsdk/protocol/lifecycle"
	"github.com/openimsdk/protocol/sdkws"
)

// pullAccess is the server side membership check injected into the tombstone
// pull entry. The real one resolves the participants from server state; this
// one records what the entry asked it.
type pullAccess struct {
	allowed        bool
	err            error
	calls          int
	conversationID string
	userID         string
}

func (a *pullAccess) Member(_ context.Context, conversationID string, userID string) (bool, error) {
	a.calls++
	a.conversationID = conversationID
	a.userID = userID
	return a.allowed, a.err
}

// pullStore is a ledger that answers with a fixed page and records the query.
type pullStore struct {
	page           lifecycle.Page
	err            error
	calls          int
	conversationID string
	userID         string
	since          int64
	limit          int
}

func (s *pullStore) Append(context.Context, lifecycle.Operation) (lifecycle.Result, error) {
	return lifecycle.Result{}, errors.New("not used")
}

func (s *pullStore) Hidden(context.Context, string, string, []int64) (map[int64]bool, error) {
	return nil, errors.New("not used")
}

func (s *pullStore) HiddenForEveryone(context.Context, string, []int64) (map[int64]bool, error) {
	return nil, errors.New("not used")
}

func (s *pullStore) HiddenCount(context.Context, string, string, int64, int64) (int64, error) {
	return 0, errors.New("not used")
}

func (s *pullStore) List(_ context.Context, conversationID string, userID string, sinceDeleteVersion int64, limit int) (lifecycle.Page, error) {
	s.calls++
	s.conversationID = conversationID
	s.userID = userID
	s.since = sinceDeleteVersion
	s.limit = limit
	return s.page, s.err
}

func (s *pullStore) CurrentVersion(context.Context) (int64, error) {
	return 0, errors.New("not used")
}

func (s *pullStore) Compact(context.Context, int64) (int, error) {
	return 0, errors.New("not used")
}

func serverWithTombstonePull(store lifecycle.Store, access lifecycleConversationAccess) *msgServer {
	return &msgServer{tombstones: store, tombstoneAccess: access}
}

func TestListTombstonesMapsTombstonesAndRanges(t *testing.T) {
	access := &pullAccess{allowed: true}
	store := &pullStore{page: lifecycle.Page{
		Tombstones: []lifecycle.Tombstone{{
			ConversationID: "si_alice_bob",
			Seq:            7,
			ServerMsgID:    "server-7",
			Scope:          lifecycle.ScopeForMe,
			VisibleTo:      []string{"alice"},
			Reason:         lifecycle.ReasonUserDeleted,
			DeleteVersion:  3,
			DeletedAt:      1700000000123,
		}},
		Ranges: []lifecycle.RangeTombstone{{
			ConversationID: "si_alice_bob",
			From:           1,
			Through:        5,
			Scope:          lifecycle.ScopeForEveryone,
			Reason:         lifecycle.ReasonCleared,
			DeleteVersion:  2,
			DeletedAt:      1700000000456,
		}},
		DeleteVersion:     3,
		HasMore:           true,
		NextSince:         3,
		NeedsFullSnapshot: true,
	}}
	m := serverWithTombstonePull(store, access)
	resp, err := m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("ListTombstones: %v", err)
	}
	if access.calls != 1 || access.conversationID != "si_alice_bob" || access.userID != "alice" {
		t.Fatalf("membership must be checked for the authenticated caller, got calls=%d conv=%q user=%q",
			access.calls, access.conversationID, access.userID)
	}
	if store.calls != 1 || store.conversationID != "si_alice_bob" || store.userID != "alice" || store.since != 0 || store.limit != 10 {
		t.Fatalf("ledger query mismatch: calls=%d conv=%q user=%q since=%d limit=%d",
			store.calls, store.conversationID, store.userID, store.since, store.limit)
	}
	if len(resp.Tombstones) != 1 {
		t.Fatalf("tombstones = %d, want 1", len(resp.Tombstones))
	}
	got := resp.Tombstones[0]
	if got.ConversationID != "si_alice_bob" || got.Seq != 7 || got.ServerMsgID != "server-7" ||
		got.Scope != pblifecycle.DeleteScope_DELETE_SCOPE_FOR_ME ||
		len(got.VisibleTo) != 1 || got.VisibleTo[0] != "alice" ||
		got.Reason != pblifecycle.DeleteReason_DELETE_REASON_USER_DELETED ||
		got.DeleteVersion != 3 || got.DeletedAt != 1700000000123 {
		t.Fatalf("tombstone mapping mismatch: %+v", got)
	}
	if len(resp.Ranges) != 1 {
		t.Fatalf("ranges = %d, want 1", len(resp.Ranges))
	}
	gotRange := resp.Ranges[0]
	if gotRange.ConversationID != "si_alice_bob" || gotRange.FromSeq != 1 || gotRange.ThroughSeq != 5 ||
		gotRange.Scope != pblifecycle.DeleteScope_DELETE_SCOPE_FOR_EVERYONE ||
		len(gotRange.VisibleTo) != 0 ||
		gotRange.Reason != pblifecycle.DeleteReason_DELETE_REASON_CLEARED ||
		gotRange.DeleteVersion != 2 || gotRange.DeletedAt != 1700000000456 {
		t.Fatalf("range mapping mismatch: %+v", gotRange)
	}
	if resp.DeleteVersion != 3 || !resp.HasMore || resp.NextPageToken != "3" || !resp.NeedsFullSnapshot {
		t.Fatalf("page mapping mismatch: version=%d hasMore=%v token=%q snapshot=%v",
			resp.DeleteVersion, resp.HasMore, resp.NextPageToken, resp.NeedsFullSnapshot)
	}
	if resp.ErrorCode != pblifecycle.LifecycleErrorCode_LIFECYCLE_ERROR_CODE_UNSPECIFIED {
		t.Fatalf("error code must stay unspecified on success, got %v", resp.ErrorCode)
	}
}

func TestListTombstonesNextPageTokenOnlyWhenHasMore(t *testing.T) {
	store := &pullStore{page: lifecycle.Page{DeleteVersion: 9, NextSince: 9, HasMore: false}}
	m := serverWithTombstonePull(store, &pullAccess{allowed: true})
	resp, err := m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          5,
	})
	if err != nil {
		t.Fatalf("ListTombstones: %v", err)
	}
	if resp.HasMore {
		t.Fatal("hasMore must mirror the ledger page")
	}
	if resp.NextPageToken != "" {
		t.Fatalf("nextPageToken must be empty when there is no more page, got %q", resp.NextPageToken)
	}

	store.page.HasMore = true
	store.page.NextSince = 4
	resp, err = m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          5,
	})
	if err != nil {
		t.Fatalf("ListTombstones: %v", err)
	}
	if !resp.HasMore || resp.NextPageToken != "4" {
		t.Fatalf("hasMore=%v token=%q, want true and 4", resp.HasMore, resp.NextPageToken)
	}
}

func TestListTombstonesPaginatesThroughMemoryStore(t *testing.T) {
	store := lifecycle.NewMemoryStore()
	m := serverWithTombstonePull(store, &pullAccess{allowed: true})
	ctx := subjectContext("alice")
	if _, err := m.recordDeletion(ctx, "si_alice_bob", "alice", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{1}, "op-1"); err != nil {
		t.Fatalf("record version 1: %v", err)
	}
	if _, err := m.recordDeletion(ctx, "si_alice_bob", "alice", lifecycle.ScopeForMe, lifecycle.ReasonUserDeleted, []int64{2}, "op-2"); err != nil {
		t.Fatalf("record version 2: %v", err)
	}

	first, err := m.ListTombstones(ctx, &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          1,
	})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(first.Tombstones) != 1 || first.Tombstones[0].Seq != 1 || first.DeleteVersion != 1 {
		t.Fatalf("first page mismatch: %+v", first.Tombstones)
	}
	if !first.HasMore || first.NextPageToken != "1" {
		t.Fatalf("first page hasMore=%v token=%q, want true and 1", first.HasMore, first.NextPageToken)
	}

	second, err := m.ListTombstones(ctx, &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		PageToken:      first.NextPageToken,
		Limit:          1,
	})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(second.Tombstones) != 1 || second.Tombstones[0].Seq != 2 || second.DeleteVersion != 2 {
		t.Fatalf("second page mismatch: %+v", second.Tombstones)
	}
	if second.HasMore || second.NextPageToken != "" {
		t.Fatalf("second page hasMore=%v token=%q, want false and empty", second.HasMore, second.NextPageToken)
	}
}

func TestListTombstonesRequiresCallerFromContext(t *testing.T) {
	access := &pullAccess{allowed: true}
	store := &pullStore{}
	m := serverWithTombstonePull(store, access)
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"missing op user", context.Background()},
		{"empty op user", subjectContext("")},
	}
	for _, c := range cases {
		resp, err := m.ListTombstones(c.ctx, &pblifecycle.ListTombstonesReq{
			ConversationID: "si_alice_bob",
			PageToken:      "alice",
			Limit:          10,
		})
		if !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("%s: err = %v, want ErrNoPermission", c.name, err)
		}
		if resp != nil {
			t.Fatalf("%s: a refused call must not return a response", c.name)
		}
	}
	if access.calls != 0 || store.calls != 0 {
		t.Fatalf("a missing caller must not reach membership or ledger, got access=%d store=%d", access.calls, store.calls)
	}
}

func TestListTombstonesRefusesWhenMembershipCannotBeEstablished(t *testing.T) {
	cases := []struct {
		name   string
		access lifecycleConversationAccess
	}{
		{"not a member", &pullAccess{allowed: false}},
		{"membership lookup failed", &pullAccess{err: errors.New("directory unavailable")}},
		{"no membership resolver", nil},
	}
	for _, c := range cases {
		store := &pullStore{}
		m := serverWithTombstonePull(store, c.access)
		resp, err := m.ListTombstones(subjectContext("mallory"), &pblifecycle.ListTombstonesReq{
			ConversationID: "si_alice_bob",
			Limit:          10,
		})
		if !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("%s: err = %v, want ErrNoPermission", c.name, err)
		}
		if resp != nil {
			t.Fatalf("%s: a refused call must not return a response", c.name)
		}
		if store.calls != 0 {
			t.Fatalf("%s: an unauthorized call must not reach the ledger, got %d calls", c.name, store.calls)
		}
	}
}

func TestListTombstonesRefusesMalformedArguments(t *testing.T) {
	cases := []struct {
		name string
		req  *pblifecycle.ListTombstonesReq
	}{
		{"missing conversation", &pblifecycle.ListTombstonesReq{Limit: 10}},
		{"zero limit", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: 0}},
		{"negative limit", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: -3}},
		{"malformed page token", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: 10, PageToken: "not-a-number"}},
		{"conflicting cursor", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: 10, PageToken: "5", SinceDeleteVersion: 6}},
		{"negative page token", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: 10, PageToken: "-1"}},
		{"negative since", &pblifecycle.ListTombstonesReq{ConversationID: "si_alice_bob", Limit: 10, SinceDeleteVersion: -2}},
	}
	for _, c := range cases {
		access := &pullAccess{allowed: true}
		store := &pullStore{}
		m := serverWithTombstonePull(store, access)
		resp, err := m.ListTombstones(subjectContext("alice"), c.req)
		if !servererrs.ErrArgs.Is(err) {
			t.Fatalf("%s: err = %v, want ErrArgs", c.name, err)
		}
		if resp != nil {
			t.Fatalf("%s: a refused call must not return a response", c.name)
		}
		if access.calls != 0 || store.calls != 0 {
			t.Fatalf("%s: a malformed request must not reach membership or ledger, got access=%d store=%d", c.name, access.calls, store.calls)
		}
	}

	m := serverWithTombstonePull(&pullStore{}, &pullAccess{allowed: true})
	if resp, err := m.ListTombstones(subjectContext("alice"), nil); !servererrs.ErrArgs.Is(err) || resp != nil {
		t.Fatalf("nil request: resp=%v err=%v, want nil response and ErrArgs", resp, err)
	}
}

func TestListTombstonesCursorResolution(t *testing.T) {
	cases := []struct {
		name  string
		since int64
		token string
		want  int64
	}{
		{"since only", 12, "", 12},
		{"token only", 0, "7", 7},
		{"matching token and since", 9, "9", 9},
	}
	for _, c := range cases {
		store := &pullStore{}
		m := serverWithTombstonePull(store, &pullAccess{allowed: true})
		_, err := m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
			ConversationID:     "si_alice_bob",
			SinceDeleteVersion: c.since,
			PageToken:          c.token,
			Limit:              10,
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if store.since != c.want {
			t.Fatalf("%s: cursor = %d, want %d", c.name, store.since, c.want)
		}
	}
}

func TestListTombstonesTruncatesLimit(t *testing.T) {
	store := &pullStore{}
	m := serverWithTombstonePull(store, &pullAccess{allowed: true})
	_, err := m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          lifecycle.MaxPageLimit + 50,
	})
	if err != nil {
		t.Fatalf("ListTombstones: %v", err)
	}
	if store.limit != lifecycle.MaxPageLimit {
		t.Fatalf("limit = %d, want truncation to %d", store.limit, lifecycle.MaxPageLimit)
	}
}

func TestListTombstonesFailsClosedOnLedgerFailure(t *testing.T) {
	store := &pullStore{err: errors.New("ledger unavailable")}
	m := serverWithTombstonePull(store, &pullAccess{allowed: true})
	resp, err := m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          10,
	})
	if !servererrs.ErrInternalServer.Is(err) {
		t.Fatalf("err = %v, want ErrInternalServer", err)
	}
	if resp != nil {
		t.Fatal("a failing ledger must never be answered with an empty success")
	}

	m = serverWithTombstonePull(nil, &pullAccess{allowed: true})
	resp, err = m.ListTombstones(subjectContext("alice"), &pblifecycle.ListTombstonesReq{
		ConversationID: "si_alice_bob",
		Limit:          10,
	})
	if !servererrs.ErrInternalServer.Is(err) || resp != nil {
		t.Fatalf("missing ledger: resp=%v err=%v, want nil response and ErrInternalServer", resp, err)
	}
}

// fakeConversationReader models the conversation service per owner record.
type fakeConversationReader struct {
	records map[string]*conversation.Conversation
	err     error
	calls   int
}

func (f *fakeConversationReader) GetConversation(_ context.Context, conversationID string, ownerUserID string) (*conversation.Conversation, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	conv := f.records[ownerUserID]
	if conv == nil || conv.ConversationID != conversationID {
		return nil, errors.New("conversation not found")
	}
	return conv, nil
}

// fakeGroupReader models the group member cache.
type fakeGroupReader struct {
	members map[string]*sdkws.GroupMemberFullInfo
	err     error
	calls   int
}

func (f *fakeGroupReader) GetGroupMember(_ context.Context, groupID string, userID string) (*sdkws.GroupMemberFullInfo, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	member := f.members[userID]
	if member == nil || (member.GroupID != "" && member.GroupID != groupID) {
		return nil, errors.New("member not found")
	}
	return member, nil
}

func singleChatRecords() map[string]*conversation.Conversation {
	return map[string]*conversation.Conversation{
		"alice": {ConversationID: "si_alice_bob", OwnerUserID: "alice", UserID: "bob", ConversationType: constant.SingleChatType},
		"bob":   {ConversationID: "si_alice_bob", OwnerUserID: "bob", UserID: "alice", ConversationType: constant.SingleChatType},
	}
}

func TestLifecycleAccessSingleChatResolvesBothParties(t *testing.T) {
	ctx := context.Background()
	for _, caller := range []string{"alice", "bob"} {
		reader := &fakeConversationReader{records: singleChatRecords()}
		access := newLifecycleAccess(reader, nil)
		ok, err := access.Member(ctx, "si_alice_bob", caller)
		if err != nil || !ok {
			t.Fatalf("participant %s must be allowed, got ok=%v err=%v", caller, ok, err)
		}
	}

	reader := &fakeConversationReader{records: singleChatRecords()}
	access := newLifecycleAccess(reader, nil)
	if ok, _ := access.Member(ctx, "si_alice_bob", "carol"); ok {
		t.Fatal("a third party must not be treated as a participant")
	}

	// A record whose type is not a single chat must not be accepted as one.
	records := singleChatRecords()
	records["carol"] = &conversation.Conversation{ConversationID: "si_alice_bob", OwnerUserID: "carol", UserID: "bob", ConversationType: constant.NotificationChatType}
	access = newLifecycleAccess(&fakeConversationReader{records: records}, nil)
	if ok, _ := access.Member(ctx, "si_alice_bob", "carol"); ok {
		t.Fatal("a notification record must not pass as a single chat")
	}
	records["carol"].ConversationType = int32(99)
	access = newLifecycleAccess(&fakeConversationReader{records: records}, nil)
	if ok, _ := access.Member(ctx, "si_alice_bob", "carol"); ok {
		t.Fatal("an unknown conversation type must not pass")
	}

	// Records missing a side, or naming the same account twice, are refused.
	malformed := map[string]*conversation.Conversation{
		"dave": {ConversationID: "si_alice_bob", OwnerUserID: "dave", UserID: "", ConversationType: constant.SingleChatType},
		"erin": {ConversationID: "si_alice_bob", OwnerUserID: "erin", UserID: "erin", ConversationType: constant.SingleChatType},
	}
	for user := range malformed {
		access = newLifecycleAccess(&fakeConversationReader{records: malformed}, nil)
		if ok, _ := access.Member(ctx, "si_alice_bob", user); ok {
			t.Fatalf("malformed single chat record for %s must be refused", user)
		}
	}

	// A lookup failure of the conversation service is refused.
	access = newLifecycleAccess(&fakeConversationReader{err: errors.New("conversation service unavailable")}, nil)
	if ok, _ := access.Member(ctx, "si_alice_bob", "alice"); ok {
		t.Fatal("a failed conversation lookup must be refused")
	}

	// Without the reader nothing can be resolved.
	access = newLifecycleAccess(nil, nil)
	if ok, _ := access.Member(ctx, "si_alice_bob", "alice"); ok {
		t.Fatal("a missing conversation reader must be refused")
	}
}

func TestLifecycleAccessGroupChatUsesGroupMembership(t *testing.T) {
	ctx := context.Background()
	members := map[string]*sdkws.GroupMemberFullInfo{
		"owner":  {GroupID: "g1", UserID: "owner", RoleLevel: constant.GroupOwner},
		"admin":  {GroupID: "g1", UserID: "admin", RoleLevel: constant.GroupAdmin},
		"member": {GroupID: "g1", UserID: "member", RoleLevel: constant.GroupOrdinaryUsers},
		"weird":  {GroupID: "g1", UserID: "weird", RoleLevel: int32(999)},
	}
	for _, id := range []string{"g_g1", "sg_g1"} {
		reader := &fakeGroupReader{members: members}
		access := newLifecycleAccess(nil, reader)
		for _, user := range []string{"owner", "admin", "member"} {
			if ok, err := access.Member(ctx, id, user); err != nil || !ok {
				t.Fatalf("%s: member %s must be allowed, got ok=%v err=%v", id, user, ok, err)
			}
		}
		if ok, _ := access.Member(ctx, id, "weird"); ok {
			t.Fatalf("%s: an unknown role level must be refused", id)
		}
		if ok, _ := access.Member(ctx, id, "stranger"); ok {
			t.Fatalf("%s: a non member must be refused", id)
		}
	}

	reader := &fakeGroupReader{err: errors.New("group cache unavailable")}
	access := newLifecycleAccess(nil, reader)
	if ok, _ := access.Member(ctx, "g_g1", "member"); ok {
		t.Fatal("a failed group lookup must be refused")
	}
	access = newLifecycleAccess(nil, nil)
	if ok, _ := access.Member(ctx, "g_g1", "member"); ok {
		t.Fatal("a missing group reader must be refused")
	}
}

func TestLifecycleAccessRefusesOtherConversationTypes(t *testing.T) {
	ctx := context.Background()
	conversations := &fakeConversationReader{records: singleChatRecords()}
	groups := &fakeGroupReader{members: map[string]*sdkws.GroupMemberFullInfo{
		"alice": {GroupID: "g1", UserID: "alice", RoleLevel: constant.GroupOrdinaryUsers},
	}}
	access := newLifecycleAccess(conversations, groups)
	refused := []string{
		"n_alice_bob",
		"sn_alice_bob",
		"",
		"unknown",
		"g_",
		"sg_",
	}
	for _, conversationID := range refused {
		if ok, _ := access.Member(ctx, conversationID, "alice"); ok {
			t.Fatalf("conversation %q must be refused", conversationID)
		}
	}
	if conversations.calls != 0 {
		t.Fatalf("notification or unknown conversations must not reach the conversation service, got %d calls", conversations.calls)
	}
	if groups.calls != 0 {
		// An empty group ID must be refused before asking the group cache,
		// and other conversation types must never reach it.
		t.Fatalf("group reader calls = %d, want 0", groups.calls)
	}
	if ok, _ := access.Member(ctx, "g_g1", ""); ok {
		t.Fatal("an empty caller must be refused")
	}
	if ok, _ := access.Member(ctx, "si_alice_bob", ""); ok {
		t.Fatal("an empty caller must be refused")
	}
}
