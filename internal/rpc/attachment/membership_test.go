package attachment

import (
	"context"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	"google.golang.org/grpc"
)

// referenceOf builds a reference the caller holds.
func referenceOf(userID, conversationID string) *e2eestore.AttachmentReference {
	return &e2eestore.AttachmentReference{
		ObjectID:       testObject,
		Kind:           e2eestore.AttachmentReferenceMessage,
		ReferenceID:    "reference-1",
		ClientMsgID:    testClientMsg,
		ConversationID: conversationID,
		UserID:         userID,
		State:          e2eestore.AttachmentReferenceStateActive,
	}
}

func TestGroupIDOfMatchesTheConversationIdentifierTheServerBuilds(t *testing.T) {
	groupID, ok := groupIDOf(conversationutil.GenGroupConversationID(testGroup))
	if !ok || groupID != testGroup {
		t.Fatalf("the group of a group conversation must be recovered, got %q %v", groupID, ok)
	}
	if _, ok := groupIDOf(conversationutil.GenConversationIDForSingle(testUser, testPeer)); ok {
		t.Fatal("a single conversation must never be read as a group")
	}
	if _, ok := groupIDOf(conversationutil.GetSelfNotificationConversationID(testUser)); ok {
		t.Fatal("a notification conversation must never be read as a group")
	}
}

func TestTheAuthorizerRefusesEverythingWithoutAMembershipOracle(t *testing.T) {
	authorizer := NewMembershipAuthorizer(nil, func() int64 { return 1000 })
	single := referenceOf(testUser, conversationutil.GenConversationIDForSingle(testUser, testPeer))
	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{single}); err == nil {
		t.Fatal("an authorizer that cannot verify a membership must refuse every download")
	}
}

func TestASingleConversationReferenceNeedsNoMembershipLookup(t *testing.T) {
	groups := &fakeGroups{}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	single := referenceOf(testUser, conversationutil.GenConversationIDForSingle(testUser, testPeer))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{single}); err != nil {
		t.Fatalf("a single conversation has no membership that can change: %v", err)
	}
	if groups.calls != 0 {
		t.Fatalf("a single conversation must not read the group membership, got %d calls", groups.calls)
	}
}

func TestARemovedGroupMemberLosesTheDownload(t *testing.T) {
	groups := &fakeGroups{members: map[string][]string{testGroup: {testPeer}}}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	group := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{group}); err == nil {
		t.Fatal("a caller that is no longer a member must lose the download")
	}
	if groups.calls != 1 {
		t.Fatalf("the decision must read the membership, got %d calls", groups.calls)
	}
}

func TestAGroupMemberKeepsTheDownload(t *testing.T) {
	groups := &fakeGroups{members: map[string][]string{testGroup: {testPeer, testUser}}}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	group := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{group}); err != nil {
		t.Fatalf("a member must keep the download: %v", err)
	}
}

func TestAFailingMembershipLookupRefusesTheDownload(t *testing.T) {
	groups := &fakeGroups{err: errAbort("the group service is unreachable")}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	group := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{group}); err == nil {
		t.Fatal("a membership that cannot be read must refuse the download")
	}
}

func TestAnotherReferenceThatStillPermitsKeepsTheDownload(t *testing.T) {
	groups := &fakeGroups{members: map[string][]string{testGroup: {testPeer}}}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	removed := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))
	single := referenceOf(testUser, conversationutil.GenConversationIDForSingle(testUser, testPeer))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{removed, single}); err != nil {
		t.Fatalf("a conversation the caller may still read must keep the download: %v", err)
	}
}

func TestAFailingLookupDoesNotHideAReferenceThatStillPermits(t *testing.T) {
	groups := &fakeGroups{err: errAbort("the group service is unreachable")}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	group := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))
	single := referenceOf(testUser, conversationutil.GenConversationIDForSingle(testUser, testPeer))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{group, single}); err != nil {
		t.Fatalf("a failing lookup must not hide a conversation that still permits: %v", err)
	}
}

func TestAReferenceOfAnotherUserIsNeverConsidered(t *testing.T) {
	groups := &fakeGroups{members: map[string][]string{testGroup: {testUser}}}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	other := referenceOf(testPeer, conversationutil.GenGroupConversationID(testGroup))

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{other}); err == nil {
		t.Fatal("a reference of another user must never authorize this caller")
	}
	if groups.calls != 0 {
		t.Fatalf("a reference of another user must not even be examined, got %d calls", groups.calls)
	}
}

func TestAReferenceThatNoLongerGrantsAccessIsNeverConsidered(t *testing.T) {
	groups := &fakeGroups{members: map[string][]string{testGroup: {testUser}}}
	authorizer := NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	revoked := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))
	revoked.State = e2eestore.AttachmentReferenceStateAccessRevoked
	expired := referenceOf(testUser, conversationutil.GenGroupConversationID(testGroup))
	expired.ExpiresAt = 1000

	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, []*e2eestore.AttachmentReference{revoked, expired}); err == nil {
		t.Fatal("a reference that no longer grants access must never authorize a download")
	}
	if groups.calls != 0 {
		t.Fatalf("a reference that grants nothing must not be examined, got %d calls", groups.calls)
	}
}

func TestAnEmptyReferenceSetIsRefused(t *testing.T) {
	authorizer := NewMembershipAuthorizer(&fakeGroups{}, func() int64 { return 1000 })
	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), testUser, testObject, nil); err == nil {
		t.Fatal("a caller that holds no reference must be refused")
	}
}

func TestARequestWithoutAUserIsRefused(t *testing.T) {
	authorizer := NewMembershipAuthorizer(&fakeGroups{}, func() int64 { return 1000 })
	single := referenceOf(testUser, conversationutil.GenConversationIDForSingle(testUser, testPeer))
	if err := authorizer.AuthorizeAttachmentDownload(context.Background(), "", testObject, []*e2eestore.AttachmentReference{single}); err == nil {
		t.Fatal("a request that carries no user must be refused")
	}
}

func TestAStartedDeploymentInstallsTheProductionAuthorizerFromItsMembership(t *testing.T) {
	cfg := &Config{
		RpcConfig: testAttachmentConfig(),
		Store:     e2eestore.NewAttachmentMemory(),
		Storage:   newTestStorage(),
		Groups:    &fakeGroups{},
	}
	if err := Start(context.Background(), cfg, nil, grpc.NewServer()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if cfg.Authorizer == nil {
		t.Fatal("a deployment that supplies the membership must get the production authorizer")
	}
}

func TestAStartedDeploymentWithoutAMembershipKeepsRefusingEveryDownload(t *testing.T) {
	cfg := &Config{
		RpcConfig: testAttachmentConfig(),
		Store:     e2eestore.NewAttachmentMemory(),
		Storage:   newTestStorage(),
	}
	if err := Start(context.Background(), cfg, nil, grpc.NewServer()); err != nil {
		t.Fatalf("start: %v", err)
	}
	if cfg.Authorizer != nil {
		t.Fatal("a deployment that cannot verify a membership must not get an authorizer")
	}
}
