package attachment

import (
	"context"
	"strings"
	"testing"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	pbattachment "github.com/openimsdk/protocol/attachment"
)

const (
	testGroup      = "group-1"
	testClientMsg  = "client-msg-1"
	testPeer       = "user-b"
	testGroupOther = "user-c"
)

// fakeGroups is the group membership a test controls. It records how often it
// was asked, so a test can assert that a decision did not read it at all.
type fakeGroups struct {
	members map[string][]string
	err     error
	calls   int
}

func (f *fakeGroups) GroupParticipants(_ context.Context, groupID string) ([]string, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.members[groupID], nil
}

// seedBindableObject seeds an object whose upload completed, with the container
// fields a descriptor must repeat.
func seedBindableObject(
	t *testing.T,
	store *e2eestore.AttachmentMemory,
	objectID, owner string,
	state e2eestore.AttachmentState,
	storageExpiresAt int64,
) *e2eestore.AttachmentObject {
	t.Helper()
	if err := store.CreateObject(context.Background(), &e2eestore.AttachmentObject{
		ObjectID:         objectID,
		OwnerUserID:      owner,
		ObjectKey:        "e2ee/" + objectID,
		State:            state,
		StorageExpiresAt: storageExpiresAt,
		ContainerVersion: int32(e2atV1()),
		CiphertextLength: 10,
		ChunkSize:        4,
		LifecycleVersion: 1,
	}); err != nil {
		t.Fatalf("seed the object: %v", err)
	}
	object, err := store.GetObject(context.Background(), objectID)
	if err != nil {
		t.Fatalf("read the seeded object: %v", err)
	}
	return object
}

// descriptorOf builds the descriptor a message carries for an object.
func descriptorOf(object *e2eestore.AttachmentObject) *pbattachment.BindE2EEAttachment {
	return &pbattachment.BindE2EEAttachment{
		ObjectID:         object.ObjectID,
		ContainerVersion: pbattachment.AttachmentContainerVersion(object.ContainerVersion),
		CiphertextLength: object.CiphertextLength,
		ChunkSize:        object.ChunkSize,
	}
}

// singleBindRequest builds a binding request of a single conversation.
func singleBindRequest(sendID, recvID string, attachments ...*pbattachment.BindE2EEAttachment) *pbattachment.BindE2EEAttachmentsReq {
	return &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenConversationIDForSingle(sendID, recvID),
		ClientMsgID:    testClientMsg,
		SendID:         sendID,
		RecvID:         recvID,
		Attachments:    attachments,
	}
}

// referencesOf returns the authoritative references of an object.
func referencesOf(t *testing.T, store *e2eestore.AttachmentMemory, objectID string) []*e2eestore.AttachmentReference {
	t.Helper()
	refs, err := store.ListReferences(context.Background(), objectID)
	if err != nil {
		t.Fatalf("list the references: %v", err)
	}
	return refs
}

func TestBindingGivesEveryParticipantAReferenceAndADownloadCredential(t *testing.T) {
	storage := newTestStorage()
	srv, store, _ := newTestServer(t, storage, 1000)
	srv.config.Authorizer = NewMembershipAuthorizer(&fakeGroups{}, func() int64 { return 1000 })
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)

	resp, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptorOf(object)))
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	if len(resp.GetBound()) != 1 || resp.GetBound()[0].GetObjectID() != testObject {
		t.Fatalf("the answer must name the bound object, got %v", resp.GetBound())
	}
	if resp.GetBound()[0].GetAttachmentID() == "" {
		t.Fatal("the answer must carry the attachment identifier of the object record")
	}
	refs := referencesOf(t, store, testObject)
	if len(refs) != 2 {
		t.Fatalf("both participants must hold a reference, got %d", len(refs))
	}
	holders := map[string]bool{}
	for _, ref := range refs {
		holders[ref.UserID] = true
		if ref.ClientMsgID != testClientMsg {
			t.Fatalf("the reference must name the message, got %q", ref.ClientMsgID)
		}
		if ref.ConversationID != conversationutil.GenConversationIDForSingle(testUser, testPeer) {
			t.Fatalf("the reference must name the conversation, got %q", ref.ConversationID)
		}
		if ref.ReferenceID == "" {
			t.Fatal("the store must generate the reference identifier")
		}
	}
	if !holders[testUser] || !holders[testPeer] {
		t.Fatalf("the sender and the peer must both hold a reference, got %v", holders)
	}

	// The point of the binding: the peer can now be granted a credential.
	if _, err := downloadFor(srv, testPeer, testObject); err != nil {
		t.Fatalf("the peer must be able to download after the binding: %v", err)
	}
	if len(storage.accessKeys) != 1 {
		t.Fatalf("exactly one credential must be created, got %d", len(storage.accessKeys))
	}
}

func TestBindingIsRefusedWhenTheCallerIsNotTheSender(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)

	// The caller is the peer, but the request names the other user as sender.
	if _, err := srv.BindE2EEAttachments(ctxAs(testPeer), singleBindRequest(testUser, testPeer, descriptorOf(object))); err == nil {
		t.Fatal("a caller that is not the sender of the message must not bind")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingIsRefusedWhenTheConversationDoesNotBelongToTheParticipants(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)

	req := singleBindRequest(testUser, testPeer, descriptorOf(object))
	req.ConversationID = conversationutil.GenConversationIDForSingle(testUser, testGroupOther)
	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a conversation the two users do not form must not be bound")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingIsRefusedForAnObjectOfAnotherAccount(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testOther, e2eestore.AttachmentStateUploaded, 0)

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptorOf(object))); err == nil {
		t.Fatal("an object of another account must not be bound")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingIsRefusedWhenTheDescriptorDisagreesWithTheStoredObject(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*pbattachment.BindE2EEAttachment)
	}{
		{"another container version", func(d *pbattachment.BindE2EEAttachment) {
			d.ContainerVersion = pbattachment.AttachmentContainerVersion_ATTACHMENT_CONTAINER_VERSION_UNSPECIFIED
		}},
		{"another ciphertext length", func(d *pbattachment.BindE2EEAttachment) { d.CiphertextLength = 11 }},
		{"another chunk size", func(d *pbattachment.BindE2EEAttachment) { d.ChunkSize = 8 }},
		{"a derived object", func(d *pbattachment.BindE2EEAttachment) { d.DerivedFromObjectID = testObject2 }},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			srv, store, _ := newTestServer(t, newTestStorage(), 1000)
			object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
			descriptor := descriptorOf(object)
			one.mutate(descriptor)
			if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptor)); err == nil {
				t.Fatal("a descriptor that disagrees with the stored object must not be bound")
			}
			if len(referencesOf(t, store, testObject)) != 0 {
				t.Fatal("a refused binding must write nothing")
			}
		})
	}
}

func TestBindingIsRefusedForAnObjectWhoseUploadIsNotComplete(t *testing.T) {
	states := []e2eestore.AttachmentState{
		e2eestore.AttachmentStatePendingUpload,
		e2eestore.AttachmentStateUploading,
		e2eestore.AttachmentStateExpired,
		e2eestore.AttachmentStateDeletePending,
		e2eestore.AttachmentStateDeleted,
	}
	for _, state := range states {
		t.Run(stateName(state), func(t *testing.T) {
			srv, store, _ := newTestServer(t, newTestStorage(), 1000)
			object := seedBindableObject(t, store, testObject, testUser, state, 0)
			if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptorOf(object))); err == nil {
				t.Fatal("an object in this state must not be bound")
			}
			if len(referencesOf(t, store, testObject)) != 0 {
				t.Fatal("a refused binding must write nothing")
			}
		})
	}
}

func stateName(state e2eestore.AttachmentState) string {
	switch state {
	case e2eestore.AttachmentStatePendingUpload:
		return "pending upload"
	case e2eestore.AttachmentStateUploading:
		return "uploading"
	case e2eestore.AttachmentStateExpired:
		return "storage expired"
	case e2eestore.AttachmentStateDeletePending:
		return "delete pending"
	case e2eestore.AttachmentStateDeleted:
		return "deleted"
	default:
		return "other"
	}
}

func TestBindingIsRefusedForADuplicateObject(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	descriptor := descriptorOf(object)

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptor, descriptor)); err == nil {
		t.Fatal("the same object must not be bound twice in one request")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingIsRefusedBeyondTheAttachmentLimit(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	attachments := make([]*pbattachment.BindE2EEAttachment, 0, maxAttachmentsPerMessage+1)
	for i := 0; i <= maxAttachmentsPerMessage; i++ {
		// Two letters keep every reference unique and at least 32 characters
		// long, so the limit is the only reason this request can be refused.
		objectID := strings.Repeat("a", 30) + string(rune('a'+i/26)) + string(rune('a'+i%26))
		object := seedBindableObject(t, store, objectID, testUser, e2eestore.AttachmentStateUploaded, 0)
		attachments = append(attachments, descriptorOf(object))
	}
	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, attachments...)); err == nil {
		t.Fatal("a message beyond the attachment limit must not be bound")
	}
}

func TestANotificationConversationCarriesNoAttachment(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := singleBindRequest(testUser, testPeer, descriptorOf(object))
	req.ConversationID = conversationutil.GetSelfNotificationConversationID(testUser)

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a notification conversation must not carry an attachment")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingAGroupUsesTheMembershipTheServerReads(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	groups := &fakeGroups{members: map[string][]string{testGroup: {testUser, testPeer, testGroupOther}}}
	srv.config.Groups = groups
	srv.config.Authorizer = NewMembershipAuthorizer(groups, func() int64 { return 1000 })
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenGroupConversationID(testGroup),
		ClientMsgID:    testClientMsg,
		SendID:         testUser,
		GroupID:        testGroup,
		Attachments:    []*pbattachment.BindE2EEAttachment{descriptorOf(object)},
	}

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if groups.calls != 1 {
		t.Fatalf("the binding must read the membership exactly once, got %d", groups.calls)
	}
	if got := len(referencesOf(t, store, testObject)); got != 3 {
		t.Fatalf("every member must hold a reference, got %d", got)
	}
	if _, err := downloadFor(srv, testGroupOther, testObject); err != nil {
		t.Fatalf("a member must be able to download after the binding: %v", err)
	}
}

func TestBindingAGroupIsRefusedForASenderThatIsNotAMember(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.Groups = &fakeGroups{members: map[string][]string{testGroup: {testPeer}}}
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenGroupConversationID(testGroup),
		ClientMsgID:    testClientMsg,
		SendID:         testUser,
		GroupID:        testGroup,
		Attachments:    []*pbattachment.BindE2EEAttachment{descriptorOf(object)},
	}

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a sender that is not a member must not bind into the group")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingAGroupIsRefusedWhenTheConversationNamesAnotherGroup(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.Groups = &fakeGroups{members: map[string][]string{testGroup: {testUser}}}
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenGroupConversationID("another-group"),
		ClientMsgID:    testClientMsg,
		SendID:         testUser,
		GroupID:        testGroup,
		Attachments:    []*pbattachment.BindE2EEAttachment{descriptorOf(object)},
	}

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a conversation of another group must not be bound")
	}
}

func TestBindingIsRefusedWhenTheMembershipCannotBeRead(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	srv.config.Groups = &fakeGroups{err: errAbort("the group service is unreachable")}
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenGroupConversationID(testGroup),
		ClientMsgID:    testClientMsg,
		SendID:         testUser,
		GroupID:        testGroup,
		Attachments:    []*pbattachment.BindE2EEAttachment{descriptorOf(object)},
	}

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a membership that cannot be read must refuse the binding")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("a refused binding must write nothing")
	}
}

func TestBindingIsRefusedWithoutAMembershipOracle(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := &pbattachment.BindE2EEAttachmentsReq{
		ConversationID: conversationutil.GenGroupConversationID(testGroup),
		ClientMsgID:    testClientMsg,
		SendID:         testUser,
		GroupID:        testGroup,
		Attachments:    []*pbattachment.BindE2EEAttachment{descriptorOf(object)},
	}

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a deployment without a membership oracle must refuse a group binding")
	}
}

func TestNothingIsBoundWhenOneObjectOfTheRequestIsInvalid(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	good := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	bad := seedBindableObject(t, store, testObject2, testUser, e2eestore.AttachmentStateUploading, 0)

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptorOf(good), descriptorOf(bad))); err == nil {
		t.Fatal("a request that names one unbindable object must be refused")
	}
	if len(referencesOf(t, store, testObject)) != 0 {
		t.Fatal("the valid object must not be bound either: the request is refused as a whole")
	}
}

func TestBindingTheSameMessageTwiceCreatesNoSecondReference(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := singleBindRequest(testUser, testPeer, descriptorOf(object))

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err != nil {
		t.Fatalf("first binding: %v", err)
	}
	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err != nil {
		t.Fatalf("second binding: %v", err)
	}
	if got := len(referencesOf(t, store, testObject)); got != 2 {
		t.Fatalf("a retry must not create a second reference, got %d", got)
	}
}

func TestABindingRequestWithoutAClientMessageIdentifierIsRefused(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)
	req := singleBindRequest(testUser, testPeer, descriptorOf(object))
	req.ClientMsgID = ""

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), req); err == nil {
		t.Fatal("a request without a client message identifier must be refused")
	}
}

func TestABindingRequestWithoutAUserIsRefused(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 0)

	if _, err := srv.BindE2EEAttachments(context.Background(), singleBindRequest(testUser, testPeer, descriptorOf(object))); err == nil {
		t.Fatal("a request that carries no user must be refused")
	}
}

func TestABindingRequestWithoutAttachmentsBindsNothing(t *testing.T) {
	srv, _, _ := newTestServer(t, newTestStorage(), 1000)
	resp, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer))
	if err != nil {
		t.Fatalf("a message without an attachment must not fail: %v", err)
	}
	if len(resp.GetBound()) != 0 {
		t.Fatal("nothing must be reported as bound")
	}
}

func TestABindingReferenceNeverOutlivesTheServerStorageLifetime(t *testing.T) {
	srv, store, _ := newTestServer(t, newTestStorage(), 1000)
	object := seedBindableObject(t, store, testObject, testUser, e2eestore.AttachmentStateUploaded, 1000+60000)

	if _, err := srv.BindE2EEAttachments(ctxAs(testUser), singleBindRequest(testUser, testPeer, descriptorOf(object))); err != nil {
		t.Fatalf("bind: %v", err)
	}
	for _, ref := range referencesOf(t, store, testObject) {
		if ref.ExpiresAt != 1000+60000 {
			t.Fatalf("the reference must end with the storage lifetime, got %d", ref.ExpiresAt)
		}
	}
}
