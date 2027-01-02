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
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/notification"
	"github.com/openimsdk/protocol/constant"
	pbconversation "github.com/openimsdk/protocol/conversation"
	pbdevice "github.com/openimsdk/protocol/device"
)

// fakePeerLister answers with the accounts it was given.
type fakePeerLister struct {
	peers []string
	err   error
	calls int
}

func (f *fakePeerLister) SingleChatPeers(context.Context, string) ([]string, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return append([]string(nil), f.peers...), nil
}

// peerTrigger is one notification the notifier handed to the message service.
type peerTrigger struct {
	sendID      string
	recvID      string
	contentType int32
	body        proto.Message
}

// fakePeerTriggerSender records the notifications it was asked to deliver.
type fakePeerTriggerSender struct {
	mu   sync.Mutex
	sent []peerTrigger
}

func (f *fakePeerTriggerSender) Notification(_ context.Context, sendID, recvID string, contentType int32, m proto.Message, _ ...notification.NotificationOptions) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, peerTrigger{sendID: sendID, recvID: recvID, contentType: contentType, body: m})
}

func (f *fakePeerTriggerSender) snapshot() []peerTrigger {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]peerTrigger(nil), f.sent...)
}

// TestAPeerDirectoryChangeReachesEverySingleChatPeer pins that the accounts an
// account talks to are told that its directory changed, from that account and
// to them.
func TestAPeerDirectoryChangeReachesEverySingleChatPeer(t *testing.T) {
	sender := &fakePeerTriggerSender{}
	notifier := newNotificationPeerDirectoryNotifier(sender, &fakePeerLister{peers: []string{"bob", "carol"}})

	if err := notifier.NotifyPeerDirectoryChange(context.Background(), "alice"); err != nil {
		t.Fatalf("NotifyPeerDirectoryChange: %v", err)
	}

	sent := sender.snapshot()
	if len(sent) != 2 {
		t.Fatalf("triggers = %d, want one per peer: %+v", len(sent), sent)
	}
	for i, want := range []string{"bob", "carol"} {
		if sent[i].sendID != "alice" {
			t.Fatalf("the trigger must come from the account whose directory changed, got %q", sent[i].sendID)
		}
		if sent[i].recvID != want {
			t.Fatalf("trigger %d goes to %q, want %q", i, sent[i].recvID, want)
		}
		if sent[i].contentType != constant.DeviceRevocationNotification {
			t.Fatalf("content type = %d, want the device revocation trigger", sent[i].contentType)
		}
	}
}

// TestTheTriggerToAPeerCarriesNoBody pins that a peer learns nothing from the
// notification itself: which device was revoked and by whom stays between the
// account and the server, and the peer has to read the authoritative
// directory.
func TestTheTriggerToAPeerCarriesNoBody(t *testing.T) {
	sender := &fakePeerTriggerSender{}
	notifier := newNotificationPeerDirectoryNotifier(sender, &fakePeerLister{peers: []string{"bob"}})

	if err := notifier.NotifyPeerDirectoryChange(context.Background(), "alice"); err != nil {
		t.Fatalf("NotifyPeerDirectoryChange: %v", err)
	}
	sent := sender.snapshot()
	if len(sent) != 1 {
		t.Fatalf("triggers = %d, want exactly one", len(sent))
	}
	notice, ok := sent[0].body.(*pbdevice.DeviceRevocationNotice)
	if !ok {
		t.Fatalf("body = %T, want an empty device revocation notice", sent[0].body)
	}
	if notice.GetRevokedDeviceID() != "" || notice.GetRevokedByDeviceID() != "" ||
		notice.GetUserID() != "" || notice.GetReason() != "" || notice.GetDirectoryVersion() != 0 {
		t.Fatalf("the trigger to a peer must carry nothing, got %+v", notice)
	}
}

// TestAFailingPeerListIsReported pins that the accounts that could not be
// listed are reported instead of being answered as "nobody to tell".
func TestAFailingPeerListIsReported(t *testing.T) {
	sender := &fakePeerTriggerSender{}
	notifier := newNotificationPeerDirectoryNotifier(sender, &fakePeerLister{err: errors.New("the conversation service is unavailable")})

	if err := notifier.NotifyPeerDirectoryChange(context.Background(), "alice"); err == nil {
		t.Fatal("a peer list that cannot be read must be reported")
	}
	if len(sender.snapshot()) != 0 {
		t.Fatal("nothing may be sent when the peers are unknown")
	}
}

// TestAnUnwiredPeerNotifierIsReported pins that a notifier without a sender or
// without a lister reports the gap instead of silently telling nobody.
func TestAnUnwiredPeerNotifierIsReported(t *testing.T) {
	if err := newNotificationPeerDirectoryNotifier(nil, &fakePeerLister{}).NotifyPeerDirectoryChange(context.Background(), "alice"); err == nil {
		t.Fatal("a notifier without a sender must be reported")
	}
	if err := newNotificationPeerDirectoryNotifier(&fakePeerTriggerSender{}, nil).NotifyPeerDirectoryChange(context.Background(), "alice"); err == nil {
		t.Fatal("a notifier without a lister must be reported")
	}
}

// fakeAllConversationsClient answers with the conversations it was given.
type fakeAllConversationsClient struct {
	resp  *pbconversation.GetAllConversationsResp
	err   error
	calls int
	last  *pbconversation.GetAllConversationsReq
}

func (f *fakeAllConversationsClient) GetAllConversations(_ context.Context, in *pbconversation.GetAllConversationsReq, _ ...grpc.CallOption) (*pbconversation.GetAllConversationsResp, error) {
	f.calls++
	f.last = in
	if f.err != nil {
		return nil, f.err
	}
	return f.resp, nil
}

// TestOnlyTheSingleChatPeersAreListed pins which accounts the trigger goes to:
// the peers of the single chats of the account, once each, and never the
// account itself, never a group and never an account the record does not name.
func TestOnlyTheSingleChatPeersAreListed(t *testing.T) {
	client := &fakeAllConversationsClient{resp: &pbconversation.GetAllConversationsResp{
		Conversations: []*pbconversation.Conversation{
			{ConversationID: "si_alice_bob", ConversationType: constant.SingleChatType, UserID: "bob"},
			{ConversationID: "si_alice_carol", ConversationType: constant.SingleChatType, UserID: "carol"},
			{ConversationID: "si_alice_bob_again", ConversationType: constant.SingleChatType, UserID: "bob"},
			{ConversationID: "si_alice_alice", ConversationType: constant.SingleChatType, UserID: "alice"},
			{ConversationID: "si_alice_nobody", ConversationType: constant.SingleChatType},
			{ConversationID: "g_group", ConversationType: constant.ReadGroupChatType, GroupID: "group-1"},
			nil,
		},
	}}
	lister := conversationPeerLister{client: client}

	peers, err := lister.SingleChatPeers(context.Background(), "alice")
	if err != nil {
		t.Fatalf("SingleChatPeers: %v", err)
	}
	if len(peers) != 2 || peers[0] != "bob" || peers[1] != "carol" {
		t.Fatalf("peers = %v, want [bob carol]", peers)
	}
	if client.last.GetOwnerUserID() != "alice" {
		t.Fatalf("the lister must ask for the account itself, got %q", client.last.GetOwnerUserID())
	}
}

// TestAnEmptyAccountIsNeverListed pins that the lister refuses to guess whose
// peers it is asked for.
func TestAnEmptyAccountIsNeverListed(t *testing.T) {
	client := &fakeAllConversationsClient{}
	lister := conversationPeerLister{client: client}

	if _, err := lister.SingleChatPeers(context.Background(), ""); err == nil {
		t.Fatal("an empty account must be refused")
	}
	if client.calls != 0 {
		t.Fatal("an empty account must not reach the conversation service")
	}
}

// TestAFailingConversationServiceIsReported pins that a conversation service
// that cannot answer is an error and never an empty peer list: an empty answer
// would look like "this account talks to nobody".
func TestAFailingConversationServiceIsReported(t *testing.T) {
	lister := conversationPeerLister{client: &fakeAllConversationsClient{err: errors.New("unavailable")}}

	if _, err := lister.SingleChatPeers(context.Background(), "alice"); err == nil {
		t.Fatal("a conversation service that cannot answer must be reported")
	}
}

// recordingPeerNotifier records the triggers the device service handed over.
type recordingPeerNotifier struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (r *recordingPeerNotifier) NotifyPeerDirectoryChange(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, userID)
	return r.err
}

func (r *recordingPeerNotifier) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// TestARevocationTellsThePeersOfTheAccount pins that an applied revocation
// hands one trigger to the peers of the account, once, and only when
// something actually changed.
func TestARevocationTellsThePeersOfTheAccount(t *testing.T) {
	env := newTestEnv(t)
	withNotifier(t, env)
	peers := &recordingPeerNotifier{}
	env.server.peerNotify = peers
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 1 || calls[0] != owner.userID {
		t.Fatalf("peer triggers = %v, want exactly one for %q", calls, owner.userID)
	}

	if _, err := env.revoke(t, owner, second.deviceID, "signed out", false, "op-offline"); err != nil {
		t.Fatalf("second revocation call: %v", err)
	}
	if calls := peers.snapshot(); len(calls) != 1 {
		t.Fatalf("an operation that changed nothing must tell no peer, got %v", calls)
	}
}

// TestAFailingPeerTriggerNeverFailsAnAppliedRevocation pins that a trigger
// that cannot be handed to the peers is recorded and never undoes a
// revocation that already took effect.
func TestAFailingPeerTriggerNeverFailsAnAppliedRevocation(t *testing.T) {
	env := newTestEnv(t)
	withNotifier(t, env)
	peers := &recordingPeerNotifier{err: errors.New("the message service is unavailable")}
	env.server.peerNotify = peers
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("a peer trigger that cannot be delivered must not fail the revocation: %v", err)
	}
	// The trigger must have been attempted: a test that only pins that the
	// revocation survives would still pass when no trigger is handed over at
	// all.
	if calls := peers.snapshot(); len(calls) != 1 || calls[0] != owner.userID {
		t.Fatalf("peer triggers = %v, want exactly one attempt for %q", calls, owner.userID)
	}
	device, err := env.store.GetDevice(context.Background(), owner.userID, second.deviceID)
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if device.TrustState != e2eestore.TrustStateRevoked {
		t.Fatalf("state = %v, want terminal REVOKED", device.TrustState)
	}
}

// TestARevocationWithoutAPeerNotifierStillApplies pins that a deployment that
// wired no peer notifier still revokes: the peers learn of the change from
// the per-message directory read.
func TestARevocationWithoutAPeerNotifierStillApplies(t *testing.T) {
	env := newTestEnv(t)
	withNotifier(t, env)
	owner, second := twoTrustedDevices(t, env)

	if _, err := env.revoke(t, owner, second.deviceID, "lost", true, "op-revoke"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
}
