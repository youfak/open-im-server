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
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/openimsdk/open-im-server/v3/pkg/notification"
	"github.com/openimsdk/protocol/constant"
	pbconversation "github.com/openimsdk/protocol/conversation"
	pbdevice "github.com/openimsdk/protocol/device"
)

// PeerDirectoryNotifier tells the accounts that talk to one account that its
// device directory changed, so that their devices can look at the directory
// themselves instead of waiting for the next message.
//
// Like the trigger to the devices of the account itself, it is a trigger and
// carries no authority: the body is empty and the account the change is about
// is the sender of the notification, so the account a device observes is
// derived from the envelope and never from a claim in the body. A peer that
// receives it reads the authoritative directory and compares it with the last
// view it recorded; nothing is removed because this notification said so.
//
// Only single chats are covered. A group is woken transitively: the devices of
// the account reconcile their groups and commit the membership change, which
// every other member applies.
//
// An error means the trigger could not be handed over. It must be recorded and
// must never undo or fail a revocation that already took effect.
type PeerDirectoryNotifier interface {
	NotifyPeerDirectoryChange(ctx context.Context, userID string) error
}

// PeerLister returns the accounts one account has a single chat with.
type PeerLister interface {
	SingleChatPeers(ctx context.Context, userID string) ([]string, error)
}

// peerTriggerSender hands one notification to the message service.
// *notification.NotificationSender satisfies it.
type peerTriggerSender interface {
	Notification(ctx context.Context, sendID, recvID string, contentType int32, m proto.Message, opts ...notification.NotificationOptions)
}

// allConversationsClient is what the lister needs from the conversation
// service. *rpcli.ConversationClient satisfies it.
type allConversationsClient interface {
	GetAllConversations(ctx context.Context, in *pbconversation.GetAllConversationsReq, opts ...grpc.CallOption) (*pbconversation.GetAllConversationsResp, error)
}

// conversationPeerLister reads the conversations of one account from the
// conversation service.
//
// The conversation service authorizes the read against the authenticated
// caller, and the account whose peers are listed is always the account of the
// caller that asked for the revocation, so this reads nothing but the account
// of that caller.
type conversationPeerLister struct {
	client allConversationsClient
}

// SingleChatPeers returns the accounts userID has a single chat with, once
// each and in the order the conversation service answered.
//
// A conversation of another kind, a conversation that names no peer and the
// account itself are all left out: the trigger goes to accounts that talk to
// this one, and never to an account the record does not name.
func (l conversationPeerLister) SingleChatPeers(ctx context.Context, userID string) ([]string, error) {
	if userID == "" {
		return nil, fmt.Errorf("e2ee: the account whose peers are listed is required")
	}
	if l.client == nil {
		return nil, fmt.Errorf("e2ee: no conversation service is wired")
	}
	resp, err := l.client.GetAllConversations(ctx, &pbconversation.GetAllConversationsReq{OwnerUserID: userID})
	if err != nil {
		// An unreadable conversation list is an error and never an empty one: an
		// empty answer would look like an account that talks to nobody.
		return nil, err
	}
	seen := make(map[string]struct{})
	peers := make([]string, 0, 16)
	for _, conv := range resp.GetConversations() {
		if conv == nil {
			continue
		}
		if conv.GetConversationType() != constant.SingleChatType {
			continue
		}
		peer := conv.GetUserID()
		if peer == "" || peer == userID {
			continue
		}
		if _, already := seen[peer]; already {
			continue
		}
		seen[peer] = struct{}{}
		peers = append(peers, peer)
	}
	return peers, nil
}

// notificationPeerDirectoryNotifier hands one trigger to every account that
// has a single chat with the account whose directory changed.
type notificationPeerDirectoryNotifier struct {
	sender peerTriggerSender
	peers  PeerLister
}

// newNotificationPeerDirectoryNotifier builds the notifier that goes through
// the message service.
func newNotificationPeerDirectoryNotifier(sender peerTriggerSender, peers PeerLister) PeerDirectoryNotifier {
	return notificationPeerDirectoryNotifier{sender: sender, peers: peers}
}

func (n notificationPeerDirectoryNotifier) NotifyPeerDirectoryChange(ctx context.Context, userID string) error {
	if n.sender == nil || n.peers == nil {
		return fmt.Errorf("e2ee: the peer directory notifier is not wired")
	}
	peers, err := n.peers.SingleChatPeers(ctx, userID)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		// The body is empty on purpose: a peer must learn nothing from the
		// notification itself, and the account it is about is the sender.
		n.sender.Notification(ctx, userID, peer, constant.DeviceRevocationNotification, &pbdevice.DeviceRevocationNotice{})
	}
	return nil
}
