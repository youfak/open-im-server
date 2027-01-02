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

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/notification"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/protocol/constant"
	pbdevice "github.com/openimsdk/protocol/device"
	"github.com/openimsdk/protocol/msg"
)

// RevocationNotifier tells the devices of an account that its device directory
// changed, so they can ask for a round of reconciliation instead of waiting
// for the periodic one.
//
// The notification is a trigger and carries no authority. A device that
// receives it must re-read the authoritative directory and verify the
// revocation evidence itself; removing a device because a notification said so
// is forbidden. The notice therefore travels as ordinary notification content
// that the server itself produced, and a device that never receives it is not
// left unprotected: the reconnect trigger and the periodic round still run.
//
// It is called only after the evidence of the operation was written, so a
// trigger never announces a revocation that did not happen. An error means the
// trigger could not be handed over; it must be recorded and must never undo or
// fail a revocation that already took effect.
type RevocationNotifier interface {
	NotifyDeviceRevocation(ctx context.Context, userID string, notices []*pbdevice.DeviceRevocationNotice) error
}

// notificationRevocationNotifier hands the trigger to the message service as
// an ordinary notification of the account to itself.
//
// It goes through the existing notification sender, so the trigger inherits the
// delivery rules every other notification has: it is pushed to every
// connection of the account, it is persisted, and a device that was away pulls
// it when it reconnects. The sender hands the message to its own queue and
// records a delivery failure in its own log; a caller of this type therefore
// learns only that the trigger was accepted for delivery, never that a device
// received it.
type notificationRevocationNotifier struct {
	sender *notification.NotificationSender
}

// newNotificationSender builds the sender that hands a notification of this
// module to the message service.
//
// Only the device revocation content type is ever sent through it, and the
// configuration of that content type is hard-coded in the sender like the
// configuration of the other message notifications, so no deployment
// notification configuration is read here.
func newNotificationSender(client *rpcli.MsgClient) *notification.NotificationSender {
	return notification.NewNotificationSender(
		&config.Notification{},
		notification.WithRpcClient(func(ctx context.Context, req *msg.SendMsgReq) (*msg.SendMsgResp, error) {
			return client.SendMsg(ctx, req)
		}),
	)
}

// newNotificationRevocationNotifier builds the notifier that goes through the
// message service.
func newNotificationRevocationNotifier(sender *notification.NotificationSender) RevocationNotifier {
	return notificationRevocationNotifier{sender: sender}
}

func (n notificationRevocationNotifier) NotifyDeviceRevocation(ctx context.Context, userID string, notices []*pbdevice.DeviceRevocationNotice) error {
	if len(notices) == 0 {
		return nil
	}
	for _, notice := range notices {
		// The account is both the sender and the receiver, exactly like the
		// notification of a deletion of its own messages. A gateway
		// connection carries no device identifier, so the trigger cannot be
		// addressed to one device: every connection of the account gets it,
		// including the one of the revoked device. That device is being
		// kicked, and a notice it cannot verify must not make it act anyway.
		n.sender.Notification(ctx, userID, userID, constant.DeviceRevocationNotification, notice)
	}
	return nil
}
