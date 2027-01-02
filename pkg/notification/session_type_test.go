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

package notification

import (
	"context"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

type recordingSendMsg struct {
	reqs []*msg.SendMsgReq
}

func (r *recordingSendMsg) send(_ context.Context, req *msg.SendMsgReq) (*msg.SendMsgResp, error) {
	r.reqs = append(r.reqs, req)
	return &msg.SendMsgResp{}, nil
}

// A notification conversation is reserved for the OA notification event, and
// its send path refuses every other event type. A server notification about a
// notification conversation must therefore travel as a single chat instead of
// being refused, whatever session type its caller inherited from the
// conversation or the message it is about.
func TestAServerNotificationNeverTravelsInANotificationConversation(t *testing.T) {
	cases := []struct {
		name string
		in   int32
		want int32
	}{
		{"a notification conversation", constant.NotificationChatType, constant.SingleChatType},
		{"a single chat", constant.SingleChatType, constant.SingleChatType},
		{"a group chat", constant.ReadGroupChatType, constant.ReadGroupChatType},
	}
	for _, c := range cases {
		rec := &recordingSendMsg{}
		s := NewNotificationSender(&config.Notification{}, WithLocalSendMsg(rec.send))
		s.send(context.Background(), "alice", "bob", constant.HasReadReceipt, c.in, &sdkws.MarkAsReadTips{})
		if len(rec.reqs) != 1 {
			t.Fatalf("%s: the notification must be sent once, got %d", c.name, len(rec.reqs))
		}
		got := rec.reqs[0].MsgData.SessionType
		if got != c.want {
			t.Fatalf("%s: session type = %d, want %d", c.name, got, c.want)
		}
	}
}

// The normalisation must not turn a group notification into a single chat
// one: a group notification still carries its group.
func TestAGroupNotificationKeepsItsGroup(t *testing.T) {
	rec := &recordingSendMsg{}
	s := NewNotificationSender(&config.Notification{}, WithLocalSendMsg(rec.send))
	s.send(context.Background(), "alice", "group-1", constant.GroupCreatedNotification, constant.ReadGroupChatType, &sdkws.MarkAsReadTips{})
	if len(rec.reqs) != 1 {
		t.Fatalf("the notification must be sent once, got %d", len(rec.reqs))
	}
	data := rec.reqs[0].MsgData
	if data.SessionType != constant.ReadGroupChatType || data.GroupID != "group-1" {
		t.Fatalf("session type = %d, group = %q, want a group notification", data.SessionType, data.GroupID)
	}
}
