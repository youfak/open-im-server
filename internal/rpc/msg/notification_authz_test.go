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
	"os"
	"regexp"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	"github.com/openimsdk/protocol/constant"
	pbmsg "github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/mcontext"
)

// A notification conversation is the one session type whose delivery skips
// the ordinary send authorization, so it carries its own gate: the subject
// must be the sender, the event type must be one the server carries, the
// sender account must be allowed to notify and the target must be one user.

type fakeSenderReader struct {
	info      *sdkws.UserInfo
	err       error
	calls     int
	requested string
}

func (f *fakeSenderReader) GetUserInfo(_ context.Context, userID string) (*sdkws.UserInfo, error) {
	f.calls++
	f.requested = userID
	if f.err != nil {
		return nil, f.err
	}
	return f.info, nil
}

func senderReaderWithLevel(level int32) *fakeSenderReader {
	return &fakeSenderReader{info: &sdkws.UserInfo{UserID: "notify", AppMangerLevel: level}}
}

func notificationData() *sdkws.MsgData {
	return &sdkws.MsgData{
		SendID:      "notify",
		RecvID:      "bob",
		SessionType: constant.NotificationChatType,
		ContentType: constant.OANotification,
		Content:     []byte(`{"head":{"text":"hello"}}`),
	}
}

func subjectContext(userID string) context.Context {
	return mcontext.WithOpUserIDContext(context.Background(), userID)
}

// An authenticated account may only notify in its own name. An administrator
// is not an exception: the subject of the request is the account the long
// connection authenticated, never a name the payload carries.
func TestNotificationSendRequiresTheAuthenticatedSubjectToBeTheSender(t *testing.T) {
	cases := []struct {
		name   string
		opUser string
		sendID string
	}{
		{"another account", "alice", "notify"},
		{"an administrator naming a notification account", "imAdmin", "notify"},
		{"no authenticated subject", "", "notify"},
		{"no sender", "notify", ""},
		{"no subject and no sender", "", ""},
	}
	for _, c := range cases {
		data := notificationData()
		data.SendID = c.sendID
		reader := senderReaderWithLevel(3)
		err := authorizeNotificationSend(subjectContext(c.opUser), data, reader)
		if !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("%s: err = %v, want ErrNoPermission", c.name, err)
		}
		if reader.calls != 0 {
			t.Fatalf("%s: a refused subject must not reach an account lookup, got %d calls", c.name, reader.calls)
		}
	}
}

// The notification conversation carries one event type. Every other content
// type, including the business notification and the server's own notification
// range, is refused here: those travel in an ordinary conversation.
func TestNotificationSendAcceptsOnlyTheNotificationEventType(t *testing.T) {
	allowed := []int32{constant.OANotification}
	for _, ct := range allowed {
		data := notificationData()
		data.ContentType = ct
		if err := authorizeNotificationSend(subjectContext("notify"), data, senderReaderWithLevel(3)); err != nil {
			t.Fatalf("content type %d must be carried: %v", ct, err)
		}
	}
	refused := []int32{
		0,
		constant.Text,
		constant.Custom,
		constant.NotificationBegin,
		constant.FriendApplicationNotification,
		constant.GroupCreatedNotification,
		constant.BusinessNotification,
		constant.NotificationEnd,
	}
	for _, ct := range refused {
		data := notificationData()
		data.ContentType = ct
		err := authorizeNotificationSend(subjectContext("notify"), data, senderReaderWithLevel(3))
		if !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("content type %d: err = %v, want ErrNoPermission", ct, err)
		}
	}
}

// The permission comes from the account the server reads, never from the
// request. An ordinary account, whatever it claims, may not notify.
func TestNotificationSendRequiresAnAccountThatMayNotify(t *testing.T) {
	cases := []struct {
		name  string
		level int32
		want  bool
	}{
		{"ordinary account", 0, false},
		{"one level below the notification right", 1, false},
		{"app administrator", 2, true},
		{"notification administrator", 3, true},
	}
	for _, c := range cases {
		err := authorizeNotificationSend(subjectContext("notify"), notificationData(), senderReaderWithLevel(c.level))
		if c.want && err != nil {
			t.Fatalf("%s: level %d must be allowed: %v", c.name, c.level, err)
		}
		if !c.want && !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("%s: level %d err = %v, want ErrNoPermission", c.name, c.level, err)
		}
	}
}

// A sender the server cannot read is refused. Guessing a level would let an
// unreadable account notify.
func TestNotificationSendFailsClosedWhenTheSenderCannotBeRead(t *testing.T) {
	data := notificationData()
	ctx := subjectContext("notify")

	if err := authorizeNotificationSend(ctx, data, nil); !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("no account source: err = %v, want ErrNoPermission", err)
	}
	failing := &fakeSenderReader{err: errors.New("user service unreachable")}
	if err := authorizeNotificationSend(ctx, data, failing); !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("unreadable account: err = %v, want ErrNoPermission", err)
	}
	empty := &fakeSenderReader{}
	if err := authorizeNotificationSend(ctx, data, empty); !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("empty account: err = %v, want ErrNoPermission", err)
	}
}

// A notification addresses exactly one user. A group target would reach every
// member through a path that never checks membership.
func TestNotificationSendAddressesOneUserOnly(t *testing.T) {
	cases := []struct {
		name    string
		recvID  string
		groupID string
	}{
		{"no receiver", "", ""},
		{"a group target", "bob", "group-1"},
		{"a group target only", "", "group-1"},
	}
	for _, c := range cases {
		data := notificationData()
		data.RecvID = c.recvID
		data.GroupID = c.groupID
		err := authorizeNotificationSend(subjectContext("notify"), data, senderReaderWithLevel(3))
		if !servererrs.ErrNoPermission.Is(err) {
			t.Fatalf("%s: err = %v, want ErrNoPermission", c.name, err)
		}
	}
}

func TestNotificationSendRefusesAMissingMessage(t *testing.T) {
	if err := authorizeNotificationSend(subjectContext("notify"), nil, senderReaderWithLevel(3)); !servererrs.ErrArgs.Is(err) {
		t.Fatalf("err = %v, want ErrArgs", err)
	}
}

func TestNotificationSendIsAllowedForATrustedAccount(t *testing.T) {
	reader := senderReaderWithLevel(2)
	if err := authorizeNotificationSend(subjectContext("notify"), notificationData(), reader); err != nil {
		t.Fatalf("a trusted account addressing one user must be allowed: %v", err)
	}
	if reader.calls != 1 || reader.requested != "notify" {
		t.Fatalf("the sender account must be read once by its own id, got %d calls for %q", reader.calls, reader.requested)
	}
}

// The gate runs before the queue: the server under test has no message
// database at all, so reaching the queue would panic. An ordinary account
// must be refused without any delivery.
func TestSendMsgNotificationRefusesBeforeTheQueue(t *testing.T) {
	m := &msgServer{}
	data := notificationData()
	data.SendID = "alice"
	var before *sdkws.MsgData

	_, err := m.sendMsgNotification(subjectContext("alice"), &pbmsg.SendMsgReq{MsgData: data}, &before)
	if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("err = %v, want ErrNoPermission", err)
	}
}

// An impersonating administrator must be refused before the queue as well.
func TestSendMsgNotificationRefusesAnImpersonatingAdministratorBeforeTheQueue(t *testing.T) {
	m := &msgServer{}
	var before *sdkws.MsgData

	_, err := m.sendMsgNotification(subjectContext("imAdmin"), &pbmsg.SendMsgReq{MsgData: notificationData()}, &before)
	if !servererrs.ErrNoPermission.Is(err) {
		t.Fatalf("err = %v, want ErrNoPermission", err)
	}
}

// The gate reads identifiers and account levels only. It must never touch the
// body of a notification, so no log line it writes can carry one.
func TestNotificationGateNeverTouchesAMessageBody(t *testing.T) {
	src, err := os.ReadFile("notification_authz.go")
	if err != nil {
		t.Fatalf("the gate must live in notification_authz.go: %v", err)
	}
	text := string(src)
	bodyField := regexp.MustCompile(`\.Content\b`)
	logged := regexp.MustCompile(`log\.[A-Za-z]+\([^\n]*\bdata\b`)
	if bodyField.MatchString(text) {
		t.Fatal("the notification gate must not read a message body")
	}
	if logged.MatchString(text) {
		t.Fatal("the notification gate must not log a whole message")
	}
}
