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

package msggateway

import (
	"context"
	"sync"
	"testing"

	"github.com/go-playground/validator/v10"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
)

// recordingMsgClient stands in for the message service and records every
// request the gateway handed over. The embedded interface is never called:
// only the one method this test exercises is implemented.
type recordingMsgClient struct {
	msg.MsgClient

	mu   sync.Mutex
	sent []*msg.SendMsgReq
}

func (c *recordingMsgClient) SendMsg(_ context.Context, req *msg.SendMsgReq, _ ...grpc.CallOption) (*msg.SendMsgResp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, req)
	return &msg.SendMsgResp{}, nil
}

func (c *recordingMsgClient) snapshot() []*msg.SendMsgReq {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*msg.SendMsgReq(nil), c.sent...)
}

// newSendMessageHandler builds the handler a long connection uses, wired to a
// message service that records what it was asked to deliver.
func newSendMessageHandler(t *testing.T) (*GrpcHandler, *recordingMsgClient) {
	t.Helper()
	recorder := &recordingMsgClient{}
	return &GrpcHandler{
		validate:  validator.New(),
		msgClient: &rpcli.MsgClient{MsgClient: recorder},
	}, recorder
}

// sendMessageReq builds the long connection request a client sends for one
// message of the given content type.
func sendMessageReq(t *testing.T, contentType int32) *Req {
	t.Helper()
	data, err := proto.Marshal(&sdkws.MsgData{
		SendID:      "user-a",
		RecvID:      "user-b",
		SessionType: constant.SingleChatType,
		MsgFrom:     constant.UserMsgType,
		ContentType: contentType,
		Content:     []byte(`{"detail":{}}`),
		ClientMsgID: "client-msg-id",
	})
	if err != nil {
		t.Fatalf("marshal message data: %v", err)
	}
	return &Req{
		ReqIdentifier: WSSendMsg,
		SendID:        "user-a",
		OperationID:   "operation-id",
		MsgIncr:       "msg-incr",
		Data:          data,
	}
}

// TestAClientCannotSendADeviceRevocationNotification pins that the long
// connection refuses a device revocation announcement that a client produced.
//
// The announcement is a trigger the server hands to the devices of an account,
// and it must never be something a client can hand to somebody else: every
// receiver answers it with a round of reconciliation, so a forged one is a way
// to make other accounts spend their resources on demand. The message service
// cannot tell a server notification from a client message, so the long
// connection, which is the only way a client reaches the message service, is
// where it is refused.
func TestAClientCannotSendADeviceRevocationNotification(t *testing.T) {
	handler, recorder := newSendMessageHandler(t)

	if _, err := handler.SendMessage(context.Background(), sendMessageReq(t, constant.DeviceRevocationNotification)); err == nil {
		t.Fatal("a device revocation announcement from a client must be refused")
	}
	if sent := recorder.snapshot(); len(sent) != 0 {
		t.Fatalf("a refused announcement must not reach the message service, got %d requests", len(sent))
	}
}

// TestAClientCannotSendADeviceRevocationNotificationToItself pins that the
// refusal does not depend on the receiver: an account may not forge the
// announcement to its own other connections either.
func TestAClientCannotSendADeviceRevocationNotificationToItself(t *testing.T) {
	handler, recorder := newSendMessageHandler(t)

	data, err := proto.Marshal(&sdkws.MsgData{
		SendID:      "user-a",
		RecvID:      "user-a",
		SessionType: constant.SingleChatType,
		MsgFrom:     constant.SysMsgType,
		ContentType: constant.DeviceRevocationNotification,
		ClientMsgID: "client-msg-id",
	})
	if err != nil {
		t.Fatalf("marshal message data: %v", err)
	}
	req := &Req{ReqIdentifier: WSSendMsg, SendID: "user-a", OperationID: "operation-id", MsgIncr: "msg-incr", Data: data}

	if _, err := handler.SendMessage(context.Background(), req); err == nil {
		t.Fatal("a device revocation announcement from a client must be refused even to itself")
	}
	if sent := recorder.snapshot(); len(sent) != 0 {
		t.Fatalf("a refused announcement must not reach the message service, got %d requests", len(sent))
	}
}

// TestAnOrdinaryMessageStillReachesTheMessageService pins that the refusal is
// narrow: an ordinary message of a client is still handed over unchanged.
func TestAnOrdinaryMessageStillReachesTheMessageService(t *testing.T) {
	handler, recorder := newSendMessageHandler(t)

	if _, err := handler.SendMessage(context.Background(), sendMessageReq(t, constant.Text)); err != nil {
		t.Fatalf("an ordinary message must still be sent: %v", err)
	}
	sent := recorder.snapshot()
	if len(sent) != 1 {
		t.Fatalf("requests = %d, want 1", len(sent))
	}
	if got := sent[0].MsgData.ContentType; got != constant.Text {
		t.Fatalf("content type = %d, want %d", got, constant.Text)
	}
	if got := sent[0].MsgData.RecvID; got != "user-b" {
		t.Fatalf("receiver = %q, want user-b", got)
	}
}

// TestEveryOtherNotificationOfAClientIsUnaffected pins that this refusal did
// not turn into a blanket ban: the other content types a client may already
// send through the long connection are still handed over, so no existing
// behaviour changes with it.
func TestEveryOtherNotificationOfAClientIsUnaffected(t *testing.T) {
	handler, recorder := newSendMessageHandler(t)

	for _, contentType := range []int32{constant.OANotification, constant.HasReadReceipt, constant.Custom} {
		if _, err := handler.SendMessage(context.Background(), sendMessageReq(t, contentType)); err != nil {
			t.Fatalf("content type %d must still be handed over: %v", contentType, err)
		}
	}
	if sent := recorder.snapshot(); len(sent) != 3 {
		t.Fatalf("requests = %d, want 3", len(sent))
	}
}
