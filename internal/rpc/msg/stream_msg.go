package msg

import (
	"context"
	"encoding/json"
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/apistruct"
	"github.com/openimsdk/open-im-server/v3/pkg/common/logsafe"
	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/cache"
	"github.com/openimsdk/open-im-server/v3/pkg/msgprocessor"
	"github.com/openimsdk/protocol/constant"
	"github.com/openimsdk/protocol/msg"
	"github.com/openimsdk/protocol/sdkws"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"github.com/openimsdk/tools/mcontext"
)

const (
	StreamTimeoutEnd            = time.Minute * 10
	StreamTimeoutEndMillisecond = int64(StreamTimeoutEnd / time.Millisecond)
)

func (m *msgServer) createStreamMsgHandler(ctx context.Context, msgData *sdkws.MsgData) error {
	var elem apistruct.StreamMsgElem
	if err := json.Unmarshal(msgData.Content, &elem); err != nil {
		return errs.ErrArgs.WrapMsg("stream msg content is invalid", "content", string(msgData.Content))
	}
	conversationID := msgprocessor.GetConversationIDByMsg(msgData)
	if _, err := m.StreamMsgDatabase.GetStreamMsg(ctx, conversationID, msgData.ClientMsgID); err != nil {
		if !errs.ErrRecordNotFound.Is(err) {
			return err
		}
	}
	streamMsg := &cache.StreamMsg{
		SendUserID:    msgData.SendID,
		RecvID:        msgData.RecvID,
		SessionType:   msgData.SessionType,
		UpdateTime:    time.Now().UnixMilli(),
		StreamType:    elem.Type,
		StreamContent: elem.Content,
	}
	switch msgData.SessionType {
	case constant.ReadGroupChatType, constant.WriteGroupChatType:
		streamMsg.RecvID = msgData.GroupID
	}
	return m.StreamMsgDatabase.CreateStreamMsg(ctx, msgprocessor.GetConversationIDByMsg(msgData), msgData.ClientMsgID, streamMsg)
}

// AppendStreamMsg appends packets to a stream message of a conversation the caller takes part in.
func (m *msgServer) AppendStreamMsg(ctx context.Context, req *msg.AppendStreamMsgReq) (*msg.AppendStreamMsgResp, error) {
	if _, err := m.ownedConversation(ctx, req.ConversationID, mcontext.GetOpUserID(ctx)); err != nil {
		return nil, err
	}
	end, err := m.StreamMsgDatabase.GetStreamMsgEnd(ctx, req.ConversationID, req.ClientMsgID)
	if err != nil {
		return nil, err
	}
	if end {
		return nil, errs.ErrNoPermission.WrapMsg("stream msg is end")
	}
	res, err := m.StreamMsgDatabase.AppendStreamMsg(ctx, req.ConversationID, req.ClientMsgID, int(req.StartIndex), req.Packets, req.End, req.End)
	if err != nil {
		return nil, err
	}
	tips := &sdkws.StreamMsgTips{
		ConversationID: req.ConversationID,
		ClientMsgID:    req.ClientMsgID,
		StartIndex:     req.StartIndex,
		Packets:        req.Packets,
		End:            req.End,
	}
	m.msgNotificationSender.StreamMsgNotification(ctx, res.SendUserID, res.RecvID, res.SessionType, tips)
	if req.End {
		m.modifyStreamMessage(ctx, req.ConversationID, req.ClientMsgID, res)
	}
	return &msg.AppendStreamMsgResp{}, nil
}

func (m *msgServer) modifyStreamMessage(ctx context.Context, conversationID string, clientMsgID string, res *cache.StreamMsg) {
	packets := make([]string, 0, len(res.Packets))
	for i := int64(0); ; i++ {
		data, ok := res.Packets[i]
		if !ok {
			break
		}
		packets = append(packets, data)
	}
	content, err := json.Marshal(&apistruct.StreamMsgElem{
		Type:     res.StreamType,
		Content:  res.StreamContent,
		Packets:  packets,
		End:      res.End,
		Deadline: res.UpdateTime,
	})
	if err != nil {
		log.ZError(ctx, "modifyStreamMessage json.Marshal", err, "conversationID", conversationID, "clientMsgID", clientMsgID)
		return
	}
	req := &msg.ModifyMessageReq{
		ConversationID: conversationID,
		NewContent:     string(content),
	}
	modifyMessage := func() error {
		ctx, cancel := context.WithTimeout(ctx, time.Second*10)
		defer cancel()
		if req.Seq == 0 {
			req.Seq, err = m.MsgDatabase.GetMessageSeq(ctx, conversationID, clientMsgID)
			if err != nil {
				return err
			}
		}
		if _, err := m.ModifyMessage(ctx, req); err != nil {
			return err
		}
		return nil
	}

	if err := modifyMessage(); err != nil {
		log.ZError(ctx, "sync modifyStreamMessage", err, logsafe.Join([]any{"conversationID", conversationID}, logsafe.BytesLenFields("contentBytes", content))...)
		ctx = context.WithoutCancel(ctx)
		go func() {
			for i := 1; i <= 10; i++ {
				if err := modifyMessage(); err == nil {
					log.ZDebug(ctx, "async modifyStreamMessage success", logsafe.Join([]any{"conversationID", conversationID, "count", i}, logsafe.BytesLenFields("contentBytes", content))...)
					return
				} else {
					log.ZError(ctx, "modifyStreamMessage", err, logsafe.Join([]any{"conversationID", conversationID, "count", i}, logsafe.BytesLenFields("contentBytes", content))...)
					time.Sleep(time.Second * time.Duration(i))
				}
			}
		}()
	}
}

// GetStreamMsg returns a stream message of a conversation the caller takes part in.
func (m *msgServer) GetStreamMsg(ctx context.Context, req *msg.GetStreamMsgReq) (*msg.GetStreamMsgResp, error) {
	opUserID := mcontext.GetOpUserID(ctx)
	if _, err := m.ownedConversation(ctx, req.ConversationID, opUserID); err != nil {
		return nil, err
	}
	value, err := m.StreamMsgDatabase.GetStreamMsg(ctx, req.ConversationID, req.ClientMsgID)
	if err == nil {
		// The stream cache keeps the original packets of the message, so the
		// source message must still be visible before any packet is returned.
		if _, err := m.visibleStreamSource(ctx, req.ConversationID, req.ClientMsgID, req.Seq, opUserID); err != nil {
			return nil, err
		}
		resp := msg.GetStreamMsgResp{
			UserID:  value.SendUserID,
			Packets: make([]string, 0, len(value.Packets)),
			End:     value.End,
		}
		for i := int64(0); ; i++ {
			data, ok := value.Packets[i]
			if !ok {
				break
			}
			resp.Packets = append(resp.Packets, data)
		}
		if resp.End {
			resp.DeadlineTime = value.UpdateTime
		} else {
			if now := time.Now().UnixMilli(); now-value.UpdateTime >= StreamTimeoutEndMillisecond {
				resp.DeadlineTime = now + StreamTimeoutEndMillisecond
				resp.End = true
			}
		}
		return &resp, nil
	} else if !errs.ErrRecordNotFound.Is(err) {
		return nil, err
	}
	if req.Seq <= 0 || errs.ErrRecordNotFound.Is(err) == false {
		return nil, err
	}
	msgData, err := m.visibleStreamSource(ctx, req.ConversationID, req.ClientMsgID, req.Seq, opUserID)
	if err != nil {
		return nil, err
	}
	var elem apistruct.StreamMsgElem
	if len(msgData.Content) > 0 {
		if err := json.Unmarshal(msgData.Content, &elem); err != nil {
			log.ZError(ctx, "stream msg unmarshal", err, logsafe.Join([]any{"conversationID", req.ConversationID, "seq", req.Seq}, logsafe.MsgDataFields(msgData))...)
		}
	}
	resp := &msg.GetStreamMsgResp{
		UserID:       msgData.SendID,
		Packets:      elem.Packets,
		End:          elem.End,
		DeadlineTime: elem.Deadline,
	}
	if !resp.End {
		resp.End = true
		resp.DeadlineTime = msgData.SendTime + StreamTimeoutEndMillisecond
	}
	return resp, nil
}

// visibleStreamSource returns the message a stream message belongs to, but
// only when userID may still see it.
//
// The stream cache keeps the original packets of a message, so once the
// source message has been revoked or deleted the cached packets must not be
// served any more (AGENTS.md section 39, ADR 0021 section 14.1). The source
// is read through the filtered read path, which rewrites a revoked message
// into a revocation notification, and every failure refuses the request
// instead of falling back to the cached content.
func (m *msgServer) visibleStreamSource(ctx context.Context, conversationID string, clientMsgID string, seq int64, userID string) (*sdkws.MsgData, error) {
	if seq <= 0 {
		resolved, err := m.MsgDatabase.GetMessageSeq(ctx, conversationID, clientMsgID)
		if err != nil {
			return nil, err
		}
		seq = resolved
	}
	if seq <= 0 {
		return nil, errs.ErrRecordNotFound.WrapMsg("stream message not found")
	}
	msgs, err := m.MsgDatabase.GetMessageBySeqs(ctx, conversationID, userID, []int64{seq})
	if err != nil {
		return nil, err
	}
	if len(msgs) == 0 || msgs[0] == nil {
		return nil, errs.ErrRecordNotFound.WrapMsg("stream message not found")
	}
	source := msgs[0]
	if source.ClientMsgID != clientMsgID {
		return nil, errs.ErrRecordNotFound.WrapMsg("stream message id not match")
	}
	// A revoked message is rewritten into a revocation notification, so it
	// never passes this check.
	if source.ContentType != constant.Stream {
		return nil, errs.ErrNoPermission.WrapMsg("stream message content type not match")
	}
	if source.Status == constant.MsgDeleted || source.Status == constant.MsgStatusHasDeleted {
		return nil, errs.ErrRecordNotFound.WrapMsg("stream message not found")
	}
	filtered, err := m.filterHidden(ctx, conversationID, userID, []*sdkws.MsgData{source})
	if err != nil {
		return nil, err
	}
	if len(filtered) == 0 || filtered[0] == nil {
		return nil, errs.ErrRecordNotFound.WrapMsg("stream message not found")
	}
	return filtered[0], nil
}
