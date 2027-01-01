package controller

import (
	"context"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/storage/model"
)

func encryptedInfo(seq int64, delList []string, revoke *model.RevokeModel) *model.MsgInfoModel {
	return &model.MsgInfoModel{
		Msg:     &model.MsgDataModel{Seq: seq, ClientMsgID: "client-1", E2EEEnvelope: []byte{0x08, 0x01}},
		DelList: delList,
		Revoke:  revoke,
	}
}

// A message the reading user deleted must not hand out its ciphertext either:
// the server blanks the body, and the envelope that carries the same body must
// go with it.
func TestDeletedMessageDropsTheEncryptedEnvelope(t *testing.T) {
	info := encryptedInfo(5, []string{"u1"}, nil)

	(&commonMsgDatabase{}).handlerDeleteAndRevoked(context.Background(), "u1", []*model.MsgInfoModel{info})

	if info.Msg.E2EEEnvelope != nil {
		t.Fatal("a deleted message still carries its encrypted envelope")
	}
}

// A revoked message is replaced by the revocation notification, so its
// envelope must not stay readable next to it.
func TestRevokedMessageDropsTheEncryptedEnvelope(t *testing.T) {
	info := encryptedInfo(6, nil, &model.RevokeModel{UserID: "u1", Time: 1700000000000})

	if _, err := applyRevoke(info); err != nil {
		t.Fatalf("the revocation could not be applied: %v", err)
	}

	if info.Msg.E2EEEnvelope != nil {
		t.Fatal("a revoked message still carries its encrypted envelope")
	}
}

// A message that is neither deleted nor revoked keeps its envelope.
func TestVisibleMessageKeepsTheEncryptedEnvelope(t *testing.T) {
	info := encryptedInfo(7, []string{"u2"}, nil)

	(&commonMsgDatabase{}).handlerDeleteAndRevoked(context.Background(), "u1", []*model.MsgInfoModel{info})

	if len(info.Msg.E2EEEnvelope) == 0 {
		t.Fatal("a visible message lost its encrypted envelope")
	}
}
