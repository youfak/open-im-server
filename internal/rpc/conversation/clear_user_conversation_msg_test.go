package conversation

import (
	"context"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/servererrs"
	pbconversation "github.com/openimsdk/protocol/conversation"
	"github.com/openimsdk/tools/errs"
)

// The deprecated entry must refuse every request with a no-permission error:
// an unauthorized clear can remove messages that are still inside their
// retention window. The server is built without any dependency, so an
// implementation that still cleared anything would panic instead of silently
// succeeding.
func TestClearUserConversationMsgRefusesEveryRequest(t *testing.T) {
	requests := map[string]*pbconversation.ClearUserConversationMsgReq{
		"ordinary":   {Timestamp: 1, Limit: 100},
		"zero":       {},
		"negative":   {Timestamp: -1, Limit: -1},
		"huge range": {Timestamp: 1 << 62, Limit: 1 << 30},
		"nil":        nil,
	}
	for name, req := range requests {
		t.Run(name, func(t *testing.T) {
			c := &conversationServer{}
			resp, err := c.ClearUserConversationMsg(context.Background(), req)
			if err == nil {
				t.Fatal("the deprecated entry must refuse instead of clearing conversations")
			}
			if resp != nil {
				t.Fatalf("a refused request must not return a response: %+v", resp)
			}
			codeErr, ok := errs.Unwrap(err).(errs.CodeError)
			if !ok {
				t.Fatalf("the refusal must carry a coded error, got %v", err)
			}
			if codeErr.Code() != servererrs.NoPermissionError {
				t.Fatalf("the refusal must report no permission, got code %d", codeErr.Code())
			}
		})
	}
}
