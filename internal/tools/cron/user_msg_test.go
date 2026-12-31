package cron

import (
	"context"
	"reflect"
	"testing"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/robfig/cron/v3"
)

// The cron server must not hold a conversation client at all. The entry the
// legacy task called is refused, so keeping the capability would only leave a
// way to clear conversations without authorization (KI-117).
func TestCronServerHoldsNoConversationClient(t *testing.T) {
	if _, ok := reflect.TypeOf(cronServer{}).FieldByName("conversationClient"); ok {
		t.Fatal("the cron server must not hold a conversation client")
	}
}

// The legacy task must not be scheduled any more. The configuration carries a
// valid schedule on purpose: an implementation that registered the task again
// would produce an entry, instead of failing on an empty specification and
// passing for the wrong reason.
func TestRegisterClearUserMsgSchedulesNothing(t *testing.T) {
	c := &cronServer{
		ctx:    context.Background(),
		config: &Config{CronTask: config.CronTask{CronExecuteTime: "0 2 * * *"}},
		cron:   cron.New(),
	}
	if err := c.registerClearUserMsg(); err != nil {
		t.Fatalf("registering the disabled task must not fail: %v", err)
	}
	if entries := c.cron.Entries(); len(entries) != 0 {
		t.Fatalf("the disabled legacy task must not be scheduled, got %d entries", len(entries))
	}
}
