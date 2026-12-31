package cron

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
)

// The cron server must not hold a client to the message service or to the
// third service. The refused cleanup tasks must not be one refactor away from
// running again, and a process that holds no client cannot perform the deletion
// it is refused.
func TestCronServerHoldsNoCleanupClients(t *testing.T) {
	rt := reflect.TypeOf(cronServer{})
	for _, name := range []string{"msgClient", "thirdClient", "conversationClient"} {
		if _, ok := rt.FieldByName(name); ok {
			t.Fatalf("the cron server must not hold a %s", name)
		}
	}
}

// The registrations that scheduled the unsafe tasks must be gone, not merely
// unused: a method that still exists can be wired back by a later change.
//
// The methods are unexported, and reflect only reports exported methods, so the
// package source is parsed instead. A reflection-based check would pass for any
// unexported method and would therefore never catch the regression it exists
// for.
func TestLegacyCleanupRegistrationsAreGone(t *testing.T) {
	wanted := map[string]bool{"registerDeleteMsg": true, "registerClearS3": true}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(info fs.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse the package source: %v", err)
	}
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 || !wanted[fn.Name.Name] {
					continue
				}
				recv := fn.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if id, ok := recv.(*ast.Ident); ok && id.Name == "cronServer" {
					t.Fatalf("the cron server must not have a %s method any more", fn.Name.Name)
				}
			}
		}
	}
}

// A cleanup task the deployment asked for must be refused and must raise its
// alarm on the configured schedule, so that a blocked task never looks like a
// healthy one.
func TestRequestedCleanupIsBlockedAndAlarmed(t *testing.T) {
	c := &cronServer{
		ctx:       context.Background(),
		config:    &Config{CronTask: config.CronTask{CronExecuteTime: "0 2 * * *", RetainChatRecords: 30}},
		cron:      cron.New(),
		startedAt: time.Now(),
	}
	task := c.deleteMsgTask()
	if !task.requested {
		t.Fatal("a configured retention must mark the task as requested")
	}
	if task.policyDays != 30 {
		t.Fatalf("policyDays = %d, want 30", task.policyDays)
	}
	if err := c.registerBlockedCleanup(task); err != nil {
		t.Fatalf("registering the alarm must not fail: %v", err)
	}
	if entries := c.cron.Entries(); len(entries) != 1 {
		t.Fatalf("the blocked task must raise its alarm on the configured schedule, got %d entries", len(entries))
	}
	report := c.reportBlockedCleanup(task)
	if report.task != blockedTaskDeleteMsg {
		t.Fatalf("report task = %q, want %q", report.task, blockedTaskDeleteMsg)
	}
	if !report.cutoff.Before(time.Now()) {
		t.Fatal("the cut-off must be in the past")
	}
	if report.blockedSeconds < 0 {
		t.Fatalf("blockedSeconds = %d, want a non-negative duration", report.blockedSeconds)
	}
}

// A task nobody asked for is not blocked: nothing is expected of it, so it must
// not schedule an alarm that would train operators to ignore alarms.
func TestUnrequestedCleanupIsNotScheduled(t *testing.T) {
	c := &cronServer{
		ctx:    context.Background(),
		config: &Config{CronTask: config.CronTask{CronExecuteTime: "0 2 * * *"}},
		cron:   cron.New(),
	}
	if err := c.registerBlockedCleanup(c.deleteMsgTask()); err != nil {
		t.Fatalf("an unrequested task must not fail: %v", err)
	}
	if err := c.registerBlockedCleanup(c.clearS3Task()); err != nil {
		t.Fatalf("an unrequested task must not fail: %v", err)
	}
	if entries := c.cron.Entries(); len(entries) != 0 {
		t.Fatalf("an unrequested task must not be scheduled, got %d entries", len(entries))
	}
}

// A requested task without a usable schedule must fail instead of being blocked
// silently: without a schedule nothing would ever raise the alarm.
func TestRequestedCleanupWithoutScheduleFails(t *testing.T) {
	c := &cronServer{
		ctx:    context.Background(),
		config: &Config{CronTask: config.CronTask{RetainChatRecords: 30}},
		cron:   cron.New(),
	}
	if err := c.registerBlockedCleanup(c.deleteMsgTask()); err == nil {
		t.Fatal("a blocked task without a schedule must fail instead of running silently")
	}
}

// The task bodies must stay callable and must perform no deletion: they raise
// the same alarm the scheduler raises.
func TestBlockedTaskBodiesOnlyRaiseTheAlarm(t *testing.T) {
	c := &cronServer{
		ctx: context.Background(),
		config: &Config{CronTask: config.CronTask{
			CronExecuteTime:   "0 2 * * *",
			RetainChatRecords: 30,
			FileExpireTime:    7,
			DeleteObjectType:  []string{"msg-picture"},
		}},
		cron:      cron.New(),
		startedAt: time.Now(),
	}
	c.deleteMsg()
	c.clearS3()
	if entries := c.cron.Entries(); len(entries) != 0 {
		t.Fatalf("calling a task body must not schedule anything, got %d entries", len(entries))
	}
}
