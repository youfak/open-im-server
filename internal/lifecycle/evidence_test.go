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

package lifecycle

import (
	"reflect"
	"strings"
	"testing"
)

// completeEvidenceRecord returns a record of the complete record layer that
// satisfies every requirement of the DEC-61 eight groups.
func completeEvidenceRecord() EvidenceRecord {
	return EvidenceRecord{
		SchemaVersion: EvidenceSchemaVersion,
		RecordType:    EvidenceRecordTypeCompleteLayer,
		RecordID:      "rec-1",
		Identity: EvidenceIdentity{
			TenantID:    "tenant-1",
			ActorType:   ActorIMAdmin,
			ActorUserID: "admin-1",
			Basis: EvidenceAuthzBasis{
				Allowed:    true,
				Reason:     AuthzOK,
				Permission: PermissionMessageRevoke,
			},
		},
		Operation: EvidenceOperation{
			Action:        ActionAdminRevoke,
			DeleteReason:  ReasonRevoked,
			PolicyVersion: "policy-1",
			Approval: EvidenceApproval{
				State:             EvidenceApprovalRecorded,
				ApproverID:        "approver-1",
				PermissionBasis:   "im.message.revoke",
				ApplicableScope:   "revoke a message sent by another account",
				ApprovedAtMs:      KnownTime(1700000000000),
				Source:            "static-grants",
				PolicyVersion:     "policy-1",
				ValidityCondition: "until revoked",
				RevocationHistory: "none",
			},
		},
		Correlation: EvidenceCorrelation{
			OperationID:        "op-1",
			TaskID:             "task-1",
			BatchID:            "batch-1",
			RequestFingerprint: "fp-1",
			AuditTraceID:       "trace-1",
		},
		Target: EvidenceTarget{
			Scope:          ScopeForEveryone,
			ConversationID: "c1",
			TargetSeqs:     []int64{1, 2, 3},
			TargetCount:    KnownCount(3),
			Freeze: EvidenceFreeze{
				Recorded:   true,
				ThroughSeq: 3,
				CutoffAtMs: KnownTime(1700000000000),
			},
		},
		Effect: EvidenceEffect{
			TombstoneWritten:  KnownCount(3),
			PhysicallyDeleted: KnownCount(3),
			Skipped:           KnownCount(0),
			Failed:            KnownCount(0),
		},
		Progress: EvidenceProgress{
			Checkpoint: EvidenceCheckpoint{
				Recorded:            true,
				LastCompletedCursor: "c1:doc-1",
				BatchState:          EvidenceBatchStateCompleted,
			},
			ExecutionOutcome: EvidenceExecutionExecuted,
			RecoveryState:    EvidenceRecoveryNone,
			ErrorClass:       EvidenceErrorClassNone,
			RetryCount:       KnownCount(0),
			Disposition:      EvidenceDispositionTerminal,
		},
		Timeline: EvidenceTimeline{
			RequestedAtMs:          KnownTime(1700000000000),
			AuthorizedAtMs:         KnownTime(1700000000001),
			TombstoneEffectiveAtMs: KnownTime(1700000000002),
			ExecutedAtMs:           KnownTime(1700000000003),
			CompletedAtMs:          KnownTime(1700000000004),
			TerminalConfirmedAtMs:  KnownTime(1700000000005),
		},
		Instance: EvidenceInstance{
			InstanceID:    "instance-1",
			ServerVersion: "v3.5",
		},
	}
}

func gapFields(gaps []EvidenceGap) []string {
	out := make([]string, 0, len(gaps))
	for _, g := range gaps {
		out = append(out, g.Field)
	}
	return out
}

func hasGap(gaps []EvidenceGap, field string) bool {
	for _, g := range gaps {
		if g.Field == field {
			return true
		}
	}
	return false
}

func groupOf(gaps []EvidenceGap, field string) (EvidenceGroup, bool) {
	for _, g := range gaps {
		if g.Field == field {
			return g.Group, true
		}
	}
	return EvidenceGroupUnrecorded, false
}

// A record that satisfies the eight groups reports no gap at all.
func TestCompleteRecordHasNoGap(t *testing.T) {
	rec := completeEvidenceRecord()
	if gaps := rec.Gaps(); len(gaps) != 0 {
		t.Fatalf("a complete record must report no gap, got %v", gapFields(gaps))
	}
	if !rec.Complete() {
		t.Fatal("Complete must be true when Gaps is empty")
	}
}

// The zero record must report a gap in every one of the eight groups, so an
// empty record can never be mistaken for evidence.
func TestZeroRecordReportsAGapInEveryGroup(t *testing.T) {
	var rec EvidenceRecord
	gaps := rec.Gaps()
	if rec.Complete() {
		t.Fatal("the zero record must not be complete")
	}
	seen := map[EvidenceGroup]bool{}
	for _, g := range gaps {
		seen[g.Group] = true
	}
	for _, want := range []EvidenceGroup{
		EvidenceGroupIdentity,
		EvidenceGroupOperation,
		EvidenceGroupCorrelation,
		EvidenceGroupTarget,
		EvidenceGroupEffect,
		EvidenceGroupProgress,
		EvidenceGroupTimeline,
		EvidenceGroupInstance,
	} {
		if !seen[want] {
			t.Fatalf("the zero record must report a gap in group %s, got %v", want, gapFields(gaps))
		}
	}
}

// Every gap is reported: a second blocker must never be hidden behind the
// first one.
func TestEveryGapIsReportedNotHiddenBehindTheFirst(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Effect.TombstoneWritten = EvidenceCount{}
	rec.Instance.InstanceID = ""
	gaps := rec.Gaps()
	if !hasGap(gaps, "effect.tombstoneWritten") {
		t.Fatalf("missing effect gap, got %v", gapFields(gaps))
	}
	if !hasGap(gaps, "instance.instanceID") {
		t.Fatalf("missing instance gap, got %v", gapFields(gaps))
	}
}

// The converters cannot distinguish an unset approved enum from a measured
// zero value, because both approved enums use a meaningful zero value. This
// test records that limitation instead of hiding it: a caller must only pass a
// value it actually observed.
func TestOutcomeConvertersCannotDistinguishAnUnsetZeroValue(t *testing.T) {
	if got := EvidenceExecutionOutcomeOf(BusinessNotExecuted); got != EvidenceExecutionNotExecuted {
		t.Fatalf("the zero business outcome converts to %v", got)
	}
	if got := EvidenceRecoveryStateOf(ExecutionStateNone); got != EvidenceRecoveryNone {
		t.Fatalf("the zero recovery state converts to %v", got)
	}
}

// A count can never be negative.
func TestNegativeCountIsAGap(t *testing.T) {
	cases := map[string]func(*EvidenceRecord){
		"effect.tombstoneWritten":  func(r *EvidenceRecord) { r.Effect.TombstoneWritten = KnownCount(-1) },
		"effect.physicallyDeleted": func(r *EvidenceRecord) { r.Effect.PhysicallyDeleted = KnownCount(-1) },
		"effect.skipped":           func(r *EvidenceRecord) { r.Effect.Skipped = KnownCount(-1) },
		"effect.failed":            func(r *EvidenceRecord) { r.Effect.Failed = KnownCount(-1) },
		"progress.retryCount":      func(r *EvidenceRecord) { r.Progress.RetryCount = KnownCount(-1) },
	}
	for field, mutate := range cases {
		t.Run(field, func(t *testing.T) {
			rec := completeEvidenceRecord()
			mutate(&rec)
			if !hasGap(rec.Gaps(), field) {
				t.Fatalf("%s must reject a negative count, got %v", field, gapFields(rec.Gaps()))
			}
		})
	}
}

// An action the execution gate requires an audit trace identifier for must
// carry one in the evidence record too, or the record cannot be correlated
// with its logs and storage writes.
func TestAdministrativeActionRequiresAnAuditTraceID(t *testing.T) {
	for _, action := range []Action{ActionAdminPhysicalDelete, ActionAdminRevoke} {
		rec := completeEvidenceRecord()
		rec.Operation.Action = action
		rec.Correlation.AuditTraceID = ""
		if !hasGap(rec.Gaps(), "correlation.auditTraceID") {
			t.Fatalf("action %v must require an audit trace identifier", action)
		}
		rec.Correlation.AuditTraceID = "trace-1"
		if hasGap(rec.Gaps(), "correlation.auditTraceID") {
			t.Fatalf("action %v with a trace identifier must not report a gap", action)
		}
	}
	rec := completeEvidenceRecord()
	rec.Operation.Action = ActionDeleteForEveryone
	rec.Correlation.AuditTraceID = ""
	if hasGap(rec.Gaps(), "correlation.auditTraceID") {
		t.Fatal("an action that requires no audit trace identifier must not report a gap")
	}
}

// An unknown count is not zero. A record that never measured a count must
// report a gap, while a measured zero must not.
func TestUnknownCountIsNotZero(t *testing.T) {
	var unknown EvidenceCount
	if unknown.Known() {
		t.Fatal("the zero EvidenceCount must not be known")
	}
	if _, ok := unknown.Value(); ok {
		t.Fatal("the zero EvidenceCount must not report a value")
	}
	zero := KnownCount(0)
	if !zero.Known() {
		t.Fatal("KnownCount(0) must be known")
	}
	v, ok := zero.Value()
	if !ok || v != 0 {
		t.Fatalf("KnownCount(0) must report 0, got %d ok=%v", v, ok)
	}

	rec := completeEvidenceRecord()
	rec.Effect.PhysicallyDeleted = EvidenceCount{}
	if !hasGap(rec.Gaps(), "effect.physicallyDeleted") {
		t.Fatal("an unmeasured count must be a gap")
	}
	rec.Effect.PhysicallyDeleted = KnownCount(0)
	if hasGap(rec.Gaps(), "effect.physicallyDeleted") {
		t.Fatal("a measured zero must not be a gap")
	}
}

// An unknown time is not the zero time either.
func TestUnknownTimeIsNotZero(t *testing.T) {
	var unknown EvidenceTime
	if unknown.Known() {
		t.Fatal("the zero EvidenceTime must not be known")
	}
	if _, ok := unknown.Ms(); ok {
		t.Fatal("the zero EvidenceTime must not report a value")
	}
	at := KnownTime(1700000000000)
	ms, ok := at.Ms()
	if !ok || ms != 1700000000000 {
		t.Fatalf("KnownTime must report its value, got %d ok=%v", ms, ok)
	}
}

// The authorization decision time must never stand in for the tombstone, the
// execution, the completion or the terminal confirmation time.
func TestAuthorizationTimeIsNotAnyOtherTime(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Timeline = EvidenceTimeline{AuthorizedAtMs: KnownTime(1700000000001)}
	gaps := rec.Gaps()
	for _, field := range []string{
		"timeline.requestedAtMs",
		"timeline.tombstoneEffectiveAtMs",
		"timeline.executedAtMs",
		"timeline.completedAtMs",
		"timeline.terminalConfirmedAtMs",
	} {
		if !hasGap(gaps, field) {
			t.Fatalf("%s must be its own recorded fact, got %v", field, gapFields(gaps))
		}
	}
	if hasGap(gaps, "timeline.authorizedAtMs") {
		t.Fatal("a recorded authorization time must not be a gap")
	}
}

// The schema version, the record layer and the unique record identifier are
// the public fields of the record itself.
func TestRecordHeaderFieldsAreRequired(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.SchemaVersion = 0
	rec.RecordType = EvidenceRecordTypeUnrecorded
	rec.RecordID = ""
	gaps := rec.Gaps()
	for _, field := range []string{"schemaVersion", "recordType", "recordID"} {
		if !hasGap(gaps, field) {
			t.Fatalf("%s must be required, got %v", field, gapFields(gaps))
		}
	}
}

// The actor identity must match the actor class: a system or GC executor
// principal has no account, and a user or administrator actor must name one.
func TestActorIdentityMustMatchActorClass(t *testing.T) {
	cases := []struct {
		name     string
		actor    ActorType
		userID   string
		wantGaps bool
	}{
		{"system without account", ActorSystem, "", false},
		{"system with account", ActorSystem, "u1", true},
		{"gc executor without account", ActorGCExecutor, "", false},
		{"gc executor with account", ActorGCExecutor, "u1", true},
		{"user with account", ActorUser, "u1", false},
		{"user without account", ActorUser, "", true},
		{"administrator with account", ActorIMAdmin, "admin-1", false},
		{"administrator without account", ActorIMAdmin, "", true},
		{"unknown actor", ActorUnknown, "u1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := completeEvidenceRecord()
			rec.Identity.ActorType = tc.actor
			rec.Identity.ActorUserID = tc.userID
			got := hasGap(rec.Gaps(), "identity.actorUserID") || hasGap(rec.Gaps(), "identity.actorType")
			if got != tc.wantGaps {
				t.Fatalf("actor=%v userID=%q: want gap=%v, gaps=%v", tc.actor, tc.userID, tc.wantGaps, gapFields(rec.Gaps()))
			}
		})
	}
}

// The authorization basis must not contradict itself: an allowed decision
// carries AuthzOK and a refused decision does not.
func TestAuthorizationBasisMustNotContradictItself(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Identity.Basis.Allowed = true
	rec.Identity.Basis.Reason = AuthzNotSender
	if !hasGap(rec.Gaps(), "identity.basis.reason") {
		t.Fatal("an allowed decision with a refusal reason must be a gap")
	}
	rec.Identity.Basis.Allowed = false
	rec.Identity.Basis.Reason = AuthzOK
	if !hasGap(rec.Gaps(), "identity.basis.reason") {
		t.Fatal("a refused decision with AuthzOK must be a gap")
	}
	rec.Identity.Basis.Allowed = false
	rec.Identity.Basis.Reason = AuthzNotSender
	if hasGap(rec.Gaps(), "identity.basis.reason") {
		t.Fatal("a consistent refused decision must not be a gap")
	}
}

// An unknown deletion reason cannot describe why a message was removed.
func TestUnknownDeleteReasonIsAGap(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Operation.DeleteReason = ReasonUnspecified
	if !hasGap(rec.Gaps(), "operation.deleteReason") {
		t.Fatal("an unspecified deletion reason must be a gap")
	}
	rec.Operation.DeleteReason = Reason(99)
	if !hasGap(rec.Gaps(), "operation.deleteReason") {
		t.Fatal("an unknown deletion reason must be a gap")
	}
	rec.Operation.DeleteReason = ReasonExpired
	if hasGap(rec.Gaps(), "operation.deleteReason") {
		t.Fatal("a known deletion reason must not be a gap")
	}
}

// An action that requires a fine-grained permission must carry a recorded
// approval snapshot; "not applicable" is not an acceptable answer for it.
func TestPermissionedActionRequiresARecordedApproval(t *testing.T) {
	for _, action := range []Action{ActionAdminPhysicalDelete, ActionAdminRevoke} {
		rec := completeEvidenceRecord()
		rec.Operation.Action = action
		rec.Operation.Approval.State = EvidenceApprovalNotApplicable
		if !hasGap(rec.Gaps(), "operation.approval.state") {
			t.Fatalf("action %v: a permissioned action must not report an inapplicable approval", action)
		}
		rec.Operation.Approval.State = EvidenceApprovalUnrecorded
		if !hasGap(rec.Gaps(), "operation.approval.state") {
			t.Fatalf("action %v: an unrecorded approval must be a gap", action)
		}
	}
}

// An action that requires no fine-grained permission must still say so
// explicitly: an unrecorded approval is never read as "not applicable".
func TestUnpermissionedActionMustSayApprovalIsNotApplicable(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Operation.Action = ActionDeleteForEveryone
	rec.Operation.Approval.State = EvidenceApprovalUnrecorded
	if !hasGap(rec.Gaps(), "operation.approval.state") {
		t.Fatal("an unrecorded approval must be a gap for every action")
	}
	rec.Operation.Approval.State = EvidenceApprovalNotApplicable
	if hasGap(rec.Gaps(), "operation.approval.state") {
		t.Fatal("an explicit inapplicable approval must not be a gap")
	}
}

// A recorded approval snapshot must carry every field the maintainer approved
// as the minimum verifiable approval evidence.
func TestRecordedApprovalRequiresEveryApprovedField(t *testing.T) {
	mutations := map[string]func(*EvidenceApproval){
		"operation.approval.approverID":        func(a *EvidenceApproval) { a.ApproverID = "" },
		"operation.approval.permissionBasis":   func(a *EvidenceApproval) { a.PermissionBasis = "" },
		"operation.approval.applicableScope":   func(a *EvidenceApproval) { a.ApplicableScope = "" },
		"operation.approval.approvedAtMs":      func(a *EvidenceApproval) { a.ApprovedAtMs = EvidenceTime{} },
		"operation.approval.source":            func(a *EvidenceApproval) { a.Source = "" },
		"operation.approval.policyVersion":     func(a *EvidenceApproval) { a.PolicyVersion = "" },
		"operation.approval.validityCondition": func(a *EvidenceApproval) { a.ValidityCondition = "" },
		"operation.approval.revocationHistory": func(a *EvidenceApproval) { a.RevocationHistory = "" },
	}
	for field, mutate := range mutations {
		t.Run(field, func(t *testing.T) {
			rec := completeEvidenceRecord()
			mutate(&rec.Operation.Approval)
			if !hasGap(rec.Gaps(), field) {
				t.Fatalf("%s must be required in a recorded approval, got %v", field, gapFields(rec.Gaps()))
			}
		})
	}
}

// The target range must be exactly one of an enumerated sequence list and a
// range, and the recorded target count must match it.
func TestTargetRangeMustBeUnambiguousAndCounted(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Target.TargetRange = &EvidenceTargetRange{From: 1, Through: 3}
	if !hasGap(rec.Gaps(), "target.targetRange") {
		t.Fatal("carrying both a sequence list and a range must be a gap")
	}

	rec = completeEvidenceRecord()
	rec.Target.TargetSeqs = nil
	if !hasGap(rec.Gaps(), "target.targetSeqs") {
		t.Fatal("an empty target range must be a gap")
	}

	rec = completeEvidenceRecord()
	rec.Target.TargetCount = KnownCount(2)
	if !hasGap(rec.Gaps(), "target.targetCount") {
		t.Fatal("a target count that contradicts the frozen range must be a gap")
	}

	rec = completeEvidenceRecord()
	rec.Target.TargetSeqs = nil
	rec.Target.TargetRange = &EvidenceTargetRange{From: 5, Through: 9}
	rec.Target.TargetCount = KnownCount(5)
	if gaps := rec.Gaps(); hasGap(gaps, "target.targetSeqs") || hasGap(gaps, "target.targetRange") || hasGap(gaps, "target.targetCount") {
		t.Fatalf("a consistent range target must not be a gap, got %v", gapFields(gaps))
	}
}

// The freeze cutoff must be recorded; an unfrozen target set is not evidence
// of a bounded operation.
func TestFreezeCutoffMustBeRecorded(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Target.Freeze = EvidenceFreeze{}
	if !hasGap(rec.Gaps(), "target.freeze") {
		t.Fatal("an unrecorded freeze cutoff must be a gap")
	}
}

// A recorded freeze must name an actual cutoff condition. A flag alone is not a
// freeze cutoff, so it must never satisfy group four.
func TestRecordedFreezeMustNameACutoff(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Target.Freeze = EvidenceFreeze{Recorded: true}
	if !hasGap(rec.Gaps(), "target.freeze") {
		t.Fatal("a recorded freeze without a cutoff condition must be a gap")
	}
	rec.Target.Freeze = EvidenceFreeze{Recorded: true, ThroughSeq: 3}
	if hasGap(rec.Gaps(), "target.freeze") {
		t.Fatal("a recorded freeze with a sequence bound must not be a gap")
	}
	rec.Target.Freeze = EvidenceFreeze{Recorded: true, CutoffAtMs: KnownTime(1700000000000)}
	if hasGap(rec.Gaps(), "target.freeze") {
		t.Fatal("a recorded freeze with a cutoff time must not be a gap")
	}
}

// The execution outcome, the recovery state, the error class, the retry count
// and the checkpoint must each be recorded explicitly.
func TestProgressFactsMustBeRecordedExplicitly(t *testing.T) {
	cases := []struct {
		field  string
		mutate func(*EvidenceRecord)
	}{
		{"progress.checkpoint", func(r *EvidenceRecord) { r.Progress.Checkpoint = EvidenceCheckpoint{} }},
		{"progress.executionOutcome", func(r *EvidenceRecord) { r.Progress.ExecutionOutcome = EvidenceExecutionUnrecorded }},
		{"progress.recoveryState", func(r *EvidenceRecord) { r.Progress.RecoveryState = EvidenceRecoveryUnrecorded }},
		{"progress.errorClass", func(r *EvidenceRecord) { r.Progress.ErrorClass = EvidenceErrorClassUnrecorded }},
		{"progress.retryCount", func(r *EvidenceRecord) { r.Progress.RetryCount = EvidenceCount{} }},
		{"progress.disposition", func(r *EvidenceRecord) { r.Progress.Disposition = EvidenceDispositionUnrecorded }},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			rec := completeEvidenceRecord()
			tc.mutate(&rec)
			if !hasGap(rec.Gaps(), tc.field) {
				t.Fatalf("%s must be required, got %v", tc.field, gapFields(rec.Gaps()))
			}
		})
	}
}

// An explicitly recorded "no error" is a fact; the unrecorded zero value is
// not, and must never be read as a clean run.
func TestNoErrorMustBeRecordedExplicitly(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Progress.ErrorClass = EvidenceErrorClassUnrecorded
	if !hasGap(rec.Gaps(), "progress.errorClass") {
		t.Fatal("an unrecorded error class must be a gap")
	}
	rec.Progress.ErrorClass = EvidenceErrorClassNone
	if hasGap(rec.Gaps(), "progress.errorClass") {
		t.Fatal("an explicit no-error class must not be a gap")
	}
}

// The converters must preserve every approved value.
func TestOutcomeConvertersPreserveEveryValue(t *testing.T) {
	outcomes := map[BusinessExecutionOutcome]EvidenceExecutionOutcome{
		BusinessNotExecuted:      EvidenceExecutionNotExecuted,
		BusinessExecuted:         EvidenceExecutionExecuted,
		BusinessExecutionUnknown: EvidenceExecutionUnknown,
		BusinessExecutionPartial: EvidenceExecutionPartial,
	}
	for in, want := range outcomes {
		if got := EvidenceExecutionOutcomeOf(in); got != want {
			t.Fatalf("BusinessExecutionOutcome %v must convert to %v, got %v", in, want, got)
		}
	}
	states := map[ExecutionState]EvidenceRecoveryState{
		ExecutionStateNone:                        EvidenceRecoveryNone,
		ExecutionStateBlockedAuditUnavailable:     EvidenceRecoveryBlockedAuditUnavailable,
		ExecutionStatePausedAuditFailure:          EvidenceRecoveryPausedAuditFailure,
		ExecutionStateDeletionAuditUnknownOutcome: EvidenceRecoveryDeletionAuditUnknownOutcome,
		ExecutionStateReconciling:                 EvidenceRecoveryReconciling,
	}
	for in, want := range states {
		if got := EvidenceRecoveryStateOf(in); got != want {
			t.Fatalf("ExecutionState %v must convert to %v, got %v", in, want, got)
		}
	}
}

// A record that is not confirmed terminal must never be eligible for cleanup.
func TestNonTerminalRecordIsNotCleanupEligible(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*EvidenceRecord)
	}{
		{"unrecorded disposition", func(r *EvidenceRecord) { r.Progress.Disposition = EvidenceDispositionUnrecorded }},
		{"pending", func(r *EvidenceRecord) { r.Progress.Disposition = EvidenceDispositionPending }},
		{"recovering", func(r *EvidenceRecord) { r.Progress.Disposition = EvidenceDispositionRecovering }},
		{"held", func(r *EvidenceRecord) { r.Progress.Disposition = EvidenceDispositionHeld }},
		{"terminal without confirmation time", func(r *EvidenceRecord) { r.Timeline.TerminalConfirmedAtMs = EvidenceTime{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := completeEvidenceRecord()
			tc.mutate(&rec)
			if !rec.BlocksCleanup() {
				t.Fatalf("%s must block cleanup", tc.name)
			}
		})
	}
	rec := completeEvidenceRecord()
	if rec.BlocksCleanup() {
		t.Fatal("a terminal record with a confirmation time must not block cleanup")
	}
}

// An incomplete record is not verifiable, so it must never be eligible for
// cleanup even when its disposition says terminal.
func TestIncompleteRecordIsNotCleanupEligible(t *testing.T) {
	rec := completeEvidenceRecord()
	rec.Effect.Failed = EvidenceCount{}
	if !rec.BlocksCleanup() {
		t.Fatal("an incomplete record must block cleanup even when its disposition is terminal")
	}
}

// A record built from an authorization decision record must never turn an
// absent fact into a recorded one.
func TestConversionFromAuditRecordNeverInventsAFact(t *testing.T) {
	audit := AuditRecord{
		Action:         ActionAdminPhysicalDelete,
		DeleteReason:   ReasonUserDeleted,
		Scope:          ScopeForEveryone,
		OperationID:    "op-1",
		Actor:          ActorIMAdmin,
		ActorUserID:    "admin-1",
		Allowed:        true,
		AuthzReason:    AuthzOK,
		ConversationID: "c1",
		TargetSeqs:     []int64{1, 2},
		AdminGrant: Grant{
			Permission:    PermissionMessageRevoke,
			GranteeUserID: "admin-1",
			GrantedBy:     "approver-1",
			Basis:         "im.message.revoke",
			GrantedAtMs:   1700000000000,
			Source:        "static-grants",
		},
		AuditTraceID: "trace-1",
		AtMs:         1700000000001,
	}
	rec := EvidenceFromAuditRecord(audit)

	if rec.SchemaVersion != EvidenceSchemaVersion {
		t.Fatal("the converted record must carry the schema version of this model")
	}
	if rec.RecordType != EvidenceRecordTypeCompleteLayer {
		t.Fatal("the converted record must declare the complete record layer")
	}
	if rec.Complete() {
		t.Fatal("an authorization decision record is not a complete evidence record")
	}
	// Facts the authorization decision really carries.
	if rec.Correlation.OperationID != "op-1" {
		t.Fatal("the operation identifier must be carried over")
	}
	if rec.Timeline.AuthorizedAtMs.Known() != true {
		t.Fatal("the authorization decision time must be carried over")
	}
	if len(rec.Target.TargetSeqs) != 2 {
		t.Fatal("the target sequences must be carried over")
	}
	if rec.Correlation.AuditTraceID != "trace-1" {
		t.Fatal("the audit trace identifier must be carried over")
	}
	// Facts it does not carry must stay unrecorded.
	for _, field := range []string{
		"recordID",
		"identity.tenantID",
		"operation.policyVersion",
		"operation.approval.state",
		"correlation.taskID",
		"correlation.batchID",
		"correlation.requestFingerprint",
		"target.targetCount",
		"target.freeze",
		"effect.tombstoneWritten",
		"effect.physicallyDeleted",
		"effect.skipped",
		"effect.failed",
		"progress.checkpoint",
		"progress.executionOutcome",
		"progress.recoveryState",
		"progress.errorClass",
		"progress.retryCount",
		"progress.disposition",
		"timeline.requestedAtMs",
		"timeline.tombstoneEffectiveAtMs",
		"timeline.executedAtMs",
		"timeline.completedAtMs",
		"timeline.terminalConfirmedAtMs",
		"instance.instanceID",
		"instance.serverVersion",
	} {
		if !hasGap(rec.Gaps(), field) {
			t.Fatalf("%s must stay unrecorded after conversion, got %v", field, gapFields(rec.Gaps()))
		}
	}
}

// DEC-81 B9 ruled that a static permission configuration cannot alone serve
// as complete historical approval evidence, and DEC-74 forbids claiming that
// GrantedAtMs is the approval time. The conversion must therefore leave every
// approval field unrecorded.
func TestConversionFillsNoApprovalField(t *testing.T) {
	audit := AuditRecord{
		Action:       ActionAdminRevoke,
		DeleteReason: ReasonRevoked,
		OperationID:  "op-1",
		Actor:        ActorIMAdmin,
		ActorUserID:  "admin-1",
		Allowed:      true,
		AuthzReason:  AuthzOK,
		AdminGrant: Grant{
			Permission:    PermissionMessageRevoke,
			GranteeUserID: "admin-1",
			GrantedBy:     "approver-1",
			Basis:         "im.message.revoke",
			GrantedAtMs:   1700000000000,
			Source:        "static-grants",
		},
	}
	rec := EvidenceFromAuditRecord(audit)
	a := rec.Operation.Approval
	if a.State != EvidenceApprovalUnrecorded ||
		a.ApproverID != "" || a.PermissionBasis != "" || a.ApplicableScope != "" ||
		a.ApprovedAtMs.Known() || a.Source != "" || a.PolicyVersion != "" ||
		a.ValidityCondition != "" || a.RevocationHistory != "" {
		t.Fatalf("the conversion must leave every approval field unrecorded, got %+v", a)
	}
}

// The gaps must be deterministic and grouped, so two runs over the same record
// produce the same report.
func TestGapsAreDeterministic(t *testing.T) {
	var rec EvidenceRecord
	first := gapFields(rec.Gaps())
	second := gapFields(rec.Gaps())
	if len(first) != len(second) {
		t.Fatalf("gap count must be stable, got %d and %d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("gap order must be stable, got %v and %v", first, second)
		}
	}
	last := EvidenceGroupUnrecorded
	for _, g := range rec.Gaps() {
		if g.Group < last {
			t.Fatalf("gaps must be ordered by group, got %v", gapFields(rec.Gaps()))
		}
		last = g.Group
	}
}

// Every gap names the group it belongs to, so a report can be read against the
// eight groups.
func TestEveryGapNamesItsGroup(t *testing.T) {
	var rec EvidenceRecord
	for _, g := range rec.Gaps() {
		if g.Group == EvidenceGroupUnrecorded {
			t.Fatalf("gap %q must name a group", g.Field)
		}
		if g.Group.String() == "" || g.Group.String() == "unrecorded" {
			t.Fatalf("group of gap %q must have a stable name, got %q", g.Field, g.Group.String())
		}
	}
	if _, ok := groupOf(rec.Gaps(), "identity.tenantID"); !ok {
		t.Fatal("the tenant gap must exist in the zero record")
	}
}

// An evidence record must never carry a message body, a full ciphertext, a raw
// token, a user private key or an attachment secret (DEC-61 prohibition).
//
// The model has no content field at all. Its free-text fields are identifier
// and classification fields, and a caller must never write content into them;
// the model cannot enforce that at the value level, so this guard covers the
// field design and the type shape only.
func TestEvidenceRecordCarriesNoForbiddenContent(t *testing.T) {
	forbidden := []string{
		"content", "body", "text", "plaintext", "cipher", "token",
		"attachment", "objectid", "key", "secret", "seed", "private",
		"filename", "mime", "hash", "payload", "raw", "blob",
	}
	// Discover every struct type reachable from the record, so a newly added
	// nested type cannot slip past the guard.
	types := reachableStructTypes(reflect.TypeOf(EvidenceRecord{}))
	types = append(types, reflect.TypeOf(EvidenceGap{}))
	for _, typ := range types {
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			for _, banned := range forbidden {
				if strings.Contains(name, banned) {
					t.Fatalf("%s field %q carries %q; an evidence record must never carry content or a secret", typ.Name(), f.Name, banned)
				}
			}
			switch f.Type.Kind() {
			case reflect.Map, reflect.Interface, reflect.Chan, reflect.Func:
				t.Fatalf("%s field %q has kind %v; an evidence record must carry identifiers and classifications only", typ.Name(), f.Name, f.Type.Kind())
			case reflect.Pointer:
				if f.Type.Elem().Kind() != reflect.Struct {
					t.Fatalf("%s field %q is a pointer to %v; an evidence record must carry identifiers and classifications only", typ.Name(), f.Name, f.Type.Elem().Kind())
				}
			case reflect.Slice:
				// Only a sequence list of int64 is allowed. Any other slice
				// could carry content and needs an explicit guard update.
				if f.Type.Elem().Kind() != reflect.Int64 {
					t.Fatalf("%s field %q is a slice of %v; only a sequence list of int64 is allowed", typ.Name(), f.Name, f.Type.Elem().Kind())
				}
			}
		}
	}
}

// reachableStructTypes returns every struct type reachable from t, following
// struct fields, pointers to structs and slices of structs. It keeps the
// forbidden-content guard from silently missing a newly added nested type.
func reachableStructTypes(t reflect.Type) []reflect.Type {
	seen := map[reflect.Type]bool{}
	var out []reflect.Type
	var walk func(reflect.Type)
	walk = func(cur reflect.Type) {
		switch cur.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(cur.Elem())
			return
		case reflect.Struct:
		default:
			return
		}
		if seen[cur] {
			return
		}
		seen[cur] = true
		out = append(out, cur)
		for i := 0; i < cur.NumField(); i++ {
			walk(cur.Field(i).Type)
		}
	}
	walk(t)
	return out
}
