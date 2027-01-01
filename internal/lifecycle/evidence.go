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

// This file defines the evidence model of the complete record layer.
//
// The maintainer decision of 2027-01-01 (DEC-81 B7) approved the audit
// structure and ruled that the DEC-61 eight groups are the minimum requirement
// of the complete audit record, that the four summary groups are a layered
// supplement, and that the complete evidence model has to be determined before
// persistence and execution wiring are implemented.
//
// What this file is:
//
//   - the record envelope the first stage needs (schema version, record layer
//     and unique record identifier);
//   - one typed group per DEC-61 group, with no group omitted. DEC-73 recorded
//     that "removable" applies to the summary layer only and never to the
//     complete record layer, so groups six and eight are kept in full here;
//   - a completeness report that names every unsatisfied requirement instead
//     of only the first one.
//
// What this file is NOT:
//
//   - it is not the summary layer. DEC-81 B7 ruled that the four summary
//     groups are a layered supplement that keeps the final execution result
//     and the necessary traceability information, but it did not enumerate a
//     summary field list; how the layering is recorded (DEC-73 Q1) and the
//     summary conversion gate (DEC-73 Q9) are still undecided, so no summary
//     structure is defined here;
//   - it is not persistence. No collection, no index, no write path and no
//     DurableAuditSink implementation is created. The storage structure is a
//     separate decision: DEC-81 B8 requires an independent record model,
//     collection, permission, key purpose, query authorization and retention
//     policy, and DEC-82, DEC-83 and DEC-85 each state that they do not
//     authorize a storage structure or a collection or index change;
//   - it is not a gate. No refusal condition is added to the execution gate.
//     DEC-81 B1 ruled that the administrator physical delete entry must be
//     explicitly refused while the necessary capability is missing, the
//     supplement ruling number five allows temporarily blocking unsafe
//     physical delete paths, and B2 extends the gate to every irreversible
//     deletion path in stages. A deployment without a durable audit sink
//     therefore refuses every irreversible deletion today, which is a
//     temporary blocking state and not a fix;
//   - it is not retention enforcement. Automatic cleanup, TTL creation and
//     historical trimming are not approved (DEC-81 B7). BlocksCleanup only
//     states the approved rule that a record which is not confirmed terminal
//     must never enter cleanup; nothing consumes it today.
//
// The record covers execution records. The lifecycle of a record of a refusal
// that created no execution task is to be defined separately and is not
// decided (DEC-74 section five, advisor section four), so this model does not
// describe it.
//
// A record built here is a value. It is not evidence of anything until a
// durable sink persists it, and no such sink exists.

// EvidenceSchemaVersion is the version of this evidence model. DEC-74 recorded
// that no audit schema version, record type or unique audit record identifier
// existed; this constant and the two fields below are the first ones.
const EvidenceSchemaVersion = 1

// EvidenceRecordType names the layer a record belongs to.
type EvidenceRecordType int

const (
	// EvidenceRecordTypeUnrecorded is the zero value and is never a valid
	// layer. A record that carries it is incomplete.
	EvidenceRecordTypeUnrecorded EvidenceRecordType = iota
	// EvidenceRecordTypeCompleteLayer is the complete record layer, whose
	// minimum content is the DEC-61 eight groups.
	EvidenceRecordTypeCompleteLayer
)

// EvidenceGroup identifies one requirement group of a record.
type EvidenceGroup int

const (
	// EvidenceGroupUnrecorded is the zero value and must never appear in a
	// gap.
	EvidenceGroupUnrecorded EvidenceGroup = iota
	// EvidenceGroupHeader is the record envelope: schema version, record
	// layer and unique record identifier. It is not one of the DEC-61 eight
	// groups.
	EvidenceGroupHeader
	// EvidenceGroupIdentity is group one: trusted tenant, operator
	// identifier, subject type and authorization basis.
	EvidenceGroupIdentity
	// EvidenceGroupOperation is group two: operation type, known deletion
	// reason, policy version and approval basis.
	EvidenceGroupOperation
	// EvidenceGroupCorrelation is group three: operationID, task identifier,
	// batch identifier and request fingerprint.
	EvidenceGroupCorrelation
	// EvidenceGroupTarget is group four: target range, freeze cutoff and
	// target count.
	EvidenceGroupTarget
	// EvidenceGroupEffect is group five: tombstone written count, physically
	// deleted count, skipped count and failed count.
	EvidenceGroupEffect
	// EvidenceGroupProgress is group six: checkpoint, execution state,
	// redacted error classification and retry count.
	EvidenceGroupProgress
	// EvidenceGroupTimeline is group seven: request, authorization, tombstone
	// effect, execution and completion times.
	EvidenceGroupTimeline
	// EvidenceGroupInstance is group eight: execution instance and necessary
	// version information.
	EvidenceGroupInstance
)

// String returns the stable internal name of a group.
func (g EvidenceGroup) String() string {
	switch g {
	case EvidenceGroupHeader:
		return "header"
	case EvidenceGroupIdentity:
		return "identity"
	case EvidenceGroupOperation:
		return "operation"
	case EvidenceGroupCorrelation:
		return "correlation"
	case EvidenceGroupTarget:
		return "target"
	case EvidenceGroupEffect:
		return "effect"
	case EvidenceGroupProgress:
		return "progress"
	case EvidenceGroupTimeline:
		return "timeline"
	case EvidenceGroupInstance:
		return "instance"
	default:
		return "unrecorded"
	}
}

// EvidenceGap is one unsatisfied requirement of a record.
type EvidenceGap struct {
	Group EvidenceGroup
	// Field is the stable dotted name of the unsatisfied field.
	Field string
}

// EvidenceCount is a count that may be unknown.
//
// The zero value means "not recorded" and never means zero. DEC-74 adopted
// the rule that a missing fact must never be turned into a successful default,
// so a measured zero has to be recorded explicitly with KnownCount(0).
type EvidenceCount struct {
	known bool
	value int64
}

// KnownCount records a measured count, including a measured zero.
func KnownCount(v int64) EvidenceCount { return EvidenceCount{known: true, value: v} }

// Known reports whether the count was recorded.
func (c EvidenceCount) Known() bool { return c.known }

// Value returns the recorded count and whether it was recorded.
func (c EvidenceCount) Value() (int64, bool) { return c.value, c.known }

// EvidenceTime is a server time in unix milliseconds that may be unknown.
//
// The zero value means "not recorded" and never means the zero time. The
// authorization decision time must never stand in for the tombstone effect,
// execution, completion or terminal confirmation time (DEC-73).
type EvidenceTime struct {
	known bool
	ms    int64
}

// KnownTime records a server time in unix milliseconds.
func KnownTime(ms int64) EvidenceTime { return EvidenceTime{known: true, ms: ms} }

// Known reports whether the time was recorded.
func (t EvidenceTime) Known() bool { return t.known }

// Ms returns the recorded time and whether it was recorded.
func (t EvidenceTime) Ms() (int64, bool) { return t.ms, t.known }

// EvidenceAuthzBasis is the authorization basis of group one.
type EvidenceAuthzBasis struct {
	Allowed bool
	Reason  AuthzReason
	// DeniedSeq is the first sequence that caused a refusal, or zero.
	DeniedSeq int64
	// Permission is the fine-grained permission the action requires. It is
	// empty for an action that requires none.
	Permission Permission
}

// EvidenceIdentity is group one: trusted tenant, operator identifier, subject
// type and authorization basis.
type EvidenceIdentity struct {
	TenantID    string
	ActorType   ActorType
	ActorUserID string
	Basis       EvidenceAuthzBasis
}

// EvidenceApprovalState distinguishes an absent approval record from an
// approval that does not apply and from a recorded approval snapshot.
type EvidenceApprovalState int

const (
	// EvidenceApprovalUnrecorded is the zero value. It is never read as "not
	// applicable".
	EvidenceApprovalUnrecorded EvidenceApprovalState = iota
	// EvidenceApprovalNotApplicable means the action requires no approval and
	// the record says so explicitly.
	EvidenceApprovalNotApplicable
	// EvidenceApprovalRecorded means an approval snapshot was recorded.
	EvidenceApprovalRecorded
)

// EvidenceApproval is the approval basis of group two. Its fields are the
// minimum verifiable approval evidence the maintainer approved (DEC-81 B9):
// approving subject, permission basis, applicable scope, approval time,
// source, policy version, validity condition and necessary revocation
// history.
type EvidenceApproval struct {
	State           EvidenceApprovalState
	ApproverID      string
	PermissionBasis string
	ApplicableScope string
	ApprovedAtMs    EvidenceTime
	Source          string
	// PolicyVersion is the policy version recorded in the approval. It is a
	// different fact from EvidenceOperation.PolicyVersion, which is the
	// policy version applied to this operation, and the two may differ.
	PolicyVersion     string
	ValidityCondition string
	RevocationHistory string
}

// EvidenceOperation is group two: operation type, known deletion reason,
// policy version and approval basis.
type EvidenceOperation struct {
	Action       Action
	DeleteReason Reason
	// PolicyVersion is the policy version applied to this operation.
	PolicyVersion string
	Approval      EvidenceApproval
}

// EvidenceCorrelation is group three: operationID, task identifier, batch
// identifier and request fingerprint.
//
// AuditTraceID is not one of the four items DEC-61 names for this group. It is
// carried because the authorization policy and the execution gate already
// require it for an administrative operation, so a record without it could not
// be correlated with its logs and storage writes.
type EvidenceCorrelation struct {
	OperationID        string
	TaskID             string
	BatchID            string
	RequestFingerprint string
	AuditTraceID       string
}

// EvidenceTargetRange is an inclusive sequence range.
type EvidenceTargetRange struct {
	From    int64
	Through int64
}

// EvidenceFreeze is the cutoff condition that bounds the frozen target set.
//
// Recorded alone is not a cutoff: at least one of ThroughSeq and CutoffAtMs
// must be present, otherwise the freeze bounds nothing.
type EvidenceFreeze struct {
	Recorded bool
	// ThroughSeq is the sequence upper bound of the frozen set.
	ThroughSeq int64
	// CutoffAtMs is the freeze cutoff time when one applies.
	CutoffAtMs EvidenceTime
}

// EvidenceTarget is group four: target range, freeze cutoff and target count.
type EvidenceTarget struct {
	Scope          Scope
	ConversationID string
	// Exactly one of TargetSeqs and TargetRange describes the frozen set.
	TargetSeqs  []int64
	TargetRange *EvidenceTargetRange
	TargetCount EvidenceCount
	Freeze      EvidenceFreeze
}

// EvidenceEffect is group five: tombstone written count, physically deleted
// count, skipped count and failed count.
type EvidenceEffect struct {
	TombstoneWritten  EvidenceCount
	PhysicallyDeleted EvidenceCount
	Skipped           EvidenceCount
	Failed            EvidenceCount
}

// EvidenceBatchState is the state of one execution batch.
type EvidenceBatchState int

const (
	// EvidenceBatchStateUnrecorded is the zero value and is never a state.
	EvidenceBatchStateUnrecorded EvidenceBatchState = iota
	EvidenceBatchStateNotStarted
	EvidenceBatchStateInProgress
	EvidenceBatchStateCompleted
	EvidenceBatchStateFailed
	EvidenceBatchStatePartial
)

// EvidenceCheckpoint is the persisted execution checkpoint.
type EvidenceCheckpoint struct {
	Recorded bool
	// LastCompletedCursor is the last completed cursor. It is a stable
	// identifier and never a time.
	LastCompletedCursor string
	BatchState          EvidenceBatchState
}

// EvidenceExecutionOutcome mirrors BusinessExecutionOutcome with an explicit
// "not recorded" zero value, so an absent outcome can never be read as "not
// executed".
type EvidenceExecutionOutcome int

const (
	EvidenceExecutionUnrecorded EvidenceExecutionOutcome = iota
	EvidenceExecutionNotExecuted
	EvidenceExecutionExecuted
	EvidenceExecutionUnknown
	EvidenceExecutionPartial
)

// EvidenceExecutionOutcomeOf converts an approved business outcome. An
// unrecognized value converts to the unrecorded state.
func EvidenceExecutionOutcomeOf(b BusinessExecutionOutcome) EvidenceExecutionOutcome {
	switch b {
	case BusinessNotExecuted:
		return EvidenceExecutionNotExecuted
	case BusinessExecuted:
		return EvidenceExecutionExecuted
	case BusinessExecutionUnknown:
		return EvidenceExecutionUnknown
	case BusinessExecutionPartial:
		return EvidenceExecutionPartial
	default:
		return EvidenceExecutionUnrecorded
	}
}

// EvidenceRecoveryState mirrors ExecutionState with an explicit "not recorded"
// zero value.
type EvidenceRecoveryState int

const (
	EvidenceRecoveryUnrecorded EvidenceRecoveryState = iota
	EvidenceRecoveryNone
	EvidenceRecoveryBlockedAuditUnavailable
	EvidenceRecoveryPausedAuditFailure
	EvidenceRecoveryDeletionAuditUnknownOutcome
	EvidenceRecoveryReconciling
)

// EvidenceRecoveryStateOf converts an approved internal state. An
// unrecognized value converts to the unrecorded state.
func EvidenceRecoveryStateOf(s ExecutionState) EvidenceRecoveryState {
	switch s {
	case ExecutionStateNone:
		return EvidenceRecoveryNone
	case ExecutionStateBlockedAuditUnavailable:
		return EvidenceRecoveryBlockedAuditUnavailable
	case ExecutionStatePausedAuditFailure:
		return EvidenceRecoveryPausedAuditFailure
	case ExecutionStateDeletionAuditUnknownOutcome:
		return EvidenceRecoveryDeletionAuditUnknownOutcome
	case ExecutionStateReconciling:
		return EvidenceRecoveryReconciling
	default:
		return EvidenceRecoveryUnrecorded
	}
}

// EvidenceErrorClass is the redacted error classification of group six. It
// carries a classification only and never an error message.
type EvidenceErrorClass int

const (
	// EvidenceErrorClassUnrecorded is the zero value. It is never read as
	// "no error".
	EvidenceErrorClassUnrecorded EvidenceErrorClass = iota
	// EvidenceErrorClassNone means the operation recorded no error.
	EvidenceErrorClassNone
	EvidenceErrorClassStorageUnavailable
	EvidenceErrorClassWriteFailed
	EvidenceErrorClassOutcomeUnknown
	EvidenceErrorClassNotDurable
	EvidenceErrorClassConflict
	EvidenceErrorClassPriorStateUnknown
	EvidenceErrorClassTargetNotFound
	EvidenceErrorClassPermissionDenied
	// EvidenceErrorClassUnclassified means an error occurred and its class
	// could not be determined.
	EvidenceErrorClassUnclassified
)

// EvidenceDisposition is the retention disposition of a record. DEC-81 B7
// ruled that pending, recovering and held records must never enter cleanup,
// and that execution records are counted from the confirmed terminal state.
type EvidenceDisposition int

const (
	// EvidenceDispositionUnrecorded is the zero value and blocks cleanup.
	EvidenceDispositionUnrecorded EvidenceDisposition = iota
	// EvidenceDispositionPending is an undecided record.
	EvidenceDispositionPending
	// EvidenceDispositionRecovering is a record in recovery.
	EvidenceDispositionRecovering
	// EvidenceDispositionHeld is a record under hold.
	EvidenceDispositionHeld
	// EvidenceDispositionTerminal is a record whose terminal state was
	// confirmed.
	EvidenceDispositionTerminal
)

// EvidenceProgress is group six: checkpoint, execution state, redacted error
// classification and retry count.
type EvidenceProgress struct {
	Checkpoint       EvidenceCheckpoint
	ExecutionOutcome EvidenceExecutionOutcome
	RecoveryState    EvidenceRecoveryState
	ErrorClass       EvidenceErrorClass
	RetryCount       EvidenceCount
	Disposition      EvidenceDisposition
}

// EvidenceTimeline is group seven: request, authorization, tombstone effect,
// execution and completion times, plus the terminal confirmation time that
// DEC-81 B7 made the starting point of the retention period.
type EvidenceTimeline struct {
	RequestedAtMs          EvidenceTime
	AuthorizedAtMs         EvidenceTime
	TombstoneEffectiveAtMs EvidenceTime
	ExecutedAtMs           EvidenceTime
	CompletedAtMs          EvidenceTime
	TerminalConfirmedAtMs  EvidenceTime
}

// EvidenceInstance is group eight: execution instance and necessary version
// information.
type EvidenceInstance struct {
	InstanceID    string
	ServerVersion string
}

// EvidenceRecord is one record of the complete record layer.
//
// It carries identifiers, classifications, counts and times only, and it has
// no content field at all: nothing in it can hold a message body, a full
// ciphertext, a raw token, a user private key or an attachment secret (DEC-61
// prohibition). Its free-text fields are identifier and classification fields;
// a caller must never write content into them, which the model cannot enforce
// at the value level. evidence_test.go guards the field design and the type
// shape.
type EvidenceRecord struct {
	SchemaVersion int
	RecordType    EvidenceRecordType
	// RecordID is the unique identifier of this record.
	RecordID string

	Identity    EvidenceIdentity
	Operation   EvidenceOperation
	Correlation EvidenceCorrelation
	Target      EvidenceTarget
	Effect      EvidenceEffect
	Progress    EvidenceProgress
	Timeline    EvidenceTimeline
	Instance    EvidenceInstance
}

// Gaps reports every unsatisfied requirement of the record, ordered by group.
//
// Every failed condition is collected instead of only the first one, so a
// diagnostic cannot hide a second blocker behind the first.
func (r EvidenceRecord) Gaps() []EvidenceGap {
	gaps := make([]EvidenceGap, 0, 24)
	add := func(g EvidenceGroup, field string) {
		gaps = append(gaps, EvidenceGap{Group: g, Field: field})
	}

	// Record envelope.
	if r.SchemaVersion != EvidenceSchemaVersion {
		add(EvidenceGroupHeader, "schemaVersion")
	}
	if r.RecordType != EvidenceRecordTypeCompleteLayer {
		add(EvidenceGroupHeader, "recordType")
	}
	if r.RecordID == "" {
		add(EvidenceGroupHeader, "recordID")
	}

	// Group one: trusted tenant, operator identifier, subject type and
	// authorization basis.
	if r.Identity.TenantID == "" {
		add(EvidenceGroupIdentity, "identity.tenantID")
	}
	if r.Identity.ActorType == ActorUnknown {
		add(EvidenceGroupIdentity, "identity.actorType")
	}
	switch r.Identity.ActorType {
	case ActorUser, ActorIMAdmin:
		if r.Identity.ActorUserID == "" {
			add(EvidenceGroupIdentity, "identity.actorUserID")
		}
	case ActorSystem, ActorGCExecutor:
		if r.Identity.ActorUserID != "" {
			add(EvidenceGroupIdentity, "identity.actorUserID")
		}
	}
	if r.Identity.Basis.Allowed != (r.Identity.Basis.Reason == AuthzOK) {
		add(EvidenceGroupIdentity, "identity.basis.reason")
	}
	if requiresFineGrainedPermission(r.Operation.Action) && r.Identity.Basis.Permission == "" {
		add(EvidenceGroupIdentity, "identity.basis.permission")
	}

	// Group two: operation type, known deletion reason, policy version and
	// approval basis.
	if r.Operation.Action == ActionUnknown {
		add(EvidenceGroupOperation, "operation.action")
	}
	if !knownReasons[r.Operation.DeleteReason] {
		add(EvidenceGroupOperation, "operation.deleteReason")
	}
	if r.Operation.PolicyVersion == "" {
		add(EvidenceGroupOperation, "operation.policyVersion")
	}
	switch r.Operation.Approval.State {
	case EvidenceApprovalUnrecorded:
		add(EvidenceGroupOperation, "operation.approval.state")
	case EvidenceApprovalNotApplicable:
		if requiresFineGrainedPermission(r.Operation.Action) {
			add(EvidenceGroupOperation, "operation.approval.state")
		}
	case EvidenceApprovalRecorded:
		a := r.Operation.Approval
		if a.ApproverID == "" {
			add(EvidenceGroupOperation, "operation.approval.approverID")
		}
		if a.PermissionBasis == "" {
			add(EvidenceGroupOperation, "operation.approval.permissionBasis")
		}
		if a.ApplicableScope == "" {
			add(EvidenceGroupOperation, "operation.approval.applicableScope")
		}
		if !a.ApprovedAtMs.Known() {
			add(EvidenceGroupOperation, "operation.approval.approvedAtMs")
		}
		if a.Source == "" {
			add(EvidenceGroupOperation, "operation.approval.source")
		}
		if a.PolicyVersion == "" {
			add(EvidenceGroupOperation, "operation.approval.policyVersion")
		}
		if a.ValidityCondition == "" {
			add(EvidenceGroupOperation, "operation.approval.validityCondition")
		}
		if a.RevocationHistory == "" {
			add(EvidenceGroupOperation, "operation.approval.revocationHistory")
		}
	default:
		add(EvidenceGroupOperation, "operation.approval.state")
	}

	// Group three: operationID, task identifier, batch identifier and request
	// fingerprint.
	if r.Correlation.OperationID == "" {
		add(EvidenceGroupCorrelation, "correlation.operationID")
	}
	if r.Correlation.TaskID == "" {
		add(EvidenceGroupCorrelation, "correlation.taskID")
	}
	if r.Correlation.BatchID == "" {
		add(EvidenceGroupCorrelation, "correlation.batchID")
	}
	if r.Correlation.RequestFingerprint == "" {
		add(EvidenceGroupCorrelation, "correlation.requestFingerprint")
	}
	if requiresAuditTraceID(r.Operation.Action) && r.Correlation.AuditTraceID == "" {
		add(EvidenceGroupCorrelation, "correlation.auditTraceID")
	}

	// Group four: target range, freeze cutoff and target count.
	if r.Target.Scope != ScopeForMe && r.Target.Scope != ScopeForEveryone {
		add(EvidenceGroupTarget, "target.scope")
	}
	if r.Target.ConversationID == "" {
		add(EvidenceGroupTarget, "target.conversationID")
	}
	hasSeqs := len(r.Target.TargetSeqs) > 0
	hasRange := r.Target.TargetRange != nil
	switch {
	case hasSeqs && hasRange:
		add(EvidenceGroupTarget, "target.targetRange")
	case !hasSeqs && !hasRange:
		add(EvidenceGroupTarget, "target.targetSeqs")
	case hasSeqs:
		seen := make(map[int64]struct{}, len(r.Target.TargetSeqs))
		for _, seq := range r.Target.TargetSeqs {
			if seq <= 0 {
				add(EvidenceGroupTarget, "target.targetSeqs")
				break
			}
			if _, dup := seen[seq]; dup {
				add(EvidenceGroupTarget, "target.targetSeqs")
				break
			}
			seen[seq] = struct{}{}
		}
	default:
		if r.Target.TargetRange.From <= 0 || r.Target.TargetRange.Through < r.Target.TargetRange.From {
			add(EvidenceGroupTarget, "target.targetRange")
		}
	}
	if count, ok := r.Target.TargetCount.Value(); !ok {
		add(EvidenceGroupTarget, "target.targetCount")
	} else {
		switch {
		case hasSeqs && !hasRange:
			if count != int64(len(r.Target.TargetSeqs)) {
				add(EvidenceGroupTarget, "target.targetCount")
			}
		case hasRange && !hasSeqs:
			if r.Target.TargetRange.From > 0 && r.Target.TargetRange.Through >= r.Target.TargetRange.From &&
				count != r.Target.TargetRange.Through-r.Target.TargetRange.From+1 {
				add(EvidenceGroupTarget, "target.targetCount")
			}
		default:
			add(EvidenceGroupTarget, "target.targetCount")
		}
	}
	// A recorded freeze must name an actual cutoff condition: a flag alone is
	// not a freeze cutoff.
	if !r.Target.Freeze.Recorded ||
		(r.Target.Freeze.ThroughSeq <= 0 && !r.Target.Freeze.CutoffAtMs.Known()) {
		add(EvidenceGroupTarget, "target.freeze")
	}

	// Group five: tombstone written, physically deleted, skipped and failed
	// counts.
	// A count that was never measured and a negative count are both gaps.
	if v, ok := r.Effect.TombstoneWritten.Value(); !ok || v < 0 {
		add(EvidenceGroupEffect, "effect.tombstoneWritten")
	}
	if v, ok := r.Effect.PhysicallyDeleted.Value(); !ok || v < 0 {
		add(EvidenceGroupEffect, "effect.physicallyDeleted")
	}
	if v, ok := r.Effect.Skipped.Value(); !ok || v < 0 {
		add(EvidenceGroupEffect, "effect.skipped")
	}
	if v, ok := r.Effect.Failed.Value(); !ok || v < 0 {
		add(EvidenceGroupEffect, "effect.failed")
	}

	// Group six: checkpoint, execution state, redacted error classification
	// and retry count.
	if !r.Progress.Checkpoint.Recorded ||
		r.Progress.Checkpoint.LastCompletedCursor == "" ||
		r.Progress.Checkpoint.BatchState == EvidenceBatchStateUnrecorded {
		add(EvidenceGroupProgress, "progress.checkpoint")
	}
	if r.Progress.ExecutionOutcome == EvidenceExecutionUnrecorded {
		add(EvidenceGroupProgress, "progress.executionOutcome")
	}
	if r.Progress.RecoveryState == EvidenceRecoveryUnrecorded {
		add(EvidenceGroupProgress, "progress.recoveryState")
	}
	if r.Progress.ErrorClass == EvidenceErrorClassUnrecorded {
		add(EvidenceGroupProgress, "progress.errorClass")
	}
	if v, ok := r.Progress.RetryCount.Value(); !ok || v < 0 {
		add(EvidenceGroupProgress, "progress.retryCount")
	}
	if r.Progress.Disposition == EvidenceDispositionUnrecorded {
		add(EvidenceGroupProgress, "progress.disposition")
	}

	// Group seven: request, authorization, tombstone effect, execution and
	// completion times.
	if !r.Timeline.RequestedAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.requestedAtMs")
	}
	if !r.Timeline.AuthorizedAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.authorizedAtMs")
	}
	if !r.Timeline.TombstoneEffectiveAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.tombstoneEffectiveAtMs")
	}
	if !r.Timeline.ExecutedAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.executedAtMs")
	}
	if !r.Timeline.CompletedAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.completedAtMs")
	}
	if !r.Timeline.TerminalConfirmedAtMs.Known() {
		add(EvidenceGroupTimeline, "timeline.terminalConfirmedAtMs")
	}

	// Group eight: execution instance and necessary version information.
	if r.Instance.InstanceID == "" {
		add(EvidenceGroupInstance, "instance.instanceID")
	}
	if r.Instance.ServerVersion == "" {
		add(EvidenceGroupInstance, "instance.serverVersion")
	}

	return gaps
}

// Complete reports whether the record satisfies every requirement of the
// complete record layer.
func (r EvidenceRecord) Complete() bool { return len(r.Gaps()) == 0 }

// BlocksCleanup reports whether the record must never enter cleanup.
//
// DEC-81 B7 ruled that pending, recovering and held records must not enter
// cleanup and that execution records are counted from the confirmed terminal
// state. This method only states that rule; no cleanup mechanism exists and
// none is authorized.
func (r EvidenceRecord) BlocksCleanup() bool {
	if r.Progress.Disposition != EvidenceDispositionTerminal {
		return true
	}
	if !r.Timeline.TerminalConfirmedAtMs.Known() {
		return true
	}
	// An incomplete record is not verifiable, so a terminal disposition alone
	// must never make it eligible for cleanup.
	return !r.Complete()
}

// EvidenceFromAuditRecord builds a record from an authorization decision
// record.
//
// AuditRecord keeps its own responsibility as the authorization decision
// event (DEC-74 section three), so this conversion carries over only what that
// record really holds and leaves every other fact unrecorded. It never turns
// an absent fact into a recorded one:
//
//   - the unique record identifier, the trusted tenant and the policy version
//     are not in AuditRecord and stay unrecorded;
//   - the task identifier, the batch identifier and the request fingerprint
//     are not in AuditRecord and stay unrecorded;
//   - the frozen target count is established by the freeze step, not by the
//     authorization decision, so it is not derived from the target list;
//   - the freeze cutoff, every count of group five, every fact of group six
//     and every time except the authorization decision time stay unrecorded;
//   - no approval field is filled. DEC-81 B9 ruled that a static permission
//     configuration cannot alone serve as complete historical approval
//     evidence, and DEC-74 forbids claiming that a Grant constitutes complete
//     approval evidence or that GrantedAtMs is the approval time, so the
//     conversion never turns a grant into a recorded approval snapshot.
func EvidenceFromAuditRecord(rec AuditRecord) EvidenceRecord {
	seqs := make([]int64, len(rec.TargetSeqs))
	copy(seqs, rec.TargetSeqs)

	out := EvidenceRecord{
		SchemaVersion: EvidenceSchemaVersion,
		RecordType:    EvidenceRecordTypeCompleteLayer,
		Identity: EvidenceIdentity{
			ActorType:   rec.Actor,
			ActorUserID: rec.ActorUserID,
			Basis: EvidenceAuthzBasis{
				Allowed:    rec.Allowed,
				Reason:     rec.AuthzReason,
				DeniedSeq:  rec.DeniedSeq,
				Permission: rec.AdminGrant.Permission,
			},
		},
		Operation:   EvidenceOperation{Action: rec.Action, DeleteReason: rec.DeleteReason},
		Correlation: EvidenceCorrelation{OperationID: rec.OperationID, AuditTraceID: rec.AuditTraceID},
		Target: EvidenceTarget{
			Scope:          rec.Scope,
			ConversationID: rec.ConversationID,
			TargetSeqs:     seqs,
		},
	}
	if rec.AtMs > 0 {
		out.Timeline.AuthorizedAtMs = KnownTime(rec.AtMs)
	}
	return out
}
