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

package attachment

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
	"github.com/openimsdk/tools/log"
)

// Errors of the collector. A blocked deletion is never a silent success and
// never a reason to fall back to a weaker operation (AGENTS.md section 16.6).
var (
	// ErrProviderUnknown means the deployment has no client for the provider
	// recorded on the object. A storage backend switch must not strand
	// historical objects, so this is an operator problem, not a retry.
	ErrProviderUnknown = errors.New("attachment: no object-storage client for the recorded provider")
	// ErrObjectRecordMissing means the task points at an object record that does
	// not exist. Without the record the object key is unknown, so nothing may be
	// deleted.
	ErrObjectRecordMissing = errors.New("attachment: the object record of the task does not exist")
	// ErrObjectKeyRequired means the record carries no object key.
	ErrObjectKeyRequired = errors.New("attachment: the object record has no object key")
	// ErrDeletionUnverifiable means the provider cannot prove that the data is
	// gone. A plain DeleteObject on a versioned bucket is not proof.
	ErrDeletionUnverifiable = errors.New("attachment: the provider cannot prove that the object is gone")
	// ErrCapabilityMissing means the provider lacks a capability this deletion
	// needs.
	ErrCapabilityMissing = errors.New("attachment: the provider lacks a capability this deletion needs")
	// ErrObjectLocked means an object lock prevents the deletion.
	ErrObjectLocked = errors.New("attachment: an object lock prevents the deletion")
	// ErrTargetVersionRequired means a version task carries no version id.
	ErrTargetVersionRequired = errors.New("attachment: the task has no target version")
	// ErrTargetUploadRequired means a multipart task carries no upload id.
	ErrTargetUploadRequired = errors.New("attachment: the task has no target upload")
	// ErrStillPresent means the target was still listed after the deletion.
	ErrStillPresent = errors.New("attachment: the target is still present after the deletion")
)

// Logger is the minimal logging surface of the collector. It exists so a test
// can assert that a reclamation was reported without touching the global
// logger.
type Logger interface {
	Info(ctx context.Context, msg string, kv ...any)
	Error(ctx context.Context, msg string, err error, kv ...any)
}

// NopLogger discards everything.
type NopLogger struct{}

func (NopLogger) Info(context.Context, string, ...any)         {}
func (NopLogger) Error(context.Context, string, error, ...any) {}

// DefaultLogger forwards to the server logger.
type DefaultLogger struct{}

func (DefaultLogger) Info(ctx context.Context, msg string, kv ...any) {
	log.ZInfo(ctx, msg, kv...)
}

func (DefaultLogger) Error(ctx context.Context, msg string, err error, kv ...any) {
	log.ZError(ctx, msg, err, kv...)
}

// Providers resolves the object-storage client of a RECORDED provider name.
//
// A historical object may have been written by a provider the deployment no
// longer uses by default, so the collector must look the client up by the name
// stored on the object, never by the current default.
type Providers interface {
	// For returns the client of engine, or false when the deployment has none.
	For(engine string) (objstore.Lifecycle, bool)
	// Engines returns the configured provider names in a stable order.
	Engines() []string
}

// ProviderSet is a Providers over a fixed map.
type ProviderSet map[string]objstore.Lifecycle

func (p ProviderSet) For(engine string) (objstore.Lifecycle, bool) {
	l, ok := p[engine]
	return l, ok
}

func (p ProviderSet) Engines() []string {
	out := make([]string, 0, len(p))
	for engine := range p {
		out = append(out, engine)
	}
	sort.Strings(out)
	return out
}

// Outcome is what one execution of a delete task concluded.
type Outcome int32

const (
	// OutcomeUnspecified means the task was not executed.
	OutcomeUnspecified Outcome = 0
	// OutcomeCompleted means the provider confirmed that nothing remains.
	OutcomeCompleted Outcome = 1
	// OutcomeRetry means a transient failure; the task keeps its backoff.
	OutcomeRetry Outcome = 2
	// OutcomeBlocked means the deletion cannot succeed without an operator: a
	// missing capability, an object lock, an unknown provider or an
	// unverifiable deletion. Retrying on its own cannot help.
	OutcomeBlocked Outcome = 3
)

func (o Outcome) String() string {
	switch o {
	case OutcomeCompleted:
		return "completed"
	case OutcomeRetry:
		return "retry"
	case OutcomeBlocked:
		return "blocked"
	default:
		return "unspecified"
	}
}

// Execution is the result of executing one persisted delete task.
type Execution struct {
	TaskID   string
	ObjectID string
	Outcome  Outcome
	// Verified is true only when the provider confirmed that nothing remains.
	// It is the only thing that may be recorded as a completed deletion.
	Verified bool
	// Cause explains a retry or a block. It never contains attachment content.
	Cause error
	// Object is the record the task ran against, when it could be read.
	Object *e2eestore.AttachmentObject
}

// ProviderReadiness reports whether one configured provider can prove a
// complete physical deletion.
type ProviderReadiness struct {
	Engine             string
	Missing            []objstore.Capability
	ReclaimsCompletely bool
}

// Executor performs one physical deletion.
//
// It never records success for a deletion it could not verify, and it never
// replaces a missing capability with a weaker operation that would be reported
// as success.
type Executor struct {
	store     e2eestore.AttachmentStore
	providers Providers
}

// NewExecutor returns an executor over store and providers.
func NewExecutor(store e2eestore.AttachmentStore, providers Providers) *Executor {
	return &Executor{store: store, providers: providers}
}

// Readiness reports, per configured provider, which capabilities are missing
// and whether a complete physical deletion can be proven at all.
//
// A deployment whose provider cannot prove a complete deletion must not record
// any object as reclaimed; the collector surfaces that instead of pretending.
func (e *Executor) Readiness() []ProviderReadiness {
	if e.providers == nil {
		return nil
	}
	out := make([]ProviderReadiness, 0)
	for _, engine := range e.providers.Engines() {
		lc, ok := e.providers.For(engine)
		if !ok || lc == nil {
			continue
		}
		out = append(out, ProviderReadiness{
			Engine:             engine,
			Missing:            objstore.MissingCapabilities(lc),
			ReclaimsCompletely: objstore.ReclaimsCompletely(lc),
		})
	}
	return out
}

func retry(ex *Execution, cause error) {
	ex.Outcome = OutcomeRetry
	ex.Cause = cause
}

func blocked(ex *Execution, cause error) {
	ex.Outcome = OutcomeBlocked
	ex.Cause = cause
}

// versionLocked reports whether an object lock protects one specific version.
//
// An object lock protects a VERSION, not the key: on a versioned bucket a plain
// delete only adds a delete marker and is allowed even while a version is
// locked. A key-level answer is therefore not enough before a version is
// removed. An adapter that cannot answer per version reports nothing here, and
// the deletion is then decided by the provider.
func versionLocked(ctx context.Context, lc objstore.Lifecycle, key, versionID string) (bool, error) {
	checker, ok := lc.(objstore.VersionLockChecker)
	if !ok {
		return false, nil
	}
	locked, err := checker.ObjectLockBlocksVersionDelete(ctx, key, versionID)
	if err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			return false, nil
		}
		return false, err
	}
	return locked, nil
}

func missingCapability(c objstore.Capability) error {
	return fmt.Errorf("%w: %s", ErrCapabilityMissing, c)
}

func unverifiable(c objstore.Capability) error {
	return fmt.Errorf("%w: %s", ErrDeletionUnverifiable, c)
}

// Execute runs one persisted delete task against the provider recorded on the
// object.
//
// It returns what happened; it does not record anything itself. The caller
// turns a completed and verified execution into a completed task, and anything
// else into a retry or a block.
func (e *Executor) Execute(ctx context.Context, task *e2eestore.AttachmentDeleteTask) Execution {
	ex := Execution{TaskID: task.TaskID, ObjectID: task.ObjectID}
	o, err := e.store.GetObject(ctx, task.ObjectID)
	if err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			// Without the record the object key is unknown. Deleting anything
			// would be a guess, so the task is blocked for an operator.
			blocked(&ex, fmt.Errorf("%w: %s", ErrObjectRecordMissing, task.ObjectID))
			return ex
		}
		retry(&ex, err)
		return ex
	}
	ex.Object = o
	if o.ObjectKey == "" {
		blocked(&ex, ErrObjectKeyRequired)
		return ex
	}
	if e.providers == nil {
		blocked(&ex, fmt.Errorf("%w: %s", ErrProviderUnknown, o.Provider))
		return ex
	}
	lc, ok := e.providers.For(o.Provider)
	if !ok || lc == nil {
		blocked(&ex, fmt.Errorf("%w: %s", ErrProviderUnknown, o.Provider))
		return ex
	}
	// An adapter bound to one bucket must never be used for an object that
	// records another bucket, or for a record that does not name its bucket at
	// all. Deleting in the wrong bucket is irreversible.
	if namer, ok := lc.(objstore.BucketNamer); ok {
		if o.Bucket == "" || namer.Bucket() != o.Bucket {
			blocked(&ex, fmt.Errorf("%w: object bucket %q, adapter bucket %q",
				objstore.ErrBucketMismatch, o.Bucket, namer.Bucket()))
			return ex
		}
	}
	switch task.Target {
	case e2eestore.AttachmentDeleteTargetObject:
		e.deleteObject(ctx, lc, o, &ex)
	case e2eestore.AttachmentDeleteTargetVersion:
		e.deleteVersion(ctx, lc, o, task, &ex)
	case e2eestore.AttachmentDeleteTargetMultipart:
		e.abortUpload(ctx, lc, o, task, &ex)
	default:
		blocked(&ex, ErrTaskTargetRequired)
	}
	return ex
}

// deleteObject removes an object completely, or refuses to claim that it did.
func (e *Executor) deleteObject(
	ctx context.Context,
	lc objstore.Lifecycle,
	o *e2eestore.AttachmentObject,
	ex *Execution,
) {
	// An object lock must surface as a block, never as a silent success.
	if lc.Supports(objstore.CapabilityObjectLockDetection) {
		locked, err := lc.ObjectLockBlocksDelete(ctx, o.ObjectKey)
		if err != nil {
			if !errors.Is(err, objstore.ErrUnsupported) {
				retry(ex, err)
				return
			}
			// Advertised but refused: the lock state is unknown, so the
			// deletion is attempted and the provider decides.
		} else if locked {
			blocked(ex, ErrObjectLocked)
			return
		}
	}

	if lc.Supports(objstore.CapabilityListObjectVersions) {
		versions, err := lc.ListObjectVersions(ctx, o.ObjectKey)
		if err != nil {
			if errors.Is(err, objstore.ErrUnsupported) {
				blocked(ex, unverifiable(objstore.CapabilityListObjectVersions))
				return
			}
			retry(ex, err)
			return
		}
		if len(versions) > 0 && !lc.Supports(objstore.CapabilityDeleteObjectVersion) {
			blocked(ex, missingCapability(objstore.CapabilityDeleteObjectVersion))
			return
		}
		// Every version is checked before any of them is removed, so a locked
		// version never leaves a half-reclaimed object behind.
		for _, v := range versions {
			if v.VersionID == "" {
				// A listed version that cannot be addressed must not be
				// guessed at: deleting the wrong version is irreversible.
				blocked(ex, fmt.Errorf(
					"%w: the provider listed a version without a version id",
					ErrCapabilityMissing))
				return
			}
			locked, err := versionLocked(ctx, lc, o.ObjectKey, v.VersionID)
			if err != nil {
				retry(ex, err)
				return
			}
			if locked {
				blocked(ex, ErrObjectLocked)
				return
			}
		}
		for _, v := range versions {
			if err := lc.DeleteObjectVersion(ctx, o.ObjectKey, v.VersionID); err != nil {
				if errors.Is(err, objstore.ErrUnsupported) {
					blocked(ex, missingCapability(objstore.CapabilityDeleteObjectVersion))
					return
				}
				retry(ex, err)
				return
			}
		}
	} else {
		// The provider cannot enumerate versions, so at most the current
		// version can be removed. That alone is never proof of a complete
		// deletion, which is why the verification below is mandatory.
		if !lc.Supports(objstore.CapabilityDeleteObject) {
			blocked(ex, missingCapability(objstore.CapabilityDeleteObject))
			return
		}
		if err := lc.DeleteObject(ctx, o.ObjectKey); err != nil {
			if errors.Is(err, objstore.ErrUnsupported) {
				blocked(ex, missingCapability(objstore.CapabilityDeleteObject))
				return
			}
			retry(ex, err)
			return
		}
	}
	e.verify(ctx, lc, o, ex)
}

// verify confirms that no version of the object remains.
func (e *Executor) verify(
	ctx context.Context,
	lc objstore.Lifecycle,
	o *e2eestore.AttachmentObject,
	ex *Execution,
) {
	if !lc.Supports(objstore.CapabilityDeleteVerification) {
		blocked(ex, unverifiable(objstore.CapabilityDeleteVerification))
		return
	}
	if err := lc.VerifyDeleted(ctx, o.ObjectKey); err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			blocked(ex, unverifiable(objstore.CapabilityDeleteVerification))
			return
		}
		retry(ex, err)
		return
	}
	ex.Outcome = OutcomeCompleted
	ex.Verified = true
}

// deleteVersion removes exactly one recorded version.
func (e *Executor) deleteVersion(
	ctx context.Context,
	lc objstore.Lifecycle,
	o *e2eestore.AttachmentObject,
	task *e2eestore.AttachmentDeleteTask,
	ex *Execution,
) {
	if task.TargetVersionID == "" {
		blocked(ex, ErrTargetVersionRequired)
		return
	}
	if !lc.Supports(objstore.CapabilityDeleteObjectVersion) {
		blocked(ex, missingCapability(objstore.CapabilityDeleteObjectVersion))
		return
	}
	locked, err := versionLocked(ctx, lc, o.ObjectKey, task.TargetVersionID)
	if err != nil {
		retry(ex, err)
		return
	}
	if locked {
		blocked(ex, ErrObjectLocked)
		return
	}
	if err := lc.DeleteObjectVersion(ctx, o.ObjectKey, task.TargetVersionID); err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			blocked(ex, missingCapability(objstore.CapabilityDeleteObjectVersion))
			return
		}
		retry(ex, err)
		return
	}
	if !lc.Supports(objstore.CapabilityListObjectVersions) {
		blocked(ex, unverifiable(objstore.CapabilityListObjectVersions))
		return
	}
	versions, err := lc.ListObjectVersions(ctx, o.ObjectKey)
	if err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			blocked(ex, unverifiable(objstore.CapabilityListObjectVersions))
			return
		}
		retry(ex, err)
		return
	}
	for _, v := range versions {
		if v.VersionID == task.TargetVersionID {
			retry(ex, ErrStillPresent)
			return
		}
	}
	ex.Outcome = OutcomeCompleted
	ex.Verified = true
}

// abortUpload discards one unfinished multipart upload and its parts.
func (e *Executor) abortUpload(
	ctx context.Context,
	lc objstore.Lifecycle,
	o *e2eestore.AttachmentObject,
	task *e2eestore.AttachmentDeleteTask,
	ex *Execution,
) {
	if task.TargetUploadID == "" {
		blocked(ex, ErrTargetUploadRequired)
		return
	}
	if !lc.Supports(objstore.CapabilityAbortMultipartUpload) {
		blocked(ex, missingCapability(objstore.CapabilityAbortMultipartUpload))
		return
	}
	if err := lc.AbortMultipartUpload(ctx, task.TargetUploadID, o.ObjectKey); err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			blocked(ex, missingCapability(objstore.CapabilityAbortMultipartUpload))
			return
		}
		retry(ex, err)
		return
	}
	if !lc.Supports(objstore.CapabilityListMultipartUploads) {
		blocked(ex, unverifiable(objstore.CapabilityListMultipartUploads))
		return
	}
	uploads, err := lc.ListMultipartUploads(ctx, o.ObjectKey)
	if err != nil {
		if errors.Is(err, objstore.ErrUnsupported) {
			blocked(ex, unverifiable(objstore.CapabilityListMultipartUploads))
			return
		}
		retry(ex, err)
		return
	}
	for _, u := range uploads {
		if u.UploadID == task.TargetUploadID {
			retry(ex, ErrStillPresent)
			return
		}
	}
	ex.Outcome = OutcomeCompleted
	ex.Verified = true
}

// Lock is the distributed coordination the collector needs.
//
// It matches the shape of the existing cron locker, so internal/tools/cron can
// be reused as is and no new coordination service is introduced.
type Lock interface {
	ExecuteWithLock(ctx context.Context, taskName string, task func())
}

const (
	// defaultTaskBatch is how many due tasks one pass considers.
	defaultTaskBatch = 64
	// maxTaskBatch bounds one pass, so a backlog cannot monopolize a worker.
	maxTaskBatch = 512
	// gcLockName is the coordination key of one pass.
	gcLockName = "attachment-gc"
	// defaultSweepInterval is the periodic reconciliation interval. It is one
	// ticker for the whole worker: no attachment ever gets a timer of its own.
	defaultSweepInterval = 5 * time.Minute
)

// RunReport is the outcome of one pass over the due tasks.
type RunReport struct {
	Considered    int
	Completed     int
	Retried       int
	Blocked       int
	Skipped       int
	Errors        int
	ReleasedBytes int64
}

// Worker runs persisted delete tasks.
//
// It holds no task state of its own: every pass reads the due tasks from the
// store, so a restart continues where the previous process stopped.
type Worker struct {
	manager  *Manager
	executor *Executor
	store    e2eestore.AttachmentStore
	logger   Logger
	lock     Lock
	batch    int
	now      func() int64
	wake     chan struct{}
}

// NewWorker returns a worker. A nil logger discards, a nil lock runs without
// distributed coordination, and a nil now uses the wall clock.
func NewWorker(
	manager *Manager,
	executor *Executor,
	store e2eestore.AttachmentStore,
	logger Logger,
	lock Lock,
	now func() int64,
) *Worker {
	if logger == nil {
		logger = NopLogger{}
	}
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &Worker{
		manager:  manager,
		executor: executor,
		store:    store,
		logger:   logger,
		lock:     lock,
		batch:    defaultTaskBatch,
		now:      now,
		wake:     make(chan struct{}, 1),
	}
}

// Wake asks the worker to run a pass as soon as possible.
//
// It is what makes the collector event-driven as well as periodic: a message
// queue notification wakes it, and the periodic sweep reconciles whatever the
// notification missed. A pending wake is not queued twice.
func (w *Worker) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Start runs passes until ctx is done.
//
// One ticker drives the whole worker. It never creates a timer per attachment.
func (w *Worker) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultSweepInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.runLocked(ctx, "sweep")
		case <-w.wake:
			w.runLocked(ctx, "wake")
		}
	}
}

func (w *Worker) runLocked(ctx context.Context, why string) {
	run := func() {
		report, err := w.RunDueTasks(ctx, w.batch)
		if err != nil {
			w.logger.Error(ctx, "attachment gc: task pass failed", err, "why", why)
			return
		}
		w.logger.Info(ctx, "attachment gc: task pass finished",
			"why", why,
			"considered", report.Considered,
			"completed", report.Completed,
			"retried", report.Retried,
			"blocked", report.Blocked,
			"skipped", report.Skipped,
			"errors", report.Errors,
			"releasedBytes", report.ReleasedBytes)
	}
	if w.lock == nil {
		run()
		return
	}
	w.lock.ExecuteWithLock(ctx, gcLockName, run)
}

// RunDueTasks executes the persisted tasks that are due now.
func (w *Worker) RunDueTasks(ctx context.Context, limit int) (RunReport, error) {
	if limit <= 0 {
		limit = defaultTaskBatch
	}
	if limit > maxTaskBatch {
		limit = maxTaskBatch
	}
	tasks, err := w.manager.ListDueTasks(ctx, limit)
	if err != nil {
		return RunReport{}, err
	}
	report := RunReport{Considered: len(tasks)}
	for _, task := range tasks {
		outcome, released, err := w.runOne(ctx, task)
		if err != nil {
			report.Errors++
			w.logger.Error(ctx, "attachment gc: task failed", err,
				"taskID", task.TaskID, "objectID", task.ObjectID)
			continue
		}
		switch outcome {
		case OutcomeCompleted:
			report.Completed++
			report.ReleasedBytes += released
		case OutcomeRetry:
			report.Retried++
		case OutcomeBlocked:
			report.Blocked++
		default:
			report.Skipped++
		}
	}
	return report, nil
}

func (w *Worker) runOne(
	ctx context.Context,
	task *e2eestore.AttachmentDeleteTask,
) (Outcome, int64, error) {
	// The object record is what names the object key. Without it nothing may
	// be deleted, and no retry can succeed, so the task is parked for an
	// operator instead of being retried until it dead-letters on its own.
	if _, err := w.store.GetObject(ctx, task.ObjectID); err != nil {
		if errors.Is(err, e2eestore.ErrNotFound) {
			cause := fmt.Errorf("%w: %s", ErrObjectRecordMissing, task.ObjectID)
			w.logger.Error(ctx, "attachment gc: task without an object record", cause,
				"taskID", task.TaskID, "objectID", task.ObjectID)
			if derr := w.manager.DeadLetterTask(ctx, task.TaskID, cause); derr != nil {
				return OutcomeUnspecified, 0, derr
			}
			return OutcomeBlocked, 0, nil
		}
		if abandonErr := w.manager.AbandonTask(ctx, task.TaskID, err); abandonErr != nil {
			return OutcomeUnspecified, 0, fmt.Errorf("read object: %w (abandon: %v)", err, abandonErr)
		}
		return OutcomeRetry, 0, nil
	}

	started, err := w.manager.BeginTask(ctx, task.TaskID)
	if err != nil {
		if errors.Is(err, ErrDeadLetter) {
			return OutcomeUnspecified, 0, nil
		}
		if errors.Is(err, ErrReclaimBlockedByReferences) {
			// A valid reference appeared after the review. The task must not
			// consume an attempt and must not back off: it stays due, and a
			// later pass reads the authoritative reference set again. Consuming
			// an attempt here would dead-letter a task that can still succeed.
			w.logger.Info(ctx, "attachment gc: physical deletion refused, a valid reference exists",
				"taskID", task.TaskID, "objectID", task.ObjectID)
			return OutcomeUnspecified, 0, nil
		}
		// The attempt must still be counted, otherwise a task that can never
		// start stays due forever and is retried on every pass.
		if abandonErr := w.manager.AbandonTask(ctx, task.TaskID, err); abandonErr != nil {
			return OutcomeUnspecified, 0, fmt.Errorf("begin task: %w (abandon: %v)", err, abandonErr)
		}
		w.logger.Error(ctx, "attachment gc: task could not be started", err,
			"taskID", task.TaskID, "objectID", task.ObjectID)
		return OutcomeRetry, 0, nil
	}

	ex := w.executor.Execute(ctx, started)
	switch ex.Outcome {
	case OutcomeCompleted:
		if err := w.manager.CompleteTask(ctx, started.TaskID, ex.Verified); err != nil {
			return OutcomeUnspecified, 0, err
		}
		return OutcomeCompleted, w.releaseUsage(ctx, ex.Object), nil
	case OutcomeBlocked:
		origin := e2eestore.AttachmentReclaimOriginUnspecified
		if ex.Object != nil {
			origin = ex.Object.ReclaimOrigin
		}
		w.logger.Error(ctx, "attachment gc: deletion blocked", ex.Cause,
			"taskID", started.TaskID, "objectID", started.ObjectID)
		if err := w.manager.BlockTask(ctx, started.TaskID, origin, ex.Cause); err != nil {
			return OutcomeUnspecified, 0, err
		}
		return OutcomeBlocked, 0, nil
	default:
		if err := w.manager.FailTask(ctx, started.TaskID, ex.Cause); err != nil {
			return OutcomeUnspecified, 0, err
		}
		return OutcomeRetry, 0, nil
	}
}

// releaseUsage records the capacity a verified deletion freed.
//
// It only ever runs after a verified deletion, so the counter can never claim
// space that is still occupied. A failure here is reported and does not undo
// the deletion.
func (w *Worker) releaseUsage(ctx context.Context, o *e2eestore.AttachmentObject) int64 {
	if o == nil || o.CiphertextLength <= 0 {
		return 0
	}
	day := time.UnixMilli(w.now()).UTC().Format("2006-01-02")
	scopes := []string{"total"}
	if o.OwnerUserID != "" {
		scopes = append(scopes, "user:"+o.OwnerUserID)
	}
	for _, scope := range scopes {
		err := w.store.AddUsage(ctx, &e2eestore.AttachmentUsage{
			Scope:         scope,
			Day:           day,
			ReleasedBytes: o.CiphertextLength,
			ObjectCount:   -1,
		})
		if err != nil {
			w.logger.Error(ctx, "attachment gc: usage release failed", err,
				"scope", scope, "objectID", o.ObjectID)
		}
	}
	return o.CiphertextLength
}
