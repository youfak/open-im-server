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

package cron

import (
	"context"
	"fmt"

	"github.com/openimsdk/open-im-server/v3/internal/attachment"
	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/internal/objstore"
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	"github.com/openimsdk/open-im-server/v3/pkg/dbbuild"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
)

// attachmentScanLockName is the coordination key of one periodic sweep.
//
// It is deliberately different from the key the worker uses for a task pass:
// a sweep plans tasks and a pass executes them, and holding one lock must not
// stop the other from making progress.
const attachmentScanLockName = "attachment-gc-scan"

// attachmentGCAssembler builds the collector dependencies.
//
// A deployment uses the Mongo store and the configured S3-compatible adapters.
// A test injects doubles, so the registration rules can be checked without a
// database and without an object store.
type attachmentGCAssembler struct {
	newStore     func(ctx context.Context) (e2eestore.AttachmentStore, error)
	newProviders func(ctx context.Context) (attachment.Providers, error)
}

// defaultAttachmentGCAssembler builds the real dependencies of conf.
func defaultAttachmentGCAssembler(conf *Config) attachmentGCAssembler {
	return attachmentGCAssembler{
		newStore: func(ctx context.Context) (e2eestore.AttachmentStore, error) {
			dbb := dbbuild.NewBuilder(&conf.MongoConfig, &conf.RedisConfig)
			mgocli, err := dbb.Mongo(ctx)
			if err != nil {
				return nil, err
			}
			return e2eestore.NewAttachmentMongo(mgocli.GetDB())
		},
		newProviders: func(context.Context) (attachment.Providers, error) {
			return attachmentGCProviders(conf.AttachmentConfig.GC.Providers)
		},
	}
}

// validateAttachmentGCStorage refuses a collector whose storage configuration
// could strand objects or could delete with a credential that is not its own.
//
// Three rules, all of them about not reclaiming from something the deployment
// never declared:
//
//   - the former cronTask.attachmentGC.providers key is refused instead of
//     being ignored: two sources of storage configuration would let the engine
//     and bucket names drift apart again;
//   - while the attachment upload path is enabled, one collector provider must
//     cover exactly the engine and bucket the uploader writes, otherwise every
//     new object would be unreclaimable;
//   - the collector must not reuse the upload credential: an uploader must not
//     be able to delete and a collector must not be able to upload.
func validateAttachmentGCStorage(cfg config.AttachmentGC, att config.Attachment) error {
	if len(cfg.Providers) > 0 {
		return errs.New("attachment gc: cronTask.attachmentGC.providers moved to openim-attachment.yml (attachment.gc.providers); refusing to run with two sources of storage configuration").Wrap()
	}
	if !att.Enabled {
		// The upload path is off. Historical objects may still have to be
		// reclaimed, so the collector keeps whatever providers it was given.
		return nil
	}
	bucket := att.Minio.Bucket
	if bucket == "" {
		return errs.New("attachment gc: the attachment domain is enabled but names no bucket; refusing to register the collector").Wrap()
	}
	for _, p := range att.GC.Providers {
		if p.Engine != config.AttachmentUploadEngine || p.Bucket != bucket {
			continue
		}
		if p.AccessKeyID != "" && p.AccessKeyID == att.Minio.AccessKeyID && p.SecretAccessKey == att.Minio.SecretAccessKey {
			return errs.New("attachment gc: the collector reuses the upload credential; an uploader must not be able to delete and a collector must not be able to upload").Wrap()
		}
		return nil
	}
	return errs.New("attachment gc: no collector provider covers the current upload storage (engine " +
		config.AttachmentUploadEngine + ", bucket " + bucket +
		"); refusing to register a collector that could never reclaim a new object").Wrap()
}

// attachmentGCProviders turns the configured endpoints into a provider set.
//
// Two entries with the same engine name are refused: the collector looks a
// provider up by the name recorded on the object, so a duplicate name would
// make the choice between two buckets arbitrary.
func attachmentGCProviders(cfgs []config.AttachmentGCProvider) (attachment.Providers, error) {
	set := attachment.ProviderSet{}
	for _, p := range cfgs {
		if p.Engine == "" {
			return nil, errs.New("attachment gc: a provider needs its engine name").Wrap()
		}
		if _, dup := set[p.Engine]; dup {
			return nil, errs.New("attachment gc: duplicate provider engine " + p.Engine).Wrap()
		}
		adapter, err := objstore.NewS3Compatible(objstore.S3Config{
			Engine:          p.Engine,
			Bucket:          p.Bucket,
			Endpoint:        p.Endpoint,
			AccessKeyID:     p.AccessKeyID,
			SecretAccessKey: p.SecretAccessKey,
			SessionToken:    p.SessionToken,
			Region:          p.Region,
		})
		if err != nil {
			return nil, errs.WrapMsg(err, "attachment gc: provider "+p.Engine)
		}
		set[p.Engine] = adapter
	}
	return set, nil
}

// registerAttachmentGC wires the Attachment GC Worker into the cron process.
//
// It is deliberately independent of the chat-record tasks: reclaiming an
// attachment must not stop because an operator changed how long chat records
// are kept.
//
// It refuses to register a collector that could only block and dead-letter
// every task while looking enabled. A provider that cannot prove a complete
// physical deletion must not be the only one configured.
func (c *cronServer) registerAttachmentGC(ctx context.Context, asm attachmentGCAssembler) error {
	cfg := c.config.CronTask.AttachmentGC
	if !cfg.Enable {
		log.ZInfo(ctx, "attachment gc is disabled")
		return nil
	}
	// A collector that could only strand objects, or that would delete with the
	// uploader's credential, must not be registered at all.
	if err := validateAttachmentGCStorage(cfg, c.config.AttachmentConfig); err != nil {
		return err
	}

	store, err := asm.newStore(ctx)
	if err != nil {
		return errs.WrapMsg(err, "attachment gc: build the store")
	}
	providers, err := asm.newProviders(ctx)
	if err != nil {
		return err
	}
	if providers == nil || len(providers.Engines()) == 0 {
		return errs.New("attachment gc is enabled but no object-storage provider is configured; refusing to register the collector").Wrap()
	}

	// A nil retention policy means no forced retention is configured. The
	// group dissolution and account cancellation policies are still an open
	// decision, so nothing here may invent a default (KI-85).
	manager := attachment.NewManager(store, nil, nil)
	executor := attachment.NewExecutor(store, providers)

	complete := false
	for _, r := range executor.Readiness() {
		log.ZInfo(ctx, "attachment gc provider readiness",
			"engine", r.Engine,
			"missing", fmt.Sprint(r.Missing),
			"reclaimsCompletely", r.ReclaimsCompletely)
		if r.ReclaimsCompletely {
			complete = true
		}
	}
	if !complete {
		return errs.New("attachment gc is enabled but no configured provider can prove a complete physical deletion; refusing to register the collector").Wrap()
	}

	scanner := attachment.NewScanner(store, manager, providers, attachment.DefaultLogger{}, nil)
	worker := attachment.NewWorker(manager, executor, store, attachment.DefaultLogger{}, c.locker, nil)

	if cfg.ScanCron != "" {
		limit := cfg.ScanLimit
		orphanIdleMs := cfg.OrphanIdleMs
		prefix := cfg.UploadPrefix
		if _, err := c.cron.AddFunc(cfg.ScanCron, func() {
			c.withLock(ctx, attachmentScanLockName, func() {
				runAttachmentScans(ctx, scanner, limit, orphanIdleMs, prefix)
			})
		}); err != nil {
			return errs.WrapMsg(err, "failed to register the attachment gc sweep")
		}
	}

	// One ticker drives the whole worker; no attachment ever gets a timer of
	// its own. The worker holds no task state, so a restart continues from the
	// persisted tasks.
	go worker.Start(ctx, cfg.SweepInterval)

	log.ZInfo(ctx, "attachment gc registered",
		"providers", fmt.Sprint(providers.Engines()),
		"sweepInterval", cfg.SweepInterval,
		"scanCron", cfg.ScanCron)
	return nil
}

// withLock runs task under the distributed lock when one is configured.
func (c *cronServer) withLock(ctx context.Context, name string, task func()) {
	if c.locker == nil {
		task()
		return
	}
	c.locker.ExecuteWithLock(ctx, name, task)
}

// runAttachmentScans runs every periodic sweep once.
//
// The sweeps only plan: they revoke access, ask the authoritative reviewer and
// persist delete tasks. The worker performs the physical deletion.
func runAttachmentScans(ctx context.Context, scanner *attachment.Scanner, limit int, orphanIdleMs int64, uploadPrefix string) {
	// The destruction sweep runs first: an all-device destruction that is
	// already due must never be masked by a storage-only reclaim in the same
	// pass.
	if report, err := scanner.ScanDestructionDue(ctx, limit); err != nil {
		log.ZError(ctx, "attachment gc: destruction sweep failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: destruction sweep finished",
			"examined", report.Examined, "announced", report.Announced,
			"planned", report.Planned, "blocked", report.Blocked,
			"skipped", report.Skipped, "errors", report.Errors, "tasks", report.Tasks)
	}

	if report, err := scanner.ScanExpired(ctx, limit); err != nil {
		log.ZError(ctx, "attachment gc: expired sweep failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: expired sweep finished",
			"examined", report.Examined, "planned", report.Planned,
			"blocked", report.Blocked, "skipped", report.Skipped,
			"errors", report.Errors, "tasks", report.Tasks)
	}

	if report, err := scanner.ScanInterrupted(ctx, limit); err != nil {
		log.ZError(ctx, "attachment gc: interrupted sweep failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: interrupted sweep finished",
			"examined", report.Examined, "planned", report.Planned,
			"blocked", report.Blocked, "skipped", report.Skipped,
			"errors", report.Errors, "tasks", report.Tasks)
	}

	if report, err := scanner.ScanOrphans(ctx, limit, orphanIdleMs); err != nil {
		log.ZError(ctx, "attachment gc: orphan sweep failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: orphan sweep finished",
			"examined", report.Examined, "planned", report.Planned,
			"blocked", report.Blocked, "skipped", report.Skipped,
			"errors", report.Errors, "tasks", report.Tasks)
	}

	// An empty prefix would enumerate the whole bucket, which a deployment
	// must not get by accident, so the sweep is skipped and said so.
	if uploadPrefix == "" {
		log.ZInfo(ctx, "attachment gc: unfinished-upload sweep skipped because uploadPrefix is empty")
	} else if report, err := scanner.ScanAbandonedUploads(ctx, uploadPrefix, limit); err != nil {
		log.ZError(ctx, "attachment gc: unfinished-upload sweep failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: unfinished-upload sweep finished",
			"examined", report.Examined, "planned", report.Planned,
			"blocked", report.Blocked, "live", report.Live,
			"untracked", report.Untracked, "errors", report.Errors)
	}

	if report, err := scanner.ReconcileReferences(ctx, limit); err != nil {
		log.ZError(ctx, "attachment gc: reference reconciliation failed", err)
	} else {
		log.ZInfo(ctx, "attachment gc: reference reconciliation finished",
			"examined", report.Examined, "drifted", report.Drifted,
			"repaired", report.Repaired, "errors", report.Errors)
	}
}
