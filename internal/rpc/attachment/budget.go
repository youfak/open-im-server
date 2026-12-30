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
	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/stability/ratelimit"
	"github.com/openimsdk/tools/stability/ratelimit/bbr"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// defaultMaxConcurrent bounds how many attachment calls may be in flight when
// the deployment does not configure a ceiling.
//
// The attachment domain shares its process with the key service (ADR 0010), so
// it must never be able to occupy the whole process: an object storage that
// stalls would otherwise hold every goroutine the process has.
const defaultMaxConcurrent = 64

// domainBudget is the attachment domain's OWN budget inside the process it
// shares with the key service.
//
// The process-wide rate limiter and circuit breaker of the host process no
// longer count this domain's calls (see startrpc.ExcludeFromSharedBudget), so
// this budget is what keeps the domain bounded. The in-flight ceiling is
// therefore never switched off: a deployment that configures nothing still gets
// the reviewed default rather than an unlimited domain.
type domainBudget struct {
	inflight chan struct{}
	limiter  ratelimit.Limiter
}

// newDomainBudget builds the budget of one attachment domain.
func newDomainBudget(cfg config.Attachment) *domainBudget {
	limit := cfg.MaxConcurrent
	if limit <= 0 {
		limit = defaultMaxConcurrent
	}
	b := &domainBudget{inflight: make(chan struct{}, limit)}
	if cfg.RateLimiter.Enable {
		b.limiter = bbr.NewBBRLimiter(
			bbr.WithWindow(cfg.RateLimiter.Window),
			bbr.WithBucket(cfg.RateLimiter.Bucket),
			bbr.WithCPUThreshold(cfg.RateLimiter.CPUThreshold),
		)
	}
	return b
}

// BudgetExemptMethodPrefix is the full-method prefix of this domain.
//
// The process entry declares it to startrpc.ExcludeFromSharedBudget once the
// domain reported that it was mounted, so that attachment traffic and key
// service traffic no longer spend the same process-wide budget.
func BudgetExemptMethodPrefix() string {
	return "/" + pbattachment.AttachmentService_ServiceDesc.ServiceName + "/"
}

// acquire reserves one slot of the domain budget and returns its release.
//
// A full ceiling is refused immediately instead of being queued: a queued call
// would hold a goroutine while the object storage is the reason the ceiling is
// full, which is exactly what the ceiling exists to prevent.
func (b *domainBudget) acquire() (func(), error) {
	select {
	case b.inflight <- struct{}{}:
	default:
		return nil, status.Error(codes.ResourceExhausted,
			"attachment: too many concurrent attachment requests, please try again later")
	}
	if b.limiter == nil {
		return func() { <-b.inflight }, nil
	}
	done, err := b.limiter.Allow()
	if err != nil {
		<-b.inflight
		return nil, status.Error(codes.ResourceExhausted,
			"attachment: the attachment request rate limit was exceeded, please try again later")
	}
	return func() {
		done(ratelimit.DoneInfo{})
		<-b.inflight
	}, nil
}
