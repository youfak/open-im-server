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
	"time"

	"github.com/openimsdk/open-im-server/v3/pkg/common/config"
	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/discovery"
	"github.com/openimsdk/tools/errs"
	"github.com/openimsdk/tools/log"
	"google.golang.org/grpc"
)

// defaultCallTimeout bounds one attachment RPC when the deployment does not
// configure one.
//
// An object storage call can hang. Without a bound, an attachment request would
// hold a goroutine for as long as the provider stalls, and the attachment
// domain would be able to exhaust the process it shares with the key service.
const defaultCallTimeout = 30 * time.Second

// isolatedServer guards the attachment RPCs so that a failure in this domain
// cannot take down the process it shares with the key service (ADR 0010).
//
// It guards two things the shared gRPC middleware cannot:
//
//   - a panic raised inside a goroutine the handler started;
//   - a handler that never returns because the object storage stalled.
//
// The panic value is deliberately not logged: it could carry an identifier or a
// provider payload, and the attachment domain must never write anything about
// an attachment into a log line.
type isolatedServer struct {
	*attachmentServer
	timeout time.Duration
	budget  *domainBudget
}

// resolveCallTimeout returns the bound of one attachment call.
func resolveCallTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultCallTimeout
	}
	return timeout
}

func newIsolatedServer(inner *attachmentServer, timeout time.Duration, budget *domainBudget) *isolatedServer {
	if budget == nil {
		budget = newDomainBudget(config.Attachment{})
	}
	return &isolatedServer{
		attachmentServer: inner,
		timeout:          resolveCallTimeout(timeout),
		budget:           budget,
	}
}

func (s *isolatedServer) guard(ctx context.Context, method string, call func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.ZError(ctx, "attachment rpc panicked", errs.New("attachment rpc panicked in "+method).Wrap(), "method", method)
			err = errs.New("attachment: the request failed unexpectedly").Wrap()
		}
	}()
	// The domain's own budget comes before anything else: a call that is
	// refused here must not reach the object storage at all.
	release, err := s.budget.acquire()
	if err != nil {
		return err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return call(ctx)
}

func (s *isolatedServer) InitiateE2EEUpload(ctx context.Context, req *pbattachment.InitiateE2EEUploadReq) (*pbattachment.InitiateE2EEUploadResp, error) {
	var resp *pbattachment.InitiateE2EEUploadResp
	err := s.guard(ctx, "InitiateE2EEUpload", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.InitiateE2EEUpload(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) SignE2EEUploadParts(ctx context.Context, req *pbattachment.SignE2EEUploadPartsReq) (*pbattachment.SignE2EEUploadPartsResp, error) {
	var resp *pbattachment.SignE2EEUploadPartsResp
	err := s.guard(ctx, "SignE2EEUploadParts", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.SignE2EEUploadParts(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) CompleteE2EEUpload(ctx context.Context, req *pbattachment.CompleteE2EEUploadReq) (*pbattachment.CompleteE2EEUploadResp, error) {
	var resp *pbattachment.CompleteE2EEUploadResp
	err := s.guard(ctx, "CompleteE2EEUpload", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.CompleteE2EEUpload(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) AbortE2EEUpload(ctx context.Context, req *pbattachment.AbortE2EEUploadReq) (*pbattachment.AbortE2EEUploadResp, error) {
	var resp *pbattachment.AbortE2EEUploadResp
	err := s.guard(ctx, "AbortE2EEUpload", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.AbortE2EEUpload(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) GetE2EEAttachmentURL(ctx context.Context, req *pbattachment.GetE2EEAttachmentURLReq) (*pbattachment.GetE2EEAttachmentURLResp, error) {
	var resp *pbattachment.GetE2EEAttachmentURLResp
	err := s.guard(ctx, "GetE2EEAttachmentURL", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.GetE2EEAttachmentURL(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) ListAttachmentLifecycleEvents(ctx context.Context, req *pbattachment.ListAttachmentLifecycleEventsReq) (*pbattachment.ListAttachmentLifecycleEventsResp, error) {
	var resp *pbattachment.ListAttachmentLifecycleEventsResp
	err := s.guard(ctx, "ListAttachmentLifecycleEvents", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.ListAttachmentLifecycleEvents(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *isolatedServer) BindE2EEAttachments(ctx context.Context, req *pbattachment.BindE2EEAttachmentsReq) (*pbattachment.BindE2EEAttachmentsResp, error) {
	var resp *pbattachment.BindE2EEAttachmentsResp
	err := s.guard(ctx, "BindE2EEAttachments", func(c context.Context) error {
		var e error
		resp, e = s.attachmentServer.BindE2EEAttachments(c, req)
		return e
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// Mount registers the attachment domain inside a process that already serves
// another domain, and reports whether it was registered.
//
// It never fails the process. The attachment domain must not be able to take
// the key service down with it (ADR 0010), so a deployment that cannot assemble
// the domain registers nothing: a caller then receives UNIMPLEMENTED instead of
// a success that would imply the operation happened, and the failure is logged.
// A deployment that does not offer E2EE attachments registers nothing either.
//
// It registers no health service: the host process already has one, and a
// second registration on the same gRPC server is a duplicate.
func Mount(ctx context.Context, cfg *Config, client discovery.SvcDiscoveryRegistry, server grpc.ServiceRegistrar) bool {
	if cfg == nil {
		log.ZError(ctx, "attachment mount: no configuration", errs.New("attachment mount: nil configuration").Wrap())
		return false
	}
	if !cfg.RpcConfig.Enabled {
		log.ZInfo(ctx, "attachment rpc not mounted (the deployment does not offer encrypted attachments)")
		return false
	}
	if err := start(ctx, cfg, client, server, true, false); err != nil {
		log.ZError(ctx, "attachment mount failed; the attachment domain is NOT registered and the process keeps serving its other domains", err)
		return false
	}
	log.ZInfo(ctx, "attachment rpc mounted", "callTimeout", resolveCallTimeout(cfg.RpcConfig.CallTimeout))
	return true
}
