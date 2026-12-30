package attachment

import (
	"context"

	pbattachment "github.com/openimsdk/protocol/attachment"
	"github.com/openimsdk/tools/errs"
)

// ListAttachmentLifecycleEvents is deliberately not served yet.
//
// The protocol delivers an event only to the devices that may see the object.
// The persisted stream is global, so serving it unfiltered would disclose
// object references, conversation identifiers and sequence numbers of every
// account to any authenticated caller, and filtering a page without a
// per-object visibility decision would silently drop events a device still
// has to apply.
//
// Refusing is the honest answer: a caller must never receive a success that
// implies the operation happened.
func (s *attachmentServer) ListAttachmentLifecycleEvents(
	ctx context.Context,
	req *pbattachment.ListAttachmentLifecycleEventsReq,
) (*pbattachment.ListAttachmentLifecycleEventsResp, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if _, err := caller(ctx); err != nil {
		return nil, err
	}
	return nil, errs.New("attachment: per-device lifecycle event filtering is not implemented; refusing to serve an unfiltered stream").Wrap()
}
