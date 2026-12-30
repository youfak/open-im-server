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

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/tools/log"
)

// recordAddedUsage records the capacity one completed upload occupies.
//
// It is the counterpart of the collector's release accounting, so a bucket's
// added and released bytes describe the same objects. It runs only after the
// object reached UPLOADED, so an upload that failed, was aborted or was
// compensated never counts.
//
// A failure here is reported and never undoes the upload: the object is
// already durable, and telling a caller that its upload failed while the
// object stays would be worse than a counter that has to be reconciled. The
// counter is a METRIC, never an authority: a quota must be enforced from the
// authoritative object records, never from this bucket alone.
func (s *attachmentServer) recordAddedUsage(ctx context.Context, objectID, ownerUserID string, size, nowMs int64) {
	if size <= 0 {
		return
	}
	day := time.UnixMilli(nowMs).UTC().Format("2006-01-02")
	scopes := []string{"total"}
	if ownerUserID != "" {
		scopes = append(scopes, "user:"+ownerUserID)
	}
	for _, scope := range scopes {
		if err := s.store.AddUsage(ctx, &e2eestore.AttachmentUsage{
			Scope:       scope,
			Day:         day,
			AddedBytes:  size,
			ObjectCount: 1,
		}); err != nil {
			log.ZError(ctx, "attachment: usage accounting failed", err,
				"scope", scope, "objectID", objectID)
		}
	}
}
