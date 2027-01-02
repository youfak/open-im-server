package attachment

import (
	"context"
	"strings"

	"github.com/openimsdk/open-im-server/v3/internal/e2eestore"
	"github.com/openimsdk/open-im-server/v3/pkg/rpcli"
	"github.com/openimsdk/open-im-server/v3/pkg/util/conversationutil"
	"github.com/openimsdk/tools/errs"
)

// NewGroupMembership returns the GroupParticipants of a deployment backed by
// the group service.
//
// The group service is the authority on who may read a group (DEC-100), and
// the lookup goes straight to it: a cached member list could still name a user
// that was removed a moment ago, and an authorization decision must not read
// a stale list.
func NewGroupMembership(client *rpcli.GroupClient) GroupParticipants {
	if client == nil {
		return nil
	}
	return &groupServiceMembership{client: client}
}

type groupServiceMembership struct {
	client *rpcli.GroupClient
}

func (g *groupServiceMembership) GroupParticipants(ctx context.Context, groupID string) ([]string, error) {
	if groupID == "" {
		return nil, errs.New("attachment: the request names no group").Wrap()
	}
	return g.client.GetGroupMemberUserIDs(ctx, groupID)
}

// GroupParticipants answers who may currently read a group.
//
// It must be AUTHORITATIVE. A cached member list can still name a user that
// was removed a moment ago, and an authorization decision that reads a stale
// list would keep granting download credentials to somebody who may no longer
// read the conversation. An implementation must therefore read the group
// membership of the server, and it must return an error instead of a guess
// when it cannot answer.
type GroupParticipants interface {
	GroupParticipants(ctx context.Context, groupID string) ([]string, error)
}

// groupIDOf returns the group a group conversation identifier names.
//
// It never parses a single conversation identifier: a user identifier may
// contain the separator, so the two users of a single conversation can never
// be recovered from the identifier alone.
func groupIDOf(conversationID string) (string, bool) {
	if !conversationutil.IsGroupConversationID(conversationID) {
		return "", false
	}
	return strings.TrimPrefix(conversationID, "sg_"), true
}

// membershipAuthorizer is the production MessageAuthorizer.
//
// It answers the one question the reference set cannot answer on its own:
// may this caller still read a conversation of the references it holds?
//
// A reference proves that the caller was a participant when the message was
// bound. A group membership can change afterwards, so a caller that was
// removed from the group must lose the download even though its reference is
// still active. A single conversation has no membership that can change, so
// the reference itself is the evidence and no lookup is needed.
//
// It fails closed in every direction: no oracle, no reference, an empty
// conversation and a lookup that fails all refuse the download.
type membershipAuthorizer struct {
	groups GroupParticipants
	now    func() int64
}

// NewMembershipAuthorizer returns the production download authorizer.
//
// A nil oracle yields an authorizer that refuses every download, so a
// deployment that cannot verify a membership never grants a credential by
// accident.
func NewMembershipAuthorizer(groups GroupParticipants, now func() int64) MessageAuthorizer {
	if now == nil {
		now = func() int64 { return 0 }
	}
	return &membershipAuthorizer{groups: groups, now: now}
}

// AuthorizeAttachmentDownload implements MessageAuthorizer.
func (a *membershipAuthorizer) AuthorizeAttachmentDownload(
	ctx context.Context,
	userID, objectID string,
	refs []*e2eestore.AttachmentReference,
) error {
	if a == nil || a.groups == nil {
		return errs.New("attachment: the group membership cannot be verified; refusing to grant a credential").Wrap()
	}
	if userID == "" {
		return errs.New("attachment: the request carries no user").Wrap()
	}
	now := a.now()
	var firstErr error
	checked := 0
	for _, ref := range refs {
		if ref == nil || ref.UserID != userID || !ref.GrantsAccess(now) {
			continue
		}
		if ref.ConversationID == "" {
			continue
		}
		checked++
		groupID, isGroup := groupIDOf(ref.ConversationID)
		if !isGroup {
			// A single conversation has no membership that can change: the
			// reference the caller holds is the evidence that the caller was a
			// participant when the message was bound.
			return nil
		}
		members, err := a.groups.GroupParticipants(ctx, groupID)
		if err != nil {
			// One conversation that cannot be read must not hide another one
			// that can, so the lookup failure is remembered and the remaining
			// references are still examined.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, member := range members {
			if member == userID {
				return nil
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}
	if checked == 0 {
		return errs.New("attachment: the caller holds no reference that still grants access").Wrap()
	}
	return errs.New("attachment: the caller may no longer read this object").Wrap()
}
