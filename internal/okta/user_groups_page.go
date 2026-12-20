package okta

import (
	"context"
	"fmt"
	"net/url"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

const MaxUserGroupsLimit = 200

// UserGroupsPage is one native page, sorted by group name then ID.
// The endpoint supplies a continuation but no count of all memberships.
type UserGroupsPage struct {
	Groups    []Group
	NextAfter string
}

func ValidUserGroupRef(s string) bool {
	return ValidateActor(s) == nil && ValidAppPathID(s)
}

func (r *SDKReader) ListUserGroupsPage(ctx context.Context, id, after string, limit int) (UserGroupsPage, error) {
	if !ValidUserGroupRef(id) || limit < 1 || limit > MaxUserGroupsLimit || (after != "" && !ValidAppAfter(after)) {
		return UserGroupsPage{}, fmt.Errorf("invalid user groups page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	req := r.api.UserResourcesAPI.ListUserGroups(ctx, id).Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return UserGroupsPage{}, ctx.Err()
		}
		return UserGroupsPage{}, tr.wrapErr("list user groups", resp, err)
	}
	next, err := appNextAfter(resp, "/api/v1/users/"+url.PathEscape(id)+"/groups")
	if err != nil || (next != "" && next == after) || items == nil || len(items) > limit {
		return UserGroupsPage{}, fmt.Errorf("invalid user groups page: %w", ErrAPI)
	}
	ws, err := convertAll[sdk.Group, groupWire](items)
	if err != nil {
		return UserGroupsPage{}, fmt.Errorf("decode user groups: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	for _, w := range ws {
		if !validGroupIdentity(w.ID) || seen[w.ID] {
			return UserGroupsPage{}, fmt.Errorf("invalid or duplicate group ID: %w", ErrAPI)
		}
		seen[w.ID] = true
	}
	return UserGroupsPage{Groups: toGroups(ws), NextAfter: next}, nil
}
