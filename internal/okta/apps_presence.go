package okta

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// GetAppAssignmentPresence reports whether the app has any visible user or
// group assignment, with no profile data. It sends one bounded app-user request
// (limit=1) and, only when that page is empty, one group-assignment request
// (limit=20, the documented minimum); no expand and no continuation is followed.
//
// true: a valid non-empty page was returned (even if Okta offers a next page).
// false: both complete lists were empty, with no continuation.
// An empty page that advertises a next page is inconclusive and returns ErrAPI,
// as does a malformed or oversized page. It never returns
// (false, nil) on an incomplete read.
func (r *SDKReader) GetAppAssignmentPresence(ctx context.Context, appID string) (bool, error) {
	const op = "get app assignment presence"
	if !ValidAppPathID(appID) {
		return false, fmt.Errorf("%s: %w: invalid app id", op, ErrAPI)
	}
	base := "/api/v1/apps/" + url.PathEscape(appID) + "/"
	users, err := presencePage(ctx, op, base+"users", 1, func(ctx context.Context, limit int32) ([]sdk.AppUser, *sdk.APIResponse, error) {
		return r.api.ApplicationUsersAPI.ListApplicationUsers(ctx, appID).Limit(limit).Execute()
	}, func(u sdk.AppUser) (string, bool) {
		return u.GetId(), u.GetScope() == ScopeUser || u.GetScope() == ScopeGroup
	})
	if err != nil || users {
		return users, err
	}
	return presencePage(ctx, op, base+"groups", 20, func(ctx context.Context, limit int32) ([]sdk.ApplicationGroupAssignment, *sdk.APIResponse, error) {
		return r.api.ApplicationGroupsAPI.ListApplicationGroupAssignments(ctx, appID).Limit(limit).Execute()
	}, func(g sdk.ApplicationGroupAssignment) (string, bool) {
		return g.GetId(), true
	})
}

func presencePage[T any](ctx context.Context, op, path string, limit int,
	fetch func(context.Context, int32) ([]T, *sdk.APIResponse, error),
	identity func(T) (string, bool),
) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("%s: %w", op, err)
	}
	pctx, tr := traceCall(ctx)
	items, resp, err := fetch(pctx, int32(limit))
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return false, fmt.Errorf("%s: %w", op, cerr)
		}
		return false, tr.wrapErr(op, resp, err)
	}
	bad := func(what string) (bool, error) {
		return false, fmt.Errorf("%s: %w: %s", op, ErrAPI, what)
	}
	if resp == nil || resp.Response == nil || resp.StatusCode != http.StatusOK {
		return bad("unexpected response status")
	}
	if items == nil {
		return bad("null response body")
	}
	if len(items) > limit {
		return bad("oversized source page")
	}
	seen := make(map[string]bool, len(items))
	for _, w := range items {
		id, ok := identity(w)
		if !ok || !validAssignmentID(id) || seen[id] {
			return bad("malformed item")
		}
		seen[id] = true
	}
	next, err := appNextAfter(resp, path)
	if err != nil {
		return bad("invalid next link")
	}
	if len(items) > 0 {
		return true, nil
	}
	// Empty page: only a complete list with no continuation proves absence.
	if next != "" {
		return bad("inconclusive empty page")
	}
	return false, nil
}
