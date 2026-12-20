package okta

import (
	"context"
	"fmt"
	"sort"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxAppsPageLimit is the largest page `apps` may request.
const MaxAppsPageLimit = 200

// AppStatuses is the allowlist for `apps --status`. The Okta filter is built
// only from these constants.
var AppStatuses = []string{"ACTIVE", "INACTIVE"}

// ValidAppStatus reports whether s is exactly one of AppStatuses.
func ValidAppStatus(s string) bool {
	for _, v := range AppStatuses {
		if s == v {
			return true
		}
	}
	return false
}

// AppsPage is one native page, sorted by label then ID.
type AppsPage struct {
	Apps      []App
	NextAfter string
}

// ListAppsPage reads exactly one page of apps. query is Okta's q (prefix
// match on label/name); status is "" or an allowlisted status. It never
// follows a Link: only the decoded after token is returned.
func (r *SDKReader) ListAppsPage(ctx context.Context, query, status, after string, limit int) (AppsPage, error) {
	if (status != "" && !ValidAppStatus(status)) || limit < 1 || limit > MaxAppsPageLimit || (after != "" && !ValidAppAfter(after)) {
		return AppsPage{}, fmt.Errorf("invalid apps page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	req := r.api.ApplicationAPI.ListApplications(ctx).Limit(int32(limit))
	if query != "" {
		req = req.Q(query)
	}
	if status != "" {
		req = req.Filter(`status eq "` + status + `"`)
	}
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return AppsPage{}, ctx.Err()
		}
		return AppsPage{}, tr.wrapErr("list apps", resp, err)
	}
	next, has, err := nextCursor(resp)
	if err != nil || items == nil || len(items) > limit || (has && (!ValidAppAfter(next) || next == after)) {
		return AppsPage{}, fmt.Errorf("invalid apps page: %w", ErrAPI)
	}
	ws, err := convertAll[sdk.ListApplications200ResponseInner, appWire](items)
	if err != nil {
		return AppsPage{}, fmt.Errorf("decode apps: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	apps := make([]App, 0, len(ws))
	for _, w := range ws {
		if !validGroupIdentity(w.ID) || seen[w.ID] {
			return AppsPage{}, fmt.Errorf("invalid or duplicate app ID: %w", ErrAPI)
		}
		seen[w.ID] = true
		apps = append(apps, App(w))
	}
	sort.Slice(apps, func(i, j int) bool {
		return apps[i].Label < apps[j].Label || (apps[i].Label == apps[j].Label && apps[i].ID < apps[j].ID)
	})
	return AppsPage{Apps: apps, NextAfter: next}, nil
}
