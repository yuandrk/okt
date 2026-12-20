package okta

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// ListGroupAppsPage reads exactly one page (limit 1..MaxAppsPageLimit) of the
// apps assigned to a group, using GET /api/v1/groups/{groupId}/apps. It never
// follows a Link: only the validated after token is returned, and only when
// the link stays on the request's own host and path and changes nothing but
// after. Any malformed, null, oversized, duplicate or unsafe item fails the
// whole page closed. The Groups API requires okta.groups.read.
func (r *SDKReader) ListGroupAppsPage(ctx context.Context, groupID, after string, limit int) (AppsPage, error) {
	if !ValidAppPathID(groupID) || limit < 1 || limit > MaxAppsPageLimit || (after != "" && !ValidAppAfter(after)) {
		return AppsPage{}, fmt.Errorf("invalid group apps page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	req := r.api.GroupAPI.ListAssignedApplicationsForGroup(ctx, groupID).Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return AppsPage{}, ctx.Err()
		}
		return AppsPage{}, tr.wrapErr("list group apps", resp, err)
	}
	bad := func() (AppsPage, error) {
		return AppsPage{}, fmt.Errorf("invalid group apps page: %w", ErrAPI)
	}
	next, err := groupPageNextAfter(resp, limit, "/apps", "")
	if err != nil || items == nil || len(items) > limit || (next != "" && next == after) {
		return bad()
	}
	ws, err := convertAll[sdk.ListApplications200ResponseInner, appWire](items)
	if err != nil {
		return AppsPage{}, fmt.Errorf("decode group apps: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	apps := make([]App, 0, len(ws))
	for _, w := range ws {
		if !ValidAppPathID(w.ID) || seen[w.ID] {
			return bad()
		}
		seen[w.ID] = true
		apps = append(apps, App(w))
	}
	sort.Slice(apps, func(i, j int) bool {
		return apps[i].Label < apps[j].Label || (apps[i].Label == apps[j].Label && apps[i].ID < apps[j].ID)
	})
	return AppsPage{Apps: apps, NextAfter: next}, nil
}

// groupPageNextAfter validates the single next cursor for group stats and
// assigned apps. Only after may change; limit and expand may be omitted.
func groupPageNextAfter(resp *sdk.APIResponse, limit int, suffix, expand string) (string, error) {
	if resp == nil || resp.Response == nil || resp.Request == nil || resp.Request.URL == nil {
		return "", errLinkHeader
	}
	base := resp.Request.URL
	var next string
	for _, h := range resp.Header.Values("Link") {
		ls, err := parseLinkHeader(h)
		if err != nil {
			return "", err
		}
		for _, l := range ls {
			if !l.next {
				continue
			}
			u, err := base.Parse(l.target)
			if err != nil || next != "" || u.User != nil || u.Fragment != "" || u.Scheme != base.Scheme ||
				!strings.EqualFold(u.Host, base.Host) || u.EscapedPath() != base.EscapedPath() ||
				!strings.HasSuffix(u.EscapedPath(), suffix) {
				return "", errLinkHeader
			}
			q, err := url.ParseQuery(u.RawQuery)
			if err != nil {
				return "", errLinkHeader
			}
			for k, vs := range q {
				if len(vs) != 1 {
					return "", errLinkHeader
				}
				switch k {
				case "after":
					next = vs[0]
				case "limit":
					if vs[0] != fmt.Sprint(limit) {
						return "", errLinkHeader
					}
				case "expand":
					if expand == "" || vs[0] != expand {
						return "", errLinkHeader
					}
				default:
					return "", errLinkHeader
				}
			}
			if !ValidAppAfter(next) {
				return "", errLinkHeader
			}
		}
	}
	return next, nil
}
