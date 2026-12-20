package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxUserAppsLimit is the largest page ListUserAppsPage may request. Each
// item carries an embedded assignment, so the page is kept small.
const MaxUserAppsLimit = 20

// maxUserAppsBody bounds the response bytes decoded locally.
const maxUserAppsBody = 8 << 20

// UserApp is one app a user is assigned to, with the assignment's scope and
// status. Profile and credentials are never read.
type UserApp struct {
	App              App
	Scope            string // ScopeUser or ScopeGroup
	AssignmentStatus string // status of the embedded app user, e.g. ACTIVE
}

// UserAppsPage is one native page, sorted by app label then ID. Inactive apps
// are kept. The endpoint supplies a continuation but no total.
type UserAppsPage struct {
	Apps      []UserApp
	NextAfter string
}

type userAppWire struct {
	appWire
	Embedded struct {
		// Okta documents the assigned app user under _embedded.user (with
		// expand=user/{userId}); only identity, scope and status are decoded.
		User *struct {
			ID     string `json:"id"`
			Scope  string `json:"scope"`
			Status string `json:"status"`
		} `json:"user"`
	} `json:"_embedded"`
}

// ListUserAppsPage reads exactly one page (limit 1..20) of the apps the user
// is assigned to, using GET /api/v1/apps with filter user.id eq "{id}" and
// expand=user/{id}. It never follows a Link and fails closed on any missing,
// mismatched or duplicate item. Needs okta.apps.read.
func (r *SDKReader) ListUserAppsPage(ctx context.Context, userID, after string, limit int) (UserAppsPage, error) {
	if !IsOktaUserID(userID) || limit < 1 || limit > MaxUserAppsLimit || (after != "" && !ValidAppAfter(after)) {
		return UserAppsPage{}, fmt.Errorf("invalid user apps page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	filter := `user.id eq "` + userID + `"`
	expand := "user/" + userID
	req := r.api.ApplicationAPI.ListApplications(ctx).Filter(filter).Expand(expand).Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	_, resp, err := req.Execute()
	bad := func() (UserAppsPage, error) {
		return UserAppsPage{}, fmt.Errorf("invalid user apps page: %w", ErrAPI)
	}
	if ctx.Err() != nil {
		return UserAppsPage{}, ctx.Err()
	}
	var body []byte
	if err != nil {
		// The SDK model cannot hold Okta's flat _embedded.user. Only a
		// confirmed decode failure of a complete HTTP 200 body (the SDK
		// buffers it, then fails in decode) is recovered locally; read
		// errors, cancellation, budgets and non-200 statuses keep their
		// normal mapping. The same single response is used: no new request.
		var ge *sdk.GenericOpenAPIError
		if !errors.As(err, &ge) || resp == nil || resp.Response == nil ||
			resp.StatusCode != http.StatusOK || len(ge.Body()) == 0 {
			return UserAppsPage{}, tr.wrapErr("list user apps", resp, err)
		}
		body = ge.Body()
	} else {
		if resp == nil || resp.Response == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
			return bad()
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxUserAppsBody+1))
		if err != nil {
			return bad()
		}
	}
	next, err := userAppsNextAfter(resp, filter, expand, limit)
	if err != nil || (next != "" && next == after) {
		return bad()
	}
	var ws []userAppWire
	if len(body) > maxUserAppsBody || json.Unmarshal(body, &ws) != nil || ws == nil || len(ws) > limit {
		return bad()
	}
	seen := make(map[string]bool, len(ws))
	apps := make([]UserApp, 0, len(ws))
	for _, w := range ws {
		u := w.Embedded.User
		if !ValidAppPathID(w.ID) || seen[w.ID] || u == nil || u.ID != userID ||
			(u.Scope != ScopeUser && u.Scope != ScopeGroup) || !validGroupIdentity(u.Status) {
			return bad()
		}
		seen[w.ID] = true
		apps = append(apps, UserApp{App: App(w.appWire), Scope: u.Scope, AssignmentStatus: u.Status})
	}
	sort.Slice(apps, func(i, j int) bool {
		a, b := apps[i].App, apps[j].App
		return a.Label < b.Label || (a.Label == b.Label && a.ID < b.ID)
	})
	return UserAppsPage{Apps: apps, NextAfter: next}, nil
}

// userAppsNextAfter extracts the single rel=next cursor. The link must stay on
// the request's host and path and may only change after; filter, expand and
// limit must match the request exactly.
func userAppsNextAfter(resp *sdk.APIResponse, filter, expand string, limit int) (string, error) {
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
			if err != nil || u.User != nil || u.Fragment != "" || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) || u.EscapedPath() != "/api/v1/apps" || next != "" {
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
				case "filter":
					if vs[0] != filter {
						return "", errLinkHeader
					}
				case "expand":
					if vs[0] != expand {
						return "", errLinkHeader
					}
				case "limit":
					if vs[0] != fmt.Sprint(limit) {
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
