package okta

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// AppUser is the minimal view of a user assigned to an app. It omits email, name,
// app-specific profile and credentials.
type AppUser struct {
	ID string `json:"id"`
	// Login is the Okta login (profile.login of the embedded user, requested
	// with expand=user). It is NOT credentials.userName, which is the
	// app-side username and may differ.
	Login string `json:"login"`
	// Status is the Okta user status (ACTIVE, SUSPENDED, ...), from the
	// embedded user.
	Status string `json:"status"`
	// Scope is ScopeUser (assigned directly) or ScopeGroup (via a group).
	Scope string `json:"scope"`
	// AssignedAt is the assignment's created time when Okta reports it (zero
	// otherwise). It is not part of the `app members` result.
	AssignedAt time.Time `json:"-"`
}

// AppUsers is a bounded read of an app's user assignments.
type AppUsers struct {
	// Users holds at most the requested maximum, sorted by login then id.
	// When NextAfter is nonempty, which users were kept is up to Okta's order.
	Users     []AppUser
	NextAfter string
}

// AppGroupAssignments is a bounded read of the groups assigned to an app.
type AppGroupAssignments struct {
	// Groups holds at most the requested maximum, sorted by name then id.
	// Name comes from expand=group (no per-group lookups) and may be empty.
	Groups    []Group
	NextAfter string
}

type appUserListWire struct {
	ID       string     `json:"id"`
	Scope    string     `json:"scope"`
	Created  *time.Time `json:"created"`
	Embedded struct {
		User *struct {
			Status  string `json:"status"`
			Profile struct {
				Login string `json:"login"`
			} `json:"profile"`
		} `json:"user"`
	} `json:"_embedded"`
}

type appGroupListWire struct {
	ID       string `json:"id"`
	Embedded struct {
		Group *struct {
			Profile struct {
				Name string `json:"name"`
			} `json:"profile"`
		} `json:"group"`
	} `json:"_embedded"`
}

// Assignment IDs are opaque strings in the management schema; no prefix,
// alphabet or fixed length is specified. App IDs also occupy one path segment.
func validAssignmentID(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

// ValidAppPathID rejects unsafe path segments without requiring an ID prefix.
func ValidAppPathID(s string) bool {
	return validAssignmentID(s) && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// ValidAppAfter accepts bounded opaque query values, never URLs to fetch.
func ValidAppAfter(s string) bool {
	if len(s) == 0 || len(s) > 1024 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

// appListPage limits both source items and requests; short or empty Okta
// pages cannot make one CLI invocation scan an unbounded number of pages.
func appListPage[T any](ctx context.Context, op, appID, kind, after string, max int, fetch func(context.Context, string, int32) ([]T, *sdk.APIResponse, error)) ([]T, string, error) {
	if max < 1 || max > 1000 || !ValidAppPathID(appID) || (kind == "groups" && max < 20) || (after != "" && !ValidAppAfter(after)) {
		return nil, "", fmt.Errorf("%s: %w: invalid page request", op, ErrAPI)
	}
	var raw []T
	seen := map[string]bool{after: true}
	n := min(max, pageSize) // Never change the native limit paired with an after cursor.
	for page := 0; page < max/n; page++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}

		pctx, tr := traceCall(ctx)
		items, resp, err := fetch(pctx, after, int32(n))
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, "", cerr
			}
			return nil, "", tr.wrapErr(op, resp, err)
		}
		if len(items) > n {
			return nil, "", fmt.Errorf("%s: %w: oversized source page", op, ErrAPI)
		}
		raw = append(raw, items...)
		next, err := appNextAfter(resp, "/api/v1/apps/"+url.PathEscape(appID)+"/"+kind)
		if err != nil || (next != "" && seen[next]) {
			return nil, "", fmt.Errorf("%s: %w: invalid next link", op, ErrAPI)
		}
		after = next
		if after == "" || len(raw) == max {
			break
		}
		seen[after] = true
	}
	return raw, after, nil
}

func appNextAfter(resp *sdk.APIResponse, path string) (string, error) {
	if resp == nil || resp.Response == nil || resp.Request == nil || resp.Request.URL == nil {
		return "", errLinkHeader
	}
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
			base := resp.Request.URL
			u, err := base.Parse(l.target)
			if err != nil || u.User != nil || u.Fragment != "" || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) || u.EscapedPath() != path || next != "" {
				return "", errLinkHeader
			}
			// The SDK reconstructs the known GET. Never load a Link URL or
			// silently discard an unfamiliar filter/change of page size.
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
				case "expand", "limit":
					if vs[0] != base.Query().Get(k) {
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

func errMalformed(op string) error {
	return fmt.Errorf("%s: %w: malformed item (empty id or missing embedded object)", op, ErrAPI)
}

func errDuplicate(op string) error {
	return fmt.Errorf("%s: %w: duplicate ID across pages (inconsistent read)", op, ErrAPI)
}

// ListAppUsers reads at most max (>= 1) user assignments of the app in one bounded page. Each assignment's Okta login and status come from
// expand=user, so no extra calls per user are made.
func (r *SDKReader) ListAppUsers(ctx context.Context, appID, after string, max int) (AppUsers, error) {
	const op = "list app users"
	raw, next, err := appListPage(ctx, op, appID, "users", after, max, func(ctx context.Context, after string, limit int32) ([]sdk.AppUser, *sdk.APIResponse, error) {
		req := r.api.ApplicationUsersAPI.ListApplicationUsers(ctx, appID).Expand("user").Limit(limit)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	if err != nil {
		return AppUsers{}, err
	}
	ws, err := convertAll[sdk.AppUser, appUserListWire](raw)
	if err != nil {
		return AppUsers{}, fmt.Errorf("decode app users: %w", err)
	}
	ids := make(map[string]struct{}, len(ws))
	for _, w := range ws {
		if !validAssignmentID(w.ID) || w.Embedded.User == nil {
			return AppUsers{}, errMalformed(op)
		}
		if w.Scope != ScopeUser && w.Scope != ScopeGroup {
			return AppUsers{}, fmt.Errorf("%s: %w: invalid assignment scope", op, ErrAPI)
		}
		if _, dup := ids[w.ID]; dup {
			return AppUsers{}, errDuplicate(op)
		}
		ids[w.ID] = struct{}{}
	}
	out := AppUsers{NextAfter: next}
	out.Users = make([]AppUser, len(ws))
	for i, w := range ws {
		out.Users[i] = AppUser{ID: w.ID, Login: w.Embedded.User.Profile.Login, Status: w.Embedded.User.Status, Scope: w.Scope}
		if w.Created != nil {
			out.Users[i].AssignedAt = w.Created.UTC()
		}
	}
	sort.Slice(out.Users, func(i, j int) bool {
		a, b := out.Users[i], out.Users[j]
		return a.Login < b.Login || (a.Login == b.Login && a.ID < b.ID)
	})
	return out, nil
}

// ListAppGroupAssignments reads at most max (>= 20) groups assigned to the app
// from the requested source page. Names come from expand=group, so no GetGroup calls.
func (r *SDKReader) ListAppGroupAssignments(ctx context.Context, appID, after string, max int) (AppGroupAssignments, error) {
	const op = "list app groups"
	raw, next, err := appListPage(ctx, op, appID, "groups", after, max, func(ctx context.Context, after string, limit int32) ([]sdk.ApplicationGroupAssignment, *sdk.APIResponse, error) {
		req := r.api.ApplicationGroupsAPI.ListApplicationGroupAssignments(ctx, appID).Expand("group").Limit(limit)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	if err != nil {
		return AppGroupAssignments{}, err
	}
	ws, err := convertAll[sdk.ApplicationGroupAssignment, appGroupListWire](raw)
	if err != nil {
		return AppGroupAssignments{}, fmt.Errorf("decode app groups: %w", err)
	}
	ids := make(map[string]struct{}, len(ws))
	for _, w := range ws {
		if !validAssignmentID(w.ID) || w.Embedded.Group == nil {
			return AppGroupAssignments{}, errMalformed(op)
		}
		if _, dup := ids[w.ID]; dup {
			return AppGroupAssignments{}, errDuplicate(op)
		}
		ids[w.ID] = struct{}{}
	}
	out := AppGroupAssignments{NextAfter: next}
	out.Groups = make([]Group, len(ws))
	for i, w := range ws {
		out.Groups[i] = Group{ID: w.ID, Name: w.Embedded.Group.Profile.Name}
	}
	sort.Slice(out.Groups, func(i, j int) bool {
		a, b := out.Groups[i], out.Groups[j]
		return a.Name < b.Name || (a.Name == b.Name && a.ID < b.ID)
	})
	return out, nil
}
