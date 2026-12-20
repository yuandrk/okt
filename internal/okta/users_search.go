package okta

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxUserSearchLimit is the largest page ListUsersBySearchPage may request.
const MaxUserSearchLimit = 200

// MaxUserSearchTermBytes bounds the search term.
const MaxUserSearchTermBytes = 128

// MinUserSearchTermRunes applies the contains (co) minimum locally using
// Unicode code points.
const MinUserSearchTermRunes = 3

// SearchUser is one row of a user search: identity and status only. No email
// or other profile attributes.
type SearchUser struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	DisplayName string `json:"display_name,omitempty"`
	Status      string `json:"status"`
}

// UserSearchPage is one native page, sorted by login then ID. The endpoint
// supplies a continuation but no total.
type UserSearchPage struct {
	Users     []SearchUser
	NextAfter string
}

// ValidUserSearchTerm reports whether term is valid UTF-8 of at least 3 code points and at most 128 bytes
// without control characters or leading/trailing whitespace. Quotes,
// backslashes and other Unicode are allowed; they are escaped when the search
// expression is built.
func ValidUserSearchTerm(term string) bool {
	if len(term) > MaxUserSearchTermBytes || !utf8.ValidString(term) || utf8.RuneCountInString(term) < MinUserSearchTermRunes || strings.TrimSpace(term) != term {
		return false
	}
	return strings.IndexFunc(term, unicode.IsControl) < 0
}

// userSearchExpression builds the Okta search expression from the term only
// through a quoted, escaped SCIM string literal.
func userSearchExpression(term string) string {
	lit := quoteSCIM(term)
	return "profile.firstName co " + lit + " or profile.lastName co " + lit +
		" or profile.email co " + lit + " or profile.login co " + lit
}

// ListUsersBySearchPage reads one page (limit 1..200) of users whose first
// name, last name, email or login contains term, using GET /api/v1/users with
// the documented search parameter. It never follows a Link and fails closed on
// any malformed, mismatched or duplicate item. Needs okta.users.read.
func (r *SDKReader) ListUsersBySearchPage(ctx context.Context, term, after string, limit int) (UserSearchPage, error) {
	if !ValidUserSearchTerm(term) || limit < 1 || limit > MaxUserSearchLimit || (after != "" && !ValidAppAfter(after)) {
		return UserSearchPage{}, fmt.Errorf("invalid user search request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	search := userSearchExpression(term)
	req := r.api.UserAPI.ListUsers(ctx).Search(search).Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return UserSearchPage{}, ctx.Err()
		}
		return UserSearchPage{}, tr.wrapErr("search users", resp, err)
	}
	bad := func() (UserSearchPage, error) {
		return UserSearchPage{}, fmt.Errorf("invalid user search page: %w", ErrAPI)
	}
	next, err := userSearchNextAfter(resp, search, limit)
	if err != nil || (next != "" && next == after) || items == nil || len(items) > limit {
		return bad()
	}
	ws, err := convertAll[sdk.User, userWire](items)
	if err != nil {
		return UserSearchPage{}, fmt.Errorf("decode users: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	out := make([]SearchUser, 0, len(ws))
	for _, w := range ws {
		u := toUser(w)
		if w.Profile.DisplayName == "" {
			// Do not retain a separator when only one name was supplied.
			u.DisplayName = strings.TrimSpace(u.DisplayName)
		}
		if !validGroupIdentity(u.ID) || !ValidAppPathID(u.ID) || seen[u.ID] ||
			!validGroupIdentity(u.Login) || !validGroupIdentity(u.Status) {
			return bad()
		}
		seen[u.ID] = true
		out = append(out, SearchUser{ID: u.ID, Login: u.Login, DisplayName: u.DisplayName, Status: u.Status})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Login < out[j].Login || (out[i].Login == out[j].Login && out[i].ID < out[j].ID)
	})
	return UserSearchPage{Users: out, NextAfter: next}, nil
}

// userSearchNextAfter extracts the single rel=next cursor. The link must stay
// on the request's host and path and preserve search and any supplied limit.
func userSearchNextAfter(resp *sdk.APIResponse, search string, limit int) (string, error) {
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
			if err != nil || u.User != nil || u.Fragment != "" || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) || u.EscapedPath() != "/api/v1/users" || next != "" {
				return "", errLinkHeader
			}
			q, err := url.ParseQuery(u.RawQuery)
			if err != nil {
				return "", errLinkHeader
			}
			if _, ok := q["search"]; !ok {
				return "", errLinkHeader
			}
			for k, vs := range q {
				if len(vs) != 1 {
					return "", errLinkHeader
				}
				switch k {
				case "after":
					next = vs[0]
				case "search":
					if vs[0] != search {
						return "", errLinkHeader
					}
				case "limit":
					if vs[0] != strconv.Itoa(limit) {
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
