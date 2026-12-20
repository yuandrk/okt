package okta

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// GroupRef identifies a group: id, name and Okta group type (OKTA_GROUP,
// APP_GROUP, BUILT_IN).
type GroupRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// GroupMember is the minimal view of a group member. No email, name or other
// profile attributes are ever read into it.
type GroupMember struct {
	ID     string `json:"id"`
	Login  string `json:"login"`
	Status string `json:"status"`
}

// GroupMembers is a bounded read of a group's membership.
type GroupMembers struct {
	// Members holds at most the requested maximum, sorted by login then id.
	// When More is true, which members were kept is up to Okta's order.
	Members []GroupMember
	// More is true when the group has members beyond Members.
	More       bool
	NextCursor string
}

type groupRefWire struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Profile struct {
		Name string `json:"name"`
	} `json:"profile"`
}

func toGroupRef(w groupRefWire) GroupRef {
	return GroupRef{ID: w.ID, Name: w.Profile.Name, Type: w.Type}
}

func (r *SDKReader) GetGroup(ctx context.Context, groupID string) (GroupRef, error) {
	ctx, tr := traceCall(ctx)
	g, resp, err := r.api.GroupAPI.GetGroup(ctx, groupID).Execute()
	if err != nil {
		return GroupRef{}, safeGroupError(tr.wrapErr("get group", resp, err))
	}
	var w groupRefWire
	if err := convert(g, &w); err != nil {
		return GroupRef{}, fmt.Errorf("decode group: %w", err)
	}
	if w.ID != groupID || !validGroupRef(w) {
		return GroupRef{}, fmt.Errorf("invalid group response: %w", ErrAPI)
	}
	return toGroupRef(w), nil
}

func (r *SDKReader) ListGroupsByName(ctx context.Context, query string) ([]GroupRef, error) {
	// The q endpoint is an autocomplete lookup: it cannot paginate. Even a
	// full page with no next link does not establish uniqueness.
	ctx, tr := traceCall(ctx)
	raw, resp, err := r.api.GroupAPI.ListGroups(ctx).Q(query).Limit(pageSize).Execute()
	if err != nil {
		return nil, safeGroupError(tr.wrapErr("list groups", resp, err))
	}
	next, more, err := nextCursor(resp)
	if err != nil || raw == nil || (more && !ValidGroupCursor(next)) {
		return nil, fmt.Errorf("invalid group lookup response; supply the group ID: %w", ErrAPI)
	}
	if more || len(raw) >= pageSize {
		return nil, fmt.Errorf("group name lookup may be incomplete; supply the group ID: %w", ErrAPI)
	}
	ws, err := convertAll[sdk.Group, groupRefWire](raw)
	if err != nil {
		return nil, fmt.Errorf("decode groups: %w", err)
	}
	gs := make([]GroupRef, len(ws))
	ids := map[string]bool{}
	for i, w := range ws {
		if !validGroupRef(w) || ids[w.ID] {
			return nil, fmt.Errorf("invalid group response: %w", ErrAPI)
		}
		ids[w.ID] = true
		gs[i] = toGroupRef(w)
	}
	sort.Slice(gs, func(i, j int) bool {
		return gs[i].Name < gs[j].Name || (gs[i].Name == gs[j].Name && gs[i].ID < gs[j].ID)
	})
	return gs, nil
}

func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Okta error codes and transport messages are untrusted text as well. Keep
// their sentinel classification without sending control characters to a terminal.
type escapedGroupError struct{ cause error }

func (e escapedGroupError) Error() string { return fmt.Sprintf("%q", e.cause.Error()) }
func (e escapedGroupError) Unwrap() error { return e.cause }
func safeGroupError(err error) error {
	if printable(err.Error()) {
		return err
	}
	return escapedGroupError{err}
}

func validGroupRef(w groupRefWire) bool {
	return validGroupIdentity(w.ID)
}

func validGroupIdentity(s string) bool { return s != "" && strings.TrimSpace(s) == s && printable(s) }

// ValidGroupCursor bounds opaque user input and returned tokens without rewriting them.
func ValidGroupCursor(s string) bool {
	return len(s) <= 4096 && strings.TrimSpace(s) != "" && printable(s)
}

// GetGroupMemberTotal requests stats separately: GetGroup does not support expand.
// An exact filtered list may omit groups (e.g. Everyone for group admins).
func (r *SDKReader) GetGroupMemberTotal(ctx context.Context, id string) (*int32, error) {
	ctx, tr := traceCall(ctx)
	groups, resp, err := r.api.GroupAPI.ListGroups(ctx).Filter("id eq " + quoteSCIM(id)).Expand("stats").Limit(2).Execute()
	if err != nil {
		return nil, safeGroupError(tr.wrapErr("get group stats", resp, err))
	}
	_, has, err := nextCursor(resp)
	if err != nil || has || groups == nil || len(groups) > 1 {
		return nil, fmt.Errorf("invalid group stats response: %w", ErrAPI)
	}
	if len(groups) == 0 {
		return nil, nil
	}
	g := groups[0]
	if g.GetId() != id {
		return nil, fmt.Errorf("group stats identity mismatch: %w", ErrAPI)
	}
	if g.Embedded == nil || g.Embedded.Stats == nil {
		return nil, nil
	}
	n := g.Embedded.Stats.UsersCount
	if n != nil && *n < 0 {
		return nil, fmt.Errorf("invalid group member count: %w", ErrAPI)
	}
	return n, nil
}

// groupMemberBatch never follows a Link URL: only its decoded after token is returned.
func (r *SDKReader) groupMemberBatch(ctx context.Context, id, after, search string, n int) ([]GroupMember, string, error) {
	ctx, tr := traceCall(ctx)
	req := r.api.GroupAPI.ListGroupUsers(ctx, id).Limit(int32(n))
	if after != "" {
		req = req.After(after)
	}
	if search != "" {
		req = req.Search(search)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, "", cerr
		}
		return nil, "", safeGroupError(tr.wrapErr("list group members", resp, err))
	}
	next, has, err := nextCursor(resp)
	if err != nil || items == nil || len(items) > n || (has && !ValidGroupCursor(next)) {
		return nil, "", fmt.Errorf("invalid group members page or cursor: %w", ErrAPI)
	}
	members := make([]GroupMember, 0, len(items))
	for _, item := range items {
		m := GroupMember{ID: item.GetId(), Status: item.GetStatus()}
		if item.Profile != nil {
			m.Login = item.Profile.GetLogin()
		}
		if !validGroupIdentity(m.ID) {
			return nil, "", fmt.Errorf("invalid group member: %w", ErrAPI)
		}
		members = append(members, m)
	}
	return members, next, nil
}

// GetGroupMemberMatch performs one narrow, eventually consistent search; nil is not a denial.
func (r *SDKReader) GetGroupMemberMatch(ctx context.Context, id, user string) (*GroupMember, error) {
	if err := ValidateActor(user); err != nil {
		return nil, err
	}
	field := "profile.login"
	byID := IsOktaUserID(user)
	if byID {
		field = "id"
	}
	ms, next, err := r.groupMemberBatch(ctx, id, "", field+" eq "+quoteSCIM(user), 2)
	if err != nil {
		return nil, err
	}
	if next != "" || len(ms) > 1 {
		return nil, fmt.Errorf("ambiguous membership response: %w", ErrAPI)
	}
	if len(ms) == 0 {
		return nil, nil
	}
	m := ms[0]
	if (byID && m.ID != user) || (!byID && !strings.EqualFold(m.Login, user)) {
		return nil, fmt.Errorf("membership search identity mismatch: %w", ErrAPI)
	}
	return &m, nil
}

func (r *SDKReader) ListGroupMembersPage(ctx context.Context, id, after string, max int) (GroupMembers, error) {
	if max < 1 || max > 1000 || (after != "" && !ValidGroupCursor(after)) {
		return GroupMembers{}, fmt.Errorf("invalid membership page request: %w", ErrAPI)
	}
	return r.readGroupMembers(ctx, id, after, max, false)
}

// ListGroupMembers retains the snapshot path's full read and one-item cap check.
func (r *SDKReader) ListGroupMembers(ctx context.Context, id string, max int) (GroupMembers, error) {
	return r.readGroupMembers(ctx, id, "", max, true)
}

func (r *SDKReader) readGroupMembers(ctx context.Context, id, after string, max int, lookahead bool) (GroupMembers, error) {
	if max < 1 {
		return GroupMembers{}, fmt.Errorf("invalid membership limit: %w", ErrAPI)
	}
	want := max
	if lookahead {
		want++
	}
	out := GroupMembers{Members: []GroupMember{}}
	cursors := map[string]bool{after: true}
	ids := map[string]bool{}
	for page := 0; ; page++ {
		if page >= maxPages {
			return GroupMembers{}, fmt.Errorf("too many group membership pages: %w", ErrAPI)
		}
		if err := ctx.Err(); err != nil {
			return GroupMembers{}, err
		}
		n := min(pageSize, want-len(out.Members))
		// UI pages use a fixed native limit even on short responses. Stop at the
		// request budget rather than varying the next request size to fill a tail.
		lastUIRequest := false
		if !lookahead {
			n = min(pageSize, max)
			lastUIRequest = page+1 >= max/n
		}
		ms, next, err := r.groupMemberBatch(ctx, id, after, "", n)
		if err != nil {
			return GroupMembers{}, err
		}
		for _, m := range ms {
			if ids[m.ID] {
				return GroupMembers{}, fmt.Errorf("duplicate group member: %w", ErrAPI)
			}
			ids[m.ID] = true
		}
		out.Members = append(out.Members, ms...)
		if next != "" && cursors[next] {
			return GroupMembers{}, fmt.Errorf("repeated group cursor: %w", ErrAPI)
		}
		if len(out.Members) == want || next == "" || lastUIRequest {
			if lookahead && len(out.Members) > max {
				out.More = true
				out.Members = out.Members[:max]
			} else if !lookahead {
				out.NextCursor = next
				out.More = next != ""
			}
			break
		}
		after = next
		cursors[next] = true
	}
	sort.Slice(out.Members, func(i, j int) bool {
		a, b := out.Members[i], out.Members[j]
		return a.Login < b.Login || (a.Login == b.Login && a.ID < b.ID)
	})
	return out, nil
}

// ErrAppTooLarge means an app has more assignments than a command that needs
// the complete list will read. It matches ErrAPI.
var ErrAppTooLarge = fmt.Errorf("app assignments exceed the supported size: %w", ErrAPI)

// ErrGroupTooLarge is returned by callers that need the complete membership
// but found more members than their cap. It matches ErrAPI.
var ErrGroupTooLarge = fmt.Errorf("group membership exceeds the supported size: %w", ErrAPI)
