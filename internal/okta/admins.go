package okta

import (
	"context"
	"errors"
	"fmt"
	"sort"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// AdminRole is one admin role assignment of a user. Resource-set and
// permission detail are never read.
type AdminRole struct {
	// Type is Okta's role type, e.g. SUPER_ADMIN, ORG_ADMIN, APP_ADMIN, or
	// CUSTOM for a custom role.
	Type  string `json:"type"`
	Label string `json:"label"`
	// AssignmentType is ScopeUser (assigned to the user) or ScopeGroup (via a
	// group).
	AssignmentType string `json:"assignment_type"`
	// RoleID is the custom role ID; set only for custom roles.
	RoleID string `json:"role_id,omitempty"`
}

// Admin is a user Okta reports as a role assignee, with the roles Okta lists
// for that user.
type Admin struct {
	ID     string      `json:"id"`
	Login  string      `json:"login"`
	Status string      `json:"status"`
	Roles  []AdminRole `json:"roles"`
}

// Admins is a bounded read of the role assignees.
type Admins struct {
	// Admins holds at most the requested maximum, sorted by login then id.
	// When More is true, which users were kept is up to Okta's order.
	Admins []Admin
	More   bool
}

type adminRoleWire struct {
	Type           string `json:"type"`
	Label          string `json:"label"`
	AssignmentType string `json:"assignmentType"`
	Role           string `json:"role"`
}

// listAssigneeIDs reads at most max (>= 1) user IDs from the role assignees
// endpoint plus one lookahead item, with fail-closed pagination. The assignee
// model carries only id and orn, and its next link is in the body
// (_links.next.href); a Link header, if sent, must agree with it.
func (r *SDKReader) listAssigneeIDs(ctx context.Context, op string, max int) ([]string, error) {
	if max < 1 {
		return nil, fmt.Errorf("%s: %w: max must be >= 1", op, ErrAPI)
	}
	want := max + 1
	var ids []string
	seenID := map[string]struct{}{}
	seenCursor := map[string]struct{}{}
	after := ""
	for page := 0; ; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("%s: %w: more than %d pages", op, ErrAPI, maxPages)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		n := want - len(ids)
		if n > pageSize {
			n = pageSize
		}
		pctx, tr := traceCall(ctx)
		req := r.api.RoleAssignmentAUserAPI.ListUsersWithRoleAssignments(pctx).Limit(int32(n))
		if after != "" {
			req = req.After(after)
		}
		body, resp, err := req.Execute()
		if err != nil {
			return nil, tr.wrapErr(op, resp, err)
		}
		if body == nil {
			return nil, fmt.Errorf("%s: %w: empty response", op, ErrAPI)
		}
		for _, u := range body.Value {
			id := u.GetId()
			if id == "" {
				return nil, errMalformed(op)
			}
			if _, dup := seenID[id]; dup {
				return nil, errDuplicate(op)
			}
			seenID[id] = struct{}{}
			ids = append(ids, id)
		}
		next, has, err := assigneeNext(body, resp)
		if err != nil {
			return nil, fmt.Errorf("%s: %w: %v", op, ErrAPI, err)
		}
		if len(ids) >= want || !has {
			return ids, nil
		}
		if _, dup := seenCursor[next]; dup || next == after {
			return nil, fmt.Errorf("%s: %w: repeated pagination cursor", op, ErrAPI)
		}
		seenCursor[next] = struct{}{}
		after = next
	}
}

// assigneeNext combines the body next link and the Link header.
func assigneeNext(body *sdk.RoleAssignedUsers, resp *sdk.APIResponse) (string, bool, error) {
	hdr, hasHdr, err := nextCursor(resp)
	if err != nil {
		return "", false, err
	}
	var bodyCur string
	hasBody := false
	if body.Links != nil && body.Links.Next != nil && body.Links.Next.Href != "" {
		bodyCur, err = afterCursor(body.Links.Next.Href)
		if err != nil {
			return "", false, err
		}
		hasBody = true
	}
	switch {
	case hasHdr && hasBody && hdr != bodyCur:
		return "", false, errors.New("conflicting next links")
	case hasHdr:
		return hdr, true, nil
	case hasBody:
		return bodyCur, true, nil
	}
	return "", false, nil
}

// ListAdmins reads at most max (>= 1) users Okta reports as role assignees
// (GET /api/v1/iam/assignees/users) with one lookahead item, then for each
// kept user sequentially reads its role assignments
// (GET /api/v1/users/{id}/roles) and its login and status (GET
// /api/v1/users/{id}): the assignee model has only id and orn. Calls are
// pages + 2*max at most; the SDK handles 429 retries. Any error, a duplicate
// or malformed item, or a user that vanishes mid-read is an error with no
// partial result.
func (r *SDKReader) ListAdmins(ctx context.Context, max int) (Admins, error) {
	const op = "list admins"
	ids, err := r.listAssigneeIDs(ctx, op, max)
	if err != nil {
		return Admins{}, err
	}
	out := Admins{}
	if len(ids) > max {
		out.More = true
		ids = ids[:max]
	}
	out.Admins = make([]Admin, 0, len(ids))
	for _, id := range ids {
		roles, err := r.userAdminRoles(ctx, id)
		if err != nil {
			return Admins{}, err
		}
		u, err := r.GetUser(ctx, id)
		if err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return Admins{}, fmt.Errorf("%s: %w", op, cerr)
			}
			if errors.Is(err, ErrNotFound) {
				return Admins{}, fmt.Errorf("%s: %w: assignee %s vanished (inconsistent read)", op, ErrAPI, id)
			}
			return Admins{}, err
		}
		if u.ID != id || u.Login == "" {
			return Admins{}, errMalformed(op)
		}
		out.Admins = append(out.Admins, Admin{ID: id, Login: u.Login, Status: u.Status, Roles: roles})
	}
	sort.Slice(out.Admins, func(i, j int) bool {
		a, b := out.Admins[i], out.Admins[j]
		return a.Login < b.Login || (a.Login == b.Login && a.ID < b.ID)
	})
	return out, nil
}

func (r *SDKReader) userAdminRoles(ctx context.Context, userID string) ([]AdminRole, error) {
	const op = "list roles"
	ctx, tr := traceCall(ctx)
	raw, resp, err := r.api.RoleAssignmentAUserAPI.ListAssignedRolesForUser(ctx, userID).Execute()
	if err != nil {
		werr := tr.wrapErr(op, resp, err)
		if cerr := tr.callerErr(); cerr != nil {
			return nil, werr
		}
		if errors.Is(werr, ErrNotFound) {
			return nil, fmt.Errorf("list admins: %w: assignee %s vanished (inconsistent read)", ErrAPI, userID)
		}
		return nil, werr
	}
	ws, err := convertAll[sdk.ListGroupAssignedRoles200ResponseInner, adminRoleWire](raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %v", op, ErrAPI, err)
	}
	roles := make([]AdminRole, len(ws))
	for i, w := range ws {
		if w.Type == "" || (w.AssignmentType != ScopeUser && w.AssignmentType != ScopeGroup) {
			return nil, errMalformed(op)
		}
		// Okta-controlled text (custom role labels are admin-chosen) is made
		// terminal-safe and bounded here, so JSON and text outputs both get it.
		roles[i] = AdminRole{
			Type:           sanitizeText(w.Type, maxDetailRunes),
			Label:          sanitizeText(w.Label, maxDetailRunes),
			AssignmentType: w.AssignmentType,
			RoleID:         sanitizeText(w.Role, maxDetailRunes),
		}
	}
	sort.Slice(roles, func(i, j int) bool {
		a, b := roles[i], roles[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Label != b.Label {
			return a.Label < b.Label
		}
		if a.AssignmentType != b.AssignmentType {
			return a.AssignmentType < b.AssignmentType
		}
		return a.RoleID < b.RoleID
	})
	return roles, nil
}
