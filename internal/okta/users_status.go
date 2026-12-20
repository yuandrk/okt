package okta

import (
	"context"
	"fmt"
	"sort"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// MaxUsersStatusLimit is the largest page `users --status` may request.
const MaxUsersStatusLimit = 200

// UserStatuses is the allowlist of lifecycle statuses accepted by
// ListUsersByStatusPage. The Okta filter is built only from these constants.
var UserStatuses = []string{"LOCKED_OUT", "PASSWORD_EXPIRED", "STAGED", "PROVISIONED", "RECOVERY", "SUSPENDED", "DEPROVISIONED", "ACTIVE"}

// ValidUserStatus reports whether s is exactly one of UserStatuses.
func ValidUserStatus(s string) bool {
	for _, v := range UserStatuses {
		if s == v {
			return true
		}
	}
	return false
}

// UserStatusFilter returns the Okta filter expression for an allowlisted
// status, built from the constant (never from the raw input).
func UserStatusFilter(status string) (string, error) {
	for _, v := range UserStatuses {
		if status == v {
			return `status eq "` + v + `"`, nil
		}
	}
	return "", fmt.Errorf("invalid user status: %w", ErrAPI)
}

// StatusUser is one row of `users --status`: identity, status and two dates.
// No email or other profile attributes.
type StatusUser struct {
	ID            string `json:"id"`
	Login         string `json:"login"`
	DisplayName   string `json:"display_name,omitempty"`
	Status        string `json:"status"`
	StatusChanged string `json:"status_changed,omitempty"`
	LastLogin     string `json:"last_login,omitempty"`
}

// UsersStatusPage is one native page, sorted by login then ID.
type UsersStatusPage struct {
	Users     []StatusUser
	NextAfter string
}

// ListUsersByStatusPage reads exactly one page of users in one status. It
// never follows a Link: only the decoded after token is returned. Okta's
// filter is eventually consistent for recently changed users.
func (r *SDKReader) ListUsersByStatusPage(ctx context.Context, status, after string, limit int) (UsersStatusPage, error) {
	filter, err := UserStatusFilter(status)
	if err != nil || limit < 1 || limit > MaxUsersStatusLimit || (after != "" && !ValidAppAfter(after)) {
		return UsersStatusPage{}, fmt.Errorf("invalid users page request: %w", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	req := r.api.UserAPI.ListUsers(ctx).Filter(filter).Limit(int32(limit))
	if after != "" {
		req = req.After(after)
	}
	items, resp, err := req.Execute()
	if err != nil {
		if ctx.Err() != nil {
			return UsersStatusPage{}, ctx.Err()
		}
		return UsersStatusPage{}, tr.wrapErr("list users", resp, err)
	}
	next, has, err := nextCursor(resp)
	if err != nil || items == nil || len(items) > limit || (has && (!ValidAppAfter(next) || next == after)) {
		return UsersStatusPage{}, fmt.Errorf("invalid users page: %w", ErrAPI)
	}
	ws, err := convertAll[sdk.User, userWire](items)
	if err != nil {
		return UsersStatusPage{}, fmt.Errorf("decode users: %w", ErrAPI)
	}
	seen := make(map[string]bool, len(ws))
	out := make([]StatusUser, 0, len(ws))
	for _, w := range ws {
		if !validGroupIdentity(w.ID) || seen[w.ID] {
			return UsersStatusPage{}, fmt.Errorf("invalid or duplicate user ID: %w", ErrAPI)
		}
		seen[w.ID] = true
		u := toUser(w)
		out = append(out, StatusUser{ID: u.ID, Login: u.Login, DisplayName: u.DisplayName, Status: u.Status, StatusChanged: u.Dates.StatusChanged, LastLogin: u.Dates.LastLogin})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Login < out[j].Login || (out[i].Login == out[j].Login && out[i].ID < out[j].ID)
	})
	return UsersStatusPage{Users: out, NextAfter: next}, nil
}
