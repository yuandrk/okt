// Package okta is oktool's only door to the Okta API.
//
// Everything outside this package talks to the Reader interface and the small
// structs below, never to okta-sdk-golang directly. Two reasons:
//   - Read-only by construction: Reader has only Get/List methods, so no
//     caller can write to Okta, whatever an agent or a bug asks for. The one
//     exception is the separate PolicySimulator capability: the fixed
//     read-only POST /api/v1/policies/simulate (see policy_simulation.go).
//   - The SDK ships breaking major versions often (v6→v9 in 2026). Only this
//     package changes when it does.
package okta

import (
	"context"
	"time"
)

// Reader is the read-only view of an Okta org that oktool needs.
type Reader interface {
	// GetUser accepts an Okta user ID, a login or a login shortname.
	GetUser(ctx context.Context, idOrLogin string) (User, error)
	// GetApp looks an app up by its ID.
	GetApp(ctx context.Context, appID string) (App, error)
	// GetAppConfig returns the allowlisted, secret-free configuration of an app.
	GetAppConfig(ctx context.Context, appID string) (AppConfig, error)
	// GetAppLinks returns the end-user launch links of an app (only links on
	// the org's own https host).
	GetAppLinks(ctx context.Context, appID string) (AppLinks, error)
	// ListApps lists apps whose label or name starts with query.
	ListApps(ctx context.Context, query string) ([]App, error)
	// GetAppAssignment returns the user's assignment to the app, or
	// ErrNotFound if the user is not assigned (directly or via a group).
	GetAppAssignment(ctx context.Context, appID, userID string) (AppAssignment, error)
	// ListAppGroups returns the groups assigned to the app.
	ListAppGroups(ctx context.Context, appID string) ([]Group, error)
	// ListAppUsers reads a bounded source page (1..1000); resume with the
	// same max. No partial results on error.
	ListAppUsers(ctx context.Context, appID, after string, max int) (AppUsers, error)
	// ListAppGroupAssignments reads a bounded source page (20..1000);
	// resume with the same max. The native group minimum is 20.
	ListAppGroupAssignments(ctx context.Context, appID, after string, max int) (AppGroupAssignments, error)
	// GetAppAssignmentPresence reports whether the app has any visible user or
	// group assignment (one app-user probe, then one group probe only when it
	// was empty; no profile data, no paging). false only when both complete
	// lists are empty; anything inconclusive or malformed is ErrAPI.
	GetAppAssignmentPresence(ctx context.Context, appID string) (bool, error)
	// ListUserGroups returns the groups the user is a member of.
	ListUserGroups(ctx context.Context, userID string) ([]Group, error)
	// ListUserGroupsPage fetches just one membership page; never follows a Link.
	ListUserGroupsPage(ctx context.Context, userID, after string, limit int) (UserGroupsPage, error)
	// ListUsersByStatusPage reads one page (limit 1..200) of users in one
	// allowlisted status; never follows a Link. The filter is eventually consistent.
	ListUsersByStatusPage(ctx context.Context, status, after string, limit int) (UsersStatusPage, error)
	// ListUsersBySearchPage reads one page (limit 1..200) of users whose first name,
	// last name, email or login contains term (at least 3 Unicode code points,
	// at most 128 UTF-8 bytes); never follows a
	// Link and returns no email.
	ListUsersBySearchPage(ctx context.Context, term, after string, limit int) (UserSearchPage, error)
	// ListAppsPage reads one page (limit 1..200) of apps matching query
	// (prefix of label/name) and an optional status (ACTIVE|INACTIVE).
	ListAppsPage(ctx context.Context, query, status, after string, limit int) (AppsPage, error)
	// ListUserAppsPage reads one page (limit 1..20) of the apps the user is
	// assigned to, with assignment scope and status; never follows a Link.
	ListUserAppsPage(ctx context.Context, userID, after string, limit int) (UserAppsPage, error)
	// ListGroupAppsPage reads one page (limit 1..200) of the apps assigned to a
	// group; never follows a Link.
	ListGroupAppsPage(ctx context.Context, groupID, after string, limit int) (AppsPage, error)
	// GetGroup looks a group up by its ID.
	GetGroup(ctx context.Context, groupID string) (GroupRef, error)
	// ListGroupsByName lists groups whose name starts with query (Okta's q
	// search), sorted by name then id.
	ListGroupsByName(ctx context.Context, query string) ([]GroupRef, error)
	// ListGroupStatsPage reads one page (limit 1..200) of all groups with
	// their reported member counts (expand=stats); never follows a Link.
	ListGroupStatsPage(ctx context.Context, after string, limit int) (GroupStatsPage, error)
	// ListGroupMembers reads at most max (>= 1) members of the group with one
	// lookahead item; see GroupMembers. No partial results on error.
	ListGroupMembers(ctx context.Context, groupID string, max int) (GroupMembers, error)
	// GetGroupMemberTotal returns the reported count, nil when stats are unavailable.
	GetGroupMemberTotal(ctx context.Context, groupID string) (*int32, error)
	// GetGroupMemberMatch searches for an exact login or ID. Nil is not proof of absence.
	GetGroupMemberMatch(ctx context.Context, groupID, user string) (*GroupMember, error)
	// ListGroupMembersPage returns one sorted page and the next native cursor, without lookahead.
	ListGroupMembersPage(ctx context.Context, groupID, after string, max int) (GroupMembers, error)
	// ListAdmins reads at most max (>= 1) users Okta reports as role
	// assignees with one lookahead item, plus each one's roles, login and
	// status (N+1 calls, sequential); see Admins. No partial results on error.
	ListAdmins(ctx context.Context, max int) (Admins, error)
	// ListFactors returns the user's enrolled MFA factors.
	ListFactors(ctx context.Context, userID string) ([]Factor, error)
	// ListFactorDetails returns the user's factors with allowlisted, PII-free
	// details (see FactorDetail), bounded and sorted by type then id.
	ListFactorDetails(ctx context.Context, userID string) (FactorDetails, error)
	// ListActiveFactorEvidence reports whether the user has any factor with
	// status exactly ACTIVE, from one complete validated read; it fails
	// closed (ErrAPI) on anything unknown or malformed. Used by users no-mfa
	// only; it returns no factor, profile or device data.
	ListActiveFactorEvidence(ctx context.Context, userID string) (bool, error)
	// ListUserDevices returns the devices the user enrolled (see UserDevices),
	// read once and bounded to MaxUserDevices.
	ListUserDevices(ctx context.Context, userID string) (UserDevices, error)
	// ListDeviceAccounts reads the OS accounts of one device once and returns
	// those linked to userID with their Platform SSO and Desktop MFA
	// enrollments. Early Access endpoint.
	ListDeviceAccounts(ctx context.Context, deviceID, userID string) (DeviceAccounts, error)
	// ListSessionStartFailures returns at most q.Limit System
	// Log events of one exact actor in a fixed, bounded window, newest first:
	// failed user.session.start (FAILURE) and policy.evaluate_sign_on (DENY)
	// events, narrowed by q.Outcome. Callers must branch on EventType and
	// Outcome. No partial results on error.
	ListSessionStartFailures(ctx context.Context, q SessionFailuresQuery) (SessionFailures, error)
	// ListUserChanges returns at most q.Limit allowlisted administrative
	// changes (SUCCESS outcomes only) that targeted one exact user ID in a
	// fixed, bounded window, newest first. No partial results on error.
	ListUserChanges(ctx context.Context, q UserChangesQuery) (UserChanges, error)
	// ListDeviceAccessEvents returns at most q.Limit FastPass/MFA, Platform
	// SSO, Desktop MFA and device session events of one exact user ID (actor
	// or target) in a fixed, bounded window, newest first. No partial results
	// on error.
	ListDeviceAccessEvents(ctx context.Context, q DeviceAccessQuery) (DeviceAccessEvents, error)
	// ListGroupMembershipEvents returns the newest successful
	// group.user_membership.add/remove event whose typed targets are exactly
	// q.UserID (User) and q.GroupID (UserGroup) in a bounded window of at most
	// MaxGroupSourceWindow; see GroupMembershipEvents. No partial results on error.
	ListGroupMembershipEvents(ctx context.Context, q GroupMembershipQuery) (GroupMembershipEvents, error)
	// GetGroupRule reads one group rule by exact ID with its current name,
	// status and expression; ErrNotFound when it no longer exists.
	GetGroupRule(ctx context.Context, ruleID, groupID string) (GroupRule, error)
	// ListSignInFailuresByIP aggregates failed user.session.start events of a
	// bounded window per client IP (distinct attempted usernames as a count
	// only) and returns the IPs reaching q.MinUsers; see SprayResult.
	ListSignInFailuresByIP(ctx context.Context, q SprayQuery) (SprayResult, error)
	// ScanAppSSO streams user.authentication.sso events of one app in the
	// window and keeps only the latest event time of the users in q.Users;
	// see AppSSOScan. No partial results on error.
	ScanAppSSO(ctx context.Context, q AppSSOQuery) (AppSSOScan, error)
	// GetLogEvent returns the one System Log event with this UUID published in
	// [since, until] (window at most MaxEventWindow), as an allowlist; details
	// adds personal data. ErrNotFound when absent, ErrAPI when several match.
	GetLogEvent(ctx context.Context, uuid string, since, until time.Time, details bool) (LogEventDetail, error)
}

// User is the slice of an Okta user that oktool cares about.
type User struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	// Status: STAGED, PROVISIONED, ACTIVE, RECOVERY, PASSWORD_EXPIRED,
	// LOCKED_OUT, SUSPENDED, DEPROVISIONED.
	Status string `json:"status"`
	// Dates are lifecycle timestamps from the same user object. They are
	// excluded from the User JSON (so `why` output stays unchanged) and
	// surfaced by `user get` as a sibling `dates` object.
	Dates UserDates `json:"-"`
}

// UserDates are an Okta user's lifecycle timestamps, RFC 3339 UTC. A field is
// empty (and omitted from JSON) when Okta did not report it or sent an
// unparseable value; nothing is ever fabricated.
type UserDates struct {
	Created       string `json:"created,omitempty"`
	Activated     string `json:"activated,omitempty"`
	StatusChanged string `json:"status_changed,omitempty"`
	// LastLogin is Okta's recorded last successful login; it may be empty
	// (never signed in, or not recorded).
	LastLogin       string `json:"last_login,omitempty"`
	LastUpdated     string `json:"last_updated,omitempty"`
	PasswordChanged string `json:"password_changed,omitempty"`
}

// App is the slice of an Okta application that oktool cares about.
type App struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Name       string `json:"name"`
	Status     string `json:"status"` // ACTIVE, INACTIVE
	SignOnMode string `json:"sign_on_mode,omitempty"`
}

// Assignment scopes as Okta reports them.
const (
	ScopeUser  = "USER"  // assigned directly
	ScopeGroup = "GROUP" // assigned through a group
)

// AppAssignment says how a user is assigned to an app.
type AppAssignment struct {
	AppID  string `json:"app_id"`
	UserID string `json:"user_id"`
	Scope  string `json:"scope"`  // ScopeUser or ScopeGroup
	Status string `json:"status"` // e.g. ACTIVE, PROVISIONED
}

// Group is an Okta group.
type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Factor is an enrolled MFA factor.
type Factor struct {
	ID       string `json:"id"`
	Type     string `json:"type"`     // e.g. push, token:software:totp, webauthn
	Provider string `json:"provider"` // e.g. OKTA, GOOGLE
	Status   string `json:"status"`   // ACTIVE, PENDING_ACTIVATION, ...
}
