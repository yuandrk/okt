package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

// OAuth scopes, all read-only. Evidence: the Okta Management OpenAPI spec
// (okta/okta-management-openapi-spec, dist/current/management-minimal.yaml),
// `security: oauth2:` of each operation oktool calls:
//
//	GET /api/v1/users/{id}                  getUser                          okta.users.read
//	GET /api/v1/users?filter=status eq ...  listUsers                        okta.users.read
//	GET /api/v1/users/{id}/groups           listUserGroups                   okta.users.read
//	GET /api/v1/users/{userId}/factors      listFactors                      okta.users.read
//	GET /api/v1/users/{userId}/devices      listUserDevices                  okta.users.read
//	GET /api/v1/devices/{id}/os-accounts    listDeviceOSAccounts             okta.devices.read
//	GET /api/v1/apps, /apps/{appId}         listApplications, getApplication okta.apps.read
//	GET /api/v1/apps/{appId}/users[/{id}]   listApplicationUsers, getApplicationUser okta.apps.read
//	GET /api/v1/apps/{appId}/groups         listApplicationGroupAssignments  okta.apps.read
//	GET /api/v1/groups, /groups/{groupId}   listGroups, getGroup             okta.groups.read
//	GET /api/v1/groups/{groupId}/users      listGroupUsers                   okta.groups.read
//	GET /api/v1/groups/rules/{ruleId}       getGroupRule                     okta.groups.read
//	GET /api/v1/iam/assignees/users         listUsersWithRoleAssignments     okta.roles.read
//	GET /api/v1/users/{userId}/roles        listAssignedRolesForUser         okta.roles.read
//	GET /api/v1/logs                        listLogEvents                    okta.logs.read
//	POST /api/v1/policies/simulate          createPolicySimulation           okta.policies.read
//	  (read-only simulation, only `why --policies`; the one POST, see conditionalScopes)
const (
	scopeLogs   = "okta.logs.read"
	scopeUsers  = "okta.users.read"
	scopeGroups = "okta.groups.read"
	scopeApps   = "okta.apps.read"
	scopeRoles  = "okta.roles.read"
	// scopePolicies is opt-in: never requested by default, only by
	// `okt init/login --add-scope okta.policies.read`.
	scopePolicies = auth.ScopePolicies
	// scopeDevices is opt-in too: `--add-scope okta.devices.read`.
	scopeDevices = auth.ScopeDevices
)

// conditionalScope is a scope a command needs only when one of its flags is set.
type conditionalScope struct {
	Flag   string   `json:"flag"`
	Scopes []string `json:"scopes"`
}

// conditionalScopes are required in addition to commandScopes while the flag
// is set. Without the flag a command's scopes (and behaviour) are unchanged.
var conditionalScopes = map[string][]conditionalScope{
	"why":          {{Flag: "policies", Scopes: []string{scopePolicies}}},
	"access check": {{Flag: "policies", Scopes: []string{scopePolicies}}},
}

// neededScopes is commandScopes of cmd plus the conditional scopes of its set flags.
func neededScopes(cmd *cobra.Command) []string {
	name := commandName(cmd)
	out := append([]string(nil), commandScopes[name]...)
	for _, c := range conditionalScopes[name] {
		if f := cmd.Flags().Lookup(c.Flag); f != nil && f.Changed && f.Value.String() == "true" {
			out = append(out, c.Scopes...)
		}
	}
	return out
}

// commandScopes is the explicit scope contract of every read command: the
// union of the scopes of every endpoint the command calls. A browser session
// is only used when it was granted all of them, and its token is never sent
// to an endpoint outside this set (see scopeGuard).
var commandScopes = map[string][]string{
	"access check":       {scopeUsers, scopeApps},              // user, user groups, factors; app, assignment, app groups
	"why":                {scopeUsers, scopeApps},              // legacy alias of access check
	"user get":           {scopeUsers},                         // user, user groups, factors
	"users":              {scopeUsers},                         // one page of users in one status
	"users stale":        {scopeUsers},                         // one page of ACTIVE users, filtered locally by last login
	"users no-mfa":       {scopeUsers},                         // one page of ACTIVE users, one factors read per ACTIVE row
	"audit":              {scopeUsers},                         // one page of ACTIVE users, one factors read per ACTIVE row
	"apps":               {scopeApps},                          // one page of apps
	"user diff":          {scopeUsers},                         // two users and their groups
	"user access":        {scopeUsers, scopeApps},              // user lookup, one page of assigned apps, then (GROUP rows) user groups and assigned groups
	"user peers":         {scopeUsers, scopeGroups},            // user lookup, one page of user groups, one page of members per group
	"user search":        {scopeUsers},                         // one page of users matching the text
	"user factors":       {scopeUsers},                         // user lookup, enrolled factors
	"user devices":       {scopeUsers},                         // user lookup, enrolled devices
	"user fastpass":      {scopeLogs, scopeUsers},              // user lookup, factors, devices, then System Log (MFA events)
	"user psso":          {scopeUsers, scopeDevices},           // user lookup, enrolled devices, OS accounts per computer
	"group apps":         {scopeGroups},                        // group lookup, one page of assigned apps (okta.groups.read only)
	"group empty":        {scopeGroups},                        // one page of groups with expanded stats (okta.groups.read only)
	"group members":      {scopeGroups},                        // group lookup, members (also --snapshot)
	"group diff":         {scopeGroups},                        // two group lookups, complete members of each
	"group source":       {scopeUsers, scopeGroups, scopeLogs}, // user and group lookup, user groups, System Log, group rule
	"app get":            {scopeApps},                          // app lookup, configuration
	"app link":           {scopeApps},                          // app lookup, end-user launch links
	"app members":        {scopeApps},                          // app lookup, assigned users and groups
	"app orphaned":       {scopeApps},                          // one page of apps, then per-app assignment presence (okta.apps.read only)
	"app unused":         {scopeApps, scopeLogs},               // app lookup, assigned users, then System Log SSO events
	"open user":          {scopeUsers},                         // user lookup only
	"open app":           {scopeApps},                          // app lookup only
	"open group":         {scopeGroups},                        // group lookup only
	"admins":             {scopeRoles, scopeUsers},             // assignees and roles; login and status per admin
	"user timeline":      {scopeLogs, scopeUsers},              // user lookup, then System Log (changes + failures)
	"user troubleshoot":  {scopeLogs, scopeUsers},              // user lookup, factors, then System Log (failures + denials)
	"logs failures":      {scopeLogs},
	"logs changes":       {scopeLogs, scopeUsers}, // user lookup, then System Log
	"logs device-access": {scopeLogs, scopeUsers}, // user lookup, then System Log
	"logs spray":         {scopeLogs},
	"event":              {scopeLogs}, // one System Log event by UUID
}

// methodScopes maps each Reader method to the scopes its endpoints need.
var methodScopes = map[string][]string{
	"GetUser":                   {scopeUsers},
	"ListUserGroups":            {scopeUsers},
	"ListUserGroupsPage":        {scopeUsers},
	"ListUsersByStatusPage":     {scopeUsers},
	"ListUsersBySearchPage":     {scopeUsers},
	"ListFactors":               {scopeUsers},
	"ListActiveFactorEvidence":  {scopeUsers},
	"ListFactorDetails":         {scopeUsers},
	"ListUserDevices":           {scopeUsers},
	"ListDeviceAccounts":        {scopeDevices},
	"GetApp":                    {scopeApps},
	"GetAppConfig":              {scopeApps},
	"GetAppLinks":               {scopeApps},
	"ListApps":                  {scopeApps},
	"ListAppsPage":              {scopeApps},
	"GetAppAssignmentPresence":  {scopeApps},
	"ListUserAppsPage":          {scopeApps},
	"GetAppAssignment":          {scopeApps},
	"ListAppGroups":             {scopeApps},
	"ListAppUsers":              {scopeApps},
	"ListAppGroupAssignments":   {scopeApps},
	"GetGroup":                  {scopeGroups},
	"ListGroupsByName":          {scopeGroups},
	"GetGroupMemberTotal":       {scopeGroups},
	"GetGroupMemberMatch":       {scopeGroups},
	"ListGroupAppsPage":         {scopeGroups},
	"ListGroupStatsPage":        {scopeGroups},
	"ListGroupMembersPage":      {scopeGroups},
	"ListGroupMembers":          {scopeGroups},
	"ListAdmins":                {scopeRoles, scopeUsers},
	"ListSessionStartFailures":  {scopeLogs},
	"ListUserChanges":           {scopeLogs},
	"ListDeviceAccessEvents":    {scopeLogs},
	"ListGroupMembershipEvents": {scopeLogs},
	"GetGroupRule":              {scopeGroups},
	"ListSignInFailuresByIP":    {scopeLogs},
	"ScanAppSSO":                {scopeLogs},
	"GetLogEvent":               {scopeLogs},
	"GetPolicySimulation":       {scopePolicies}, // okta.PolicySimulator, not Reader
}

// errScopeNotDeclared is a bug: a command called an endpoint outside its map.
var errScopeNotDeclared = errors.New("internal: command called an Okta endpoint outside its declared scopes")

// insufficientScopeError: the saved session was not granted a scope the
// command needs. Raised before any Okta request.
type insufficientScopeError struct {
	command string
	missing []string
}

// policiesLoginHint tells how to opt in to the one optional scope.
const policiesLoginHint = "`okt access check --policies` needs the optional scope okta.policies.read. Opt in once: run `okt login` with the flag --add-scope okta.policies.read (an admin must also grant it to the okt app); plain `okt access check` does not need it. CI can set OKTA_ORG_URL and OKTA_API_TOKEN instead."

// policiesGrantHint is for a profile that already opted in: the scope was
// requested but Okta did not grant it, so opting in again changes nothing.
const policiesGrantHint = "This profile already opted in to okta.policies.read, but Okta did not grant it to the saved session. Ask the Okta admin to grant okta.policies.read to the okt app, then renew the session with a plain `okt login` (no --add-scope needed). CI can set OKTA_ORG_URL and OKTA_API_TOKEN instead."

// devicesLoginHint and devicesGrantHint are the same two cases for okta.devices.read.
const devicesLoginHint = "`okt user psso` needs the optional scope okta.devices.read. Opt in once: run `okt login` with the flag --add-scope okta.devices.read (an admin must also grant it to the okt app). CI can set OKTA_ORG_URL and OKTA_API_TOKEN instead."

const devicesGrantHint = "This profile already opted in to okta.devices.read, but Okta did not grant it to the saved session. Ask the Okta admin to grant okta.devices.read to the okt app, then renew the session with a plain `okt login` (no --add-scope needed). CI can set OKTA_ORG_URL and OKTA_API_TOKEN instead."

func (e insufficientScopeError) Error() string {
	return fmt.Sprintf("`%s` needs scope %s, which the saved browser session was not granted", e.command, strings.Join(e.missing, ", "))
}

// missingScopes returns the scopes of cmdName (plus extra) that sess lacks, sorted.
func missingScopes(cmdName string, sess auth.Session, extra ...string) []string {
	var missing []string
	for _, sc := range append(append([]string(nil), commandScopes[cmdName]...), extra...) {
		if !sess.HasScope(sc) {
			missing = append(missing, sc)
		}
	}
	sort.Strings(missing)
	return missing
}

// scopeGuard wraps a session-backed Reader so a command can only reach the
// endpoints in its own scope map: the token never goes anywhere else.
type scopeGuard struct {
	okta.Reader
	allowed map[string]bool
}

func newScopeGuard(r okta.Reader, cmdName string, extra ...string) okta.Reader {
	allowed := map[string]bool{}
	for _, sc := range append(append([]string(nil), commandScopes[cmdName]...), extra...) {
		allowed[sc] = true
	}
	return scopeGuard{Reader: r, allowed: allowed}
}

func (g scopeGuard) ok(method string) error {
	for _, sc := range methodScopes[method] {
		if !g.allowed[sc] {
			return fmt.Errorf("%w: %s", errScopeNotDeclared, method)
		}
	}
	if len(methodScopes[method]) == 0 {
		return fmt.Errorf("%w: %s", errScopeNotDeclared, method)
	}
	return nil
}

func (g scopeGuard) GetUser(ctx context.Context, id string) (okta.User, error) {
	if err := g.ok("GetUser"); err != nil {
		return okta.User{}, err
	}
	return g.Reader.GetUser(ctx, id)
}
func (g scopeGuard) GetApp(ctx context.Context, id string) (okta.App, error) {
	if err := g.ok("GetApp"); err != nil {
		return okta.App{}, err
	}
	return g.Reader.GetApp(ctx, id)
}
func (g scopeGuard) GetAppConfig(ctx context.Context, id string) (okta.AppConfig, error) {
	if err := g.ok("GetAppConfig"); err != nil {
		return okta.AppConfig{}, err
	}
	return g.Reader.GetAppConfig(ctx, id)
}
func (g scopeGuard) GetAppLinks(ctx context.Context, id string) (okta.AppLinks, error) {
	if err := g.ok("GetAppLinks"); err != nil {
		return okta.AppLinks{}, err
	}
	return g.Reader.GetAppLinks(ctx, id)
}
func (g scopeGuard) ListApps(ctx context.Context, q string) ([]okta.App, error) {
	if err := g.ok("ListApps"); err != nil {
		return nil, err
	}
	return g.Reader.ListApps(ctx, q)
}
func (g scopeGuard) GetAppAssignment(ctx context.Context, appID, userID string) (okta.AppAssignment, error) {
	if err := g.ok("GetAppAssignment"); err != nil {
		return okta.AppAssignment{}, err
	}
	return g.Reader.GetAppAssignment(ctx, appID, userID)
}
func (g scopeGuard) ListAppGroups(ctx context.Context, appID string) ([]okta.Group, error) {
	if err := g.ok("ListAppGroups"); err != nil {
		return nil, err
	}
	return g.Reader.ListAppGroups(ctx, appID)
}
func (g scopeGuard) ListAppUsers(ctx context.Context, appID, after string, max int) (okta.AppUsers, error) {
	if err := g.ok("ListAppUsers"); err != nil {
		return okta.AppUsers{}, err
	}
	return g.Reader.ListAppUsers(ctx, appID, after, max)
}
func (g scopeGuard) ListAppGroupAssignments(ctx context.Context, appID, after string, max int) (okta.AppGroupAssignments, error) {
	if err := g.ok("ListAppGroupAssignments"); err != nil {
		return okta.AppGroupAssignments{}, err
	}
	return g.Reader.ListAppGroupAssignments(ctx, appID, after, max)
}
func (g scopeGuard) ListUserGroups(ctx context.Context, userID string) ([]okta.Group, error) {
	if err := g.ok("ListUserGroups"); err != nil {
		return nil, err
	}
	return g.Reader.ListUserGroups(ctx, userID)
}
func (g scopeGuard) ListUserGroupsPage(ctx context.Context, id, after string, limit int) (okta.UserGroupsPage, error) {
	if err := g.ok("ListUserGroupsPage"); err != nil {
		return okta.UserGroupsPage{}, err
	}
	return g.Reader.ListUserGroupsPage(ctx, id, after, limit)
}
func (g scopeGuard) ListAppsPage(ctx context.Context, q, status, after string, limit int) (okta.AppsPage, error) {
	if err := g.ok("ListAppsPage"); err != nil {
		return okta.AppsPage{}, err
	}
	return g.Reader.ListAppsPage(ctx, q, status, after, limit)
}
func (g scopeGuard) ListUserAppsPage(ctx context.Context, userID, after string, limit int) (okta.UserAppsPage, error) {
	if err := g.ok("ListUserAppsPage"); err != nil {
		return okta.UserAppsPage{}, err
	}
	return g.Reader.ListUserAppsPage(ctx, userID, after, limit)
}
func (g scopeGuard) ListUsersByStatusPage(ctx context.Context, status, after string, limit int) (okta.UsersStatusPage, error) {
	if err := g.ok("ListUsersByStatusPage"); err != nil {
		return okta.UsersStatusPage{}, err
	}
	return g.Reader.ListUsersByStatusPage(ctx, status, after, limit)
}
func (g scopeGuard) ListUsersBySearchPage(ctx context.Context, term, after string, limit int) (okta.UserSearchPage, error) {
	if err := g.ok("ListUsersBySearchPage"); err != nil {
		return okta.UserSearchPage{}, err
	}
	return g.Reader.ListUsersBySearchPage(ctx, term, after, limit)
}
func (g scopeGuard) GetGroup(ctx context.Context, id string) (okta.GroupRef, error) {
	if err := g.ok("GetGroup"); err != nil {
		return okta.GroupRef{}, err
	}
	return g.Reader.GetGroup(ctx, id)
}
func (g scopeGuard) ListGroupsByName(ctx context.Context, q string) ([]okta.GroupRef, error) {
	if err := g.ok("ListGroupsByName"); err != nil {
		return nil, err
	}
	return g.Reader.ListGroupsByName(ctx, q)
}
func (g scopeGuard) GetGroupMemberTotal(ctx context.Context, id string) (*int32, error) {
	if err := g.ok("GetGroupMemberTotal"); err != nil {
		return nil, err
	}
	return g.Reader.GetGroupMemberTotal(ctx, id)
}
func (g scopeGuard) GetGroupMemberMatch(ctx context.Context, id, user string) (*okta.GroupMember, error) {
	if err := g.ok("GetGroupMemberMatch"); err != nil {
		return nil, err
	}
	return g.Reader.GetGroupMemberMatch(ctx, id, user)
}
func (g scopeGuard) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	if err := g.ok("ListGroupMembersPage"); err != nil {
		return okta.GroupMembers{}, err
	}
	return g.Reader.ListGroupMembersPage(ctx, id, after, max)
}
func (g scopeGuard) ListGroupMembers(ctx context.Context, id string, max int) (okta.GroupMembers, error) {
	if err := g.ok("ListGroupMembers"); err != nil {
		return okta.GroupMembers{}, err
	}
	return g.Reader.ListGroupMembers(ctx, id, max)
}
func (g scopeGuard) ListAdmins(ctx context.Context, max int) (okta.Admins, error) {
	if err := g.ok("ListAdmins"); err != nil {
		return okta.Admins{}, err
	}
	return g.Reader.ListAdmins(ctx, max)
}
func (g scopeGuard) ListFactors(ctx context.Context, userID string) ([]okta.Factor, error) {
	if err := g.ok("ListFactors"); err != nil {
		return nil, err
	}
	return g.Reader.ListFactors(ctx, userID)
}
func (g scopeGuard) ListFactorDetails(ctx context.Context, userID string) (okta.FactorDetails, error) {
	if err := g.ok("ListFactorDetails"); err != nil {
		return okta.FactorDetails{}, err
	}
	return g.Reader.ListFactorDetails(ctx, userID)
}
func (g scopeGuard) ListUserDevices(ctx context.Context, userID string) (okta.UserDevices, error) {
	if err := g.ok("ListUserDevices"); err != nil {
		return okta.UserDevices{}, err
	}
	return g.Reader.ListUserDevices(ctx, userID)
}
func (g scopeGuard) ListSessionStartFailures(ctx context.Context, q okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	if err := g.ok("ListSessionStartFailures"); err != nil {
		return okta.SessionFailures{}, err
	}
	return g.Reader.ListSessionStartFailures(ctx, q)
}
func (g scopeGuard) ListDeviceAccessEvents(ctx context.Context, q okta.DeviceAccessQuery) (okta.DeviceAccessEvents, error) {
	if err := g.ok("ListDeviceAccessEvents"); err != nil {
		return okta.DeviceAccessEvents{}, err
	}
	return g.Reader.ListDeviceAccessEvents(ctx, q)
}

func (g scopeGuard) ListDeviceAccounts(ctx context.Context, deviceID, userID string) (okta.DeviceAccounts, error) {
	if err := g.ok("ListDeviceAccounts"); err != nil {
		return okta.DeviceAccounts{}, err
	}
	return g.Reader.ListDeviceAccounts(ctx, deviceID, userID)
}

func (g scopeGuard) ListUserChanges(ctx context.Context, q okta.UserChangesQuery) (okta.UserChanges, error) {
	if err := g.ok("ListUserChanges"); err != nil {
		return okta.UserChanges{}, err
	}
	return g.Reader.ListUserChanges(ctx, q)
}
func (g scopeGuard) ListSignInFailuresByIP(ctx context.Context, q okta.SprayQuery) (okta.SprayResult, error) {
	if err := g.ok("ListSignInFailuresByIP"); err != nil {
		return okta.SprayResult{}, err
	}
	return g.Reader.ListSignInFailuresByIP(ctx, q)
}
func (g scopeGuard) ScanAppSSO(ctx context.Context, q okta.AppSSOQuery) (okta.AppSSOScan, error) {
	if err := g.ok("ScanAppSSO"); err != nil {
		return okta.AppSSOScan{}, err
	}
	return g.Reader.ScanAppSSO(ctx, q)
}
func (g scopeGuard) GetLogEvent(ctx context.Context, uuid string, since, until time.Time, details bool) (okta.LogEventDetail, error) {
	if err := g.ok("GetLogEvent"); err != nil {
		return okta.LogEventDetail{}, err
	}
	return g.Reader.GetLogEvent(ctx, uuid, since, until, details)
}
func (g scopeGuard) ListGroupMembershipEvents(ctx context.Context, q okta.GroupMembershipQuery) (okta.GroupMembershipEvents, error) {
	if err := g.ok("ListGroupMembershipEvents"); err != nil {
		return okta.GroupMembershipEvents{}, err
	}
	return g.Reader.ListGroupMembershipEvents(ctx, q)
}
func (g scopeGuard) GetGroupRule(ctx context.Context, ruleID, groupID string) (okta.GroupRule, error) {
	if err := g.ok("GetGroupRule"); err != nil {
		return okta.GroupRule{}, err
	}
	return g.Reader.GetGroupRule(ctx, ruleID, groupID)
}

// GetPolicySimulation makes the guard a okta.PolicySimulator, but only while
// the command declared okta.policies.read (conditional scope) and the wrapped
// reader supports it.
func (g scopeGuard) GetPolicySimulation(ctx context.Context, q okta.PolicySimulationQuery) (okta.PolicySimulation, error) {
	if err := g.ok("GetPolicySimulation"); err != nil {
		return okta.PolicySimulation{}, err
	}
	sim, ok := g.Reader.(okta.PolicySimulator)
	if !ok {
		return okta.PolicySimulation{}, errors.New("internal: reader cannot simulate policies")
	}
	return sim.GetPolicySimulation(ctx, q)
}

func (g scopeGuard) ListGroupAppsPage(ctx context.Context, groupID, after string, limit int) (okta.AppsPage, error) {
	if err := g.ok("ListGroupAppsPage"); err != nil {
		return okta.AppsPage{}, err
	}
	return g.Reader.ListGroupAppsPage(ctx, groupID, after, limit)
}

func (g scopeGuard) ListActiveFactorEvidence(ctx context.Context, userID string) (bool, error) {
	if err := g.ok("ListActiveFactorEvidence"); err != nil {
		return false, err
	}
	return g.Reader.ListActiveFactorEvidence(ctx, userID)
}

func (g scopeGuard) ListGroupStatsPage(ctx context.Context, after string, limit int) (okta.GroupStatsPage, error) {
	if err := g.ok("ListGroupStatsPage"); err != nil {
		return okta.GroupStatsPage{}, err
	}
	return g.Reader.ListGroupStatsPage(ctx, after, limit)
}

func (g scopeGuard) GetAppAssignmentPresence(ctx context.Context, appID string) (bool, error) {
	if err := g.ok("GetAppAssignmentPresence"); err != nil {
		return false, err
	}
	return g.Reader.GetAppAssignmentPresence(ctx, appID)
}
