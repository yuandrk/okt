package main

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/why"
)

// --debug, application stages. Lines start with "[DEBUG] app " and go to the
// same stderr sink as the "[DEBUG] http" attempt lines. They are built only
// from fixed tokens (stage and method names chosen in this file, scope names
// from the known list, error codes and reason codes from fixed sets) and
// integers. Nothing from the tenant or the command line is ever copied: no
// IDs, logins, labels, queries, cursors, profile names or raw error text.
// Every value still passes dbgVal as a last guard.

// Profile selection sources, as reported in the run line.
const (
	profileSrcNone    = "none"        // not resolved (update, or resolution failed)
	profileSrcDefault = "default"     // nothing selected: the default profile
	profileSrcFlag    = "flag"        // --profile
	profileSrcEnv     = "env"         // OKTOOL_PROFILE
	profileSrcFile    = "config-file" // config.yaml
)

var dbgValueRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// dbgVal returns v when it is a short token of safe characters, else "invalid".
func dbgVal(v string) string {
	if dbgValueRE.MatchString(v) {
		return v
	}
	return "invalid"
}

func dbgKV(k, v string) string { return k + "=" + dbgVal(v) }

func dbgInt(k string, n int) string { return k + "=" + strconv.Itoa(n) }

func dbgBool(k string, b bool) string { return k + "=" + strconv.FormatBool(b) }

// dbgList renders a comma-separated list of validated tokens ("none" if empty).
func dbgList(k string, vs []string) string {
	if len(vs) == 0 {
		return k + "=none"
	}
	if len(vs) > 16 {
		vs = vs[:16]
	}
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = dbgVal(v)
	}
	return k + "=" + strings.Join(out, ",")
}

// debugVersion is the CLI version as it may be printed: "dev" or a canonical
// stable semantic version (vX.Y.Z); anything else is "unknown".
func debugVersion() string {
	if version == "dev" || len(version) <= 64 && stableVersion.MatchString(version) {
		return version
	}
	return "unknown"
}

// debugOutput is the --output value if it is one the CLI knows.
func debugOutput(v string) string {
	switch v {
	case outputText, outputJSON, outputCSV, outputMermaid, outputTree:
		return v
	}
	return "invalid"
}

// knownScopes is the only OAuth scope vocabulary that may appear in a debug line.
var knownScopes = []string{scopeApps, scopeDevices, scopeGroups, scopeLogs, scopePolicies, scopeRoles, scopeUsers}

func knownOnly(scopes []string) []string {
	var out []string
	for _, s := range knownScopes {
		if containsString(scopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// appDebug writes the application-stage lines of one run. All methods are safe
// on a nil receiver (--debug off) and for concurrent use.
type appDebug struct {
	sink *okta.DebugSink

	mu    sync.Mutex
	calls int
	pages map[string]int
}

func newAppDebug(s *okta.DebugSink) *appDebug {
	return &appDebug{sink: s, pages: map[string]int{}}
}

func (a *appDebug) emit(parts ...string) {
	if a == nil || a.sink == nil {
		return
	}
	a.sink.AppLine(strings.Join(parts, " "))
}

type appDebugKey struct{}
type stepKey struct{}

func withAppDebug(ctx context.Context, a *appDebug) context.Context {
	if a == nil {
		return ctx
	}
	return context.WithValue(ctx, appDebugKey{}, a)
}

func appDebugFrom(ctx context.Context) *appDebug {
	a, _ := ctx.Value(appDebugKey{}).(*appDebug)
	return a
}

// withStep names the logical step the reader calls below it belong to.
func withStep(ctx context.Context, step string) context.Context {
	if appDebugFrom(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, stepKey{}, step)
}

func stepFrom(ctx context.Context) string {
	s, _ := ctx.Value(stepKey{}).(string)
	return s
}

// errCategory is the stable error code of err (never its text).
func errCategory(err error) string { return classify(err).Code }

// run is the first line of a run: version, command, output and how the
// profile was chosen (the source, never the name).
func (a *appDebug) run(command, outputFmt, profileSource string) {
	if command == "" {
		command = "unknown"
	}
	a.emit("run", dbgKV("version", debugVersion()), dbgKV("command", strings.ReplaceAll(command, " ", ".")), dbgKV("output", debugOutput(outputFmt)), dbgKV("profile_source", profileSource))
}

// auth reports the authentication mode. For SSWS no OAuth field is printed.
// For OAuth: scopes the command needs, scopes the saved session was granted
// (known ones only), the missing ones, and the flags that added requirements.
func (a *appDebug) auth(mode string, scopes *scopeReport, err error) {
	if a == nil {
		return
	}
	parts := []string{"auth", dbgKV("mode", mode)}
	if scopes != nil {
		parts = append(parts, dbgList("required", scopes.required), dbgList("granted", scopes.granted), dbgList("missing", scopes.missing), dbgList("flags", scopes.flags))
	}
	if err != nil {
		parts = append(parts, "result=fail", dbgKV("category", errCategory(err)))
	} else {
		parts = append(parts, "result=ok")
	}
	a.emit(parts...)
}

type scopeReport struct {
	required, granted, missing, flags []string
}

// scopeReportFor builds the OAuth report. granted is nil when no session was loaded.
func scopeReportFor(cmd *cobra.Command, granted []string) *scopeReport {
	req := neededScopes(cmd)
	sort.Strings(req)
	req = dedupe(req)
	rep := &scopeReport{required: req, granted: knownOnly(granted)}
	for _, s := range req {
		if !containsString(granted, s) {
			rep.missing = append(rep.missing, s)
		}
	}
	name := commandName(cmd)
	for _, c := range conditionalScopes[name] {
		if f := cmd.Flags().Lookup(c.Flag); f != nil && f.Changed && f.Value.String() == "true" {
			rep.flags = append(rep.flags, c.Flag)
		}
	}
	return rep
}

func dedupe(s []string) []string {
	var out []string
	for _, v := range s {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}

// step reports the outcome of a logical command step (not one API call).
func (a *appDebug) step(name string, err error, extra ...string) {
	if a == nil {
		return
	}
	parts := []string{"step=" + dbgVal(name)}
	if err != nil {
		parts = append(parts, "result=fail", dbgKV("category", errCategory(err)))
		var ae ambiguousError
		if errors.As(err, &ae) {
			if v := reflect.ValueOf(ae.candidates); v.Kind() == reflect.Slice {
				parts = append(parts, dbgInt("candidates", v.Len()))
			}
		}
	} else {
		parts = append(parts, "result=ok")
	}
	a.emit(append(parts, extra...)...)
}

// result is the last app line: the command's outcome and exit code. exit < 0
// means the CSV metadata object is about to be written and the result is not
// known yet. It closes the app channel.
func (a *appDebug) result(command string, category string, exit int) {
	if a == nil {
		return
	}
	if command == "" {
		command = "unknown"
	}
	if exit < 0 {
		a.emit("result", dbgKV("command", strings.ReplaceAll(command, " ", ".")), "state=output-written")
	} else {
		a.emit("result", dbgKV("command", strings.ReplaceAll(command, " ", ".")), dbgKV("category", category), dbgInt("exit", exit))
	}
	a.sink.CloseApp()
}

// ---- reader instrumentation ------------------------------------------------

// stageInfo is what a call reports about its result.
type stageInfo struct {
	count     *int
	next      *bool // continuation: another page or more items exist
	truncated *bool
	paged     bool
}

func cnt(n int) stageInfo { return stageInfo{count: &n} }

func pageOf(n int, next bool) stageInfo { return stageInfo{count: &n, next: &next, paged: true} }

func moreOf(n int, more bool) stageInfo { return stageInfo{count: &n, next: &more} }

func truncOf(n int, t bool) stageInfo { return stageInfo{count: &n, truncated: &t} }

// record writes the line of one reader call.
func (a *appDebug) record(ctx context.Context, method string, err error, info stageInfo) {
	a.mu.Lock()
	a.calls++
	n := a.calls
	page := 0
	if info.paged {
		a.pages[method]++
		page = a.pages[method]
	}
	a.mu.Unlock()
	parts := []string{"call", dbgInt("n", n)}
	if s := stepFrom(ctx); s != "" {
		parts = append(parts, dbgKV("step", s))
	}
	parts = append(parts, dbgKV("method", method))
	if info.paged {
		parts = append(parts, dbgInt("page", page))
	}
	if err != nil {
		parts = append(parts, "result=fail", dbgKV("category", errCategory(err)))
		a.emit(parts...)
		return
	}
	parts = append(parts, "result=ok")
	if info.count != nil {
		parts = append(parts, dbgInt("count", *info.count))
	}
	if info.next != nil {
		parts = append(parts, dbgBool("next", *info.next))
	}
	if info.truncated != nil {
		parts = append(parts, dbgBool("truncated", *info.truncated))
	}
	a.emit(parts...)
}

// debugReader reports every Reader call as an app line. It changes nothing:
// arguments and results pass through untouched and no extra request is made.
type debugReader struct {
	okta.Reader
	app *appDebug
}

// debugSimReader also forwards the policy simulation, like the reader it wraps.
type debugSimReader struct {
	debugReader
	sim okta.PolicySimulator
}

func (d debugSimReader) GetPolicySimulation(ctx context.Context, q okta.PolicySimulationQuery) (okta.PolicySimulation, error) {
	return track(d.debugReader, ctx, "get_policy_simulation", func() (okta.PolicySimulation, error) { return d.sim.GetPolicySimulation(ctx, q) },
		func(s okta.PolicySimulation) stageInfo { return cnt(len(s.Evaluations)) })
}

// debugWrap instruments r when --debug is on; otherwise it returns r itself.
func (o *rootOptions) debugWrap(r okta.Reader) okta.Reader {
	if o.app == nil || r == nil {
		return r
	}
	d := debugReader{Reader: r, app: o.app}
	if sim, ok := r.(okta.PolicySimulator); ok {
		return debugSimReader{debugReader: d, sim: sim}
	}
	return d
}

func track[T any](d debugReader, ctx context.Context, method string, f func() (T, error), info func(T) stageInfo) (T, error) {
	v, err := f()
	var si stageInfo
	if err == nil && info != nil {
		si = info(v)
	}
	d.app.record(ctx, method, err, si)
	return v, err
}

func (d debugReader) GetUser(ctx context.Context, id string) (okta.User, error) {
	return track(d, ctx, "get_user", func() (okta.User, error) { return d.Reader.GetUser(ctx, id) }, nil)
}
func (d debugReader) GetApp(ctx context.Context, id string) (okta.App, error) {
	return track(d, ctx, "get_app", func() (okta.App, error) { return d.Reader.GetApp(ctx, id) }, nil)
}
func (d debugReader) GetAppConfig(ctx context.Context, id string) (okta.AppConfig, error) {
	return track(d, ctx, "get_app_config", func() (okta.AppConfig, error) { return d.Reader.GetAppConfig(ctx, id) }, nil)
}
func (d debugReader) GetAppLinks(ctx context.Context, id string) (okta.AppLinks, error) {
	return track(d, ctx, "get_app_links", func() (okta.AppLinks, error) { return d.Reader.GetAppLinks(ctx, id) }, nil)
}
func (d debugReader) ListApps(ctx context.Context, q string) ([]okta.App, error) {
	return track(d, ctx, "list_apps", func() ([]okta.App, error) { return d.Reader.ListApps(ctx, q) }, func(v []okta.App) stageInfo { return cnt(len(v)) })
}
func (d debugReader) GetAppAssignment(ctx context.Context, appID, userID string) (okta.AppAssignment, error) {
	return track(d, ctx, "get_app_assignment", func() (okta.AppAssignment, error) { return d.Reader.GetAppAssignment(ctx, appID, userID) }, nil)
}
func (d debugReader) ListAppGroups(ctx context.Context, appID string) ([]okta.Group, error) {
	return track(d, ctx, "list_app_groups", func() ([]okta.Group, error) { return d.Reader.ListAppGroups(ctx, appID) }, func(v []okta.Group) stageInfo { return cnt(len(v)) })
}
func (d debugReader) ListAppUsers(ctx context.Context, appID, after string, max int) (okta.AppUsers, error) {
	return track(d, ctx, "list_app_users", func() (okta.AppUsers, error) { return d.Reader.ListAppUsers(ctx, appID, after, max) },
		func(v okta.AppUsers) stageInfo { return pageOf(len(v.Users), v.NextAfter != "") })
}
func (d debugReader) ListAppGroupAssignments(ctx context.Context, appID, after string, max int) (okta.AppGroupAssignments, error) {
	return track(d, ctx, "list_app_group_assignments", func() (okta.AppGroupAssignments, error) {
		return d.Reader.ListAppGroupAssignments(ctx, appID, after, max)
	}, func(v okta.AppGroupAssignments) stageInfo { return pageOf(len(v.Groups), v.NextAfter != "") })
}
func (d debugReader) GetAppAssignmentPresence(ctx context.Context, appID string) (bool, error) {
	return track(d, ctx, "get_app_assignment_presence", func() (bool, error) { return d.Reader.GetAppAssignmentPresence(ctx, appID) }, nil)
}
func (d debugReader) ListUserGroups(ctx context.Context, userID string) ([]okta.Group, error) {
	return track(d, ctx, "list_user_groups", func() ([]okta.Group, error) { return d.Reader.ListUserGroups(ctx, userID) }, func(v []okta.Group) stageInfo { return cnt(len(v)) })
}
func (d debugReader) ListUserGroupsPage(ctx context.Context, userID, after string, limit int) (okta.UserGroupsPage, error) {
	return track(d, ctx, "list_user_groups_page", func() (okta.UserGroupsPage, error) { return d.Reader.ListUserGroupsPage(ctx, userID, after, limit) },
		func(v okta.UserGroupsPage) stageInfo { return pageOf(len(v.Groups), v.NextAfter != "") })
}
func (d debugReader) ListUsersByStatusPage(ctx context.Context, status, after string, limit int) (okta.UsersStatusPage, error) {
	return track(d, ctx, "list_users_by_status_page", func() (okta.UsersStatusPage, error) { return d.Reader.ListUsersByStatusPage(ctx, status, after, limit) },
		func(v okta.UsersStatusPage) stageInfo { return pageOf(len(v.Users), v.NextAfter != "") })
}
func (d debugReader) ListUsersBySearchPage(ctx context.Context, term, after string, limit int) (okta.UserSearchPage, error) {
	return track(d, ctx, "list_users_by_search_page", func() (okta.UserSearchPage, error) { return d.Reader.ListUsersBySearchPage(ctx, term, after, limit) },
		func(v okta.UserSearchPage) stageInfo { return pageOf(len(v.Users), v.NextAfter != "") })
}
func (d debugReader) ListAppsPage(ctx context.Context, q, status, after string, limit int) (okta.AppsPage, error) {
	return track(d, ctx, "list_apps_page", func() (okta.AppsPage, error) { return d.Reader.ListAppsPage(ctx, q, status, after, limit) },
		func(v okta.AppsPage) stageInfo { return pageOf(len(v.Apps), v.NextAfter != "") })
}
func (d debugReader) ListUserAppsPage(ctx context.Context, userID, after string, limit int) (okta.UserAppsPage, error) {
	return track(d, ctx, "list_user_apps_page", func() (okta.UserAppsPage, error) { return d.Reader.ListUserAppsPage(ctx, userID, after, limit) },
		func(v okta.UserAppsPage) stageInfo { return pageOf(len(v.Apps), v.NextAfter != "") })
}
func (d debugReader) ListGroupAppsPage(ctx context.Context, groupID, after string, limit int) (okta.AppsPage, error) {
	return track(d, ctx, "list_group_apps_page", func() (okta.AppsPage, error) { return d.Reader.ListGroupAppsPage(ctx, groupID, after, limit) },
		func(v okta.AppsPage) stageInfo { return pageOf(len(v.Apps), v.NextAfter != "") })
}
func (d debugReader) GetGroup(ctx context.Context, id string) (okta.GroupRef, error) {
	return track(d, ctx, "get_group", func() (okta.GroupRef, error) { return d.Reader.GetGroup(ctx, id) }, nil)
}
func (d debugReader) ListGroupsByName(ctx context.Context, q string) ([]okta.GroupRef, error) {
	return track(d, ctx, "list_groups_by_name", func() ([]okta.GroupRef, error) { return d.Reader.ListGroupsByName(ctx, q) }, func(v []okta.GroupRef) stageInfo { return cnt(len(v)) })
}
func (d debugReader) ListGroupStatsPage(ctx context.Context, after string, limit int) (okta.GroupStatsPage, error) {
	return track(d, ctx, "list_group_stats_page", func() (okta.GroupStatsPage, error) { return d.Reader.ListGroupStatsPage(ctx, after, limit) },
		func(v okta.GroupStatsPage) stageInfo { return pageOf(len(v.Groups), v.NextAfter != "") })
}
func (d debugReader) ListGroupMembers(ctx context.Context, id string, max int) (okta.GroupMembers, error) {
	return track(d, ctx, "list_group_members", func() (okta.GroupMembers, error) { return d.Reader.ListGroupMembers(ctx, id, max) },
		func(v okta.GroupMembers) stageInfo { return moreOf(len(v.Members), v.More) })
}
func (d debugReader) GetGroupMemberTotal(ctx context.Context, id string) (*int32, error) {
	return track(d, ctx, "get_group_member_total", func() (*int32, error) { return d.Reader.GetGroupMemberTotal(ctx, id) }, nil)
}
func (d debugReader) GetGroupMemberMatch(ctx context.Context, id, user string) (*okta.GroupMember, error) {
	return track(d, ctx, "get_group_member_match", func() (*okta.GroupMember, error) { return d.Reader.GetGroupMemberMatch(ctx, id, user) }, nil)
}
func (d debugReader) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	return track(d, ctx, "list_group_members_page", func() (okta.GroupMembers, error) { return d.Reader.ListGroupMembersPage(ctx, id, after, max) },
		func(v okta.GroupMembers) stageInfo { return pageOf(len(v.Members), v.More || v.NextCursor != "") })
}
func (d debugReader) ListAdmins(ctx context.Context, max int) (okta.Admins, error) {
	return track(d, ctx, "list_admins", func() (okta.Admins, error) { return d.Reader.ListAdmins(ctx, max) },
		func(v okta.Admins) stageInfo { return moreOf(len(v.Admins), v.More) })
}
func (d debugReader) ListFactors(ctx context.Context, userID string) ([]okta.Factor, error) {
	return track(d, ctx, "list_factors", func() ([]okta.Factor, error) { return d.Reader.ListFactors(ctx, userID) }, func(v []okta.Factor) stageInfo { return cnt(len(v)) })
}
func (d debugReader) ListFactorDetails(ctx context.Context, userID string) (okta.FactorDetails, error) {
	return track(d, ctx, "list_factor_details", func() (okta.FactorDetails, error) { return d.Reader.ListFactorDetails(ctx, userID) },
		func(v okta.FactorDetails) stageInfo { return truncOf(len(v.Factors), v.Truncated) })
}
func (d debugReader) ListActiveFactorEvidence(ctx context.Context, userID string) (bool, error) {
	return track(d, ctx, "list_active_factor_evidence", func() (bool, error) { return d.Reader.ListActiveFactorEvidence(ctx, userID) }, nil)
}
func (d debugReader) ListUserDevices(ctx context.Context, userID string) (okta.UserDevices, error) {
	return track(d, ctx, "list_user_devices", func() (okta.UserDevices, error) { return d.Reader.ListUserDevices(ctx, userID) },
		func(v okta.UserDevices) stageInfo { return truncOf(len(v.Devices), v.Truncated) })
}
func (d debugReader) ListSessionStartFailures(ctx context.Context, q okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	return track(d, ctx, "list_session_start_failures", func() (okta.SessionFailures, error) { return d.Reader.ListSessionStartFailures(ctx, q) },
		func(v okta.SessionFailures) stageInfo { return truncOf(len(v.Events), v.Truncated) })
}
func (d debugReader) ListDeviceAccessEvents(ctx context.Context, q okta.DeviceAccessQuery) (okta.DeviceAccessEvents, error) {
	return track(d, ctx, "list_device_access_events", func() (okta.DeviceAccessEvents, error) { return d.Reader.ListDeviceAccessEvents(ctx, q) },
		func(v okta.DeviceAccessEvents) stageInfo { return truncOf(len(v.Events), v.Truncated) })
}
func (d debugReader) ListDeviceAccounts(ctx context.Context, deviceID, userID string) (okta.DeviceAccounts, error) {
	return track(d, ctx, "list_device_accounts", func() (okta.DeviceAccounts, error) { return d.Reader.ListDeviceAccounts(ctx, deviceID, userID) },
		func(v okta.DeviceAccounts) stageInfo { return truncOf(len(v.Accounts), v.Truncated) })
}
func (d debugReader) ListUserChanges(ctx context.Context, q okta.UserChangesQuery) (okta.UserChanges, error) {
	return track(d, ctx, "list_user_changes", func() (okta.UserChanges, error) { return d.Reader.ListUserChanges(ctx, q) },
		func(v okta.UserChanges) stageInfo { return truncOf(len(v.Events), v.Truncated) })
}
func (d debugReader) ListGroupMembershipEvents(ctx context.Context, q okta.GroupMembershipQuery) (okta.GroupMembershipEvents, error) {
	return track(d, ctx, "list_group_membership_events", func() (okta.GroupMembershipEvents, error) { return d.Reader.ListGroupMembershipEvents(ctx, q) },
		func(v okta.GroupMembershipEvents) stageInfo { return truncOf(v.Scanned, !v.Exhausted) })
}
func (d debugReader) GetGroupRule(ctx context.Context, ruleID, groupID string) (okta.GroupRule, error) {
	return track(d, ctx, "get_group_rule", func() (okta.GroupRule, error) { return d.Reader.GetGroupRule(ctx, ruleID, groupID) }, nil)
}
func (d debugReader) ListSignInFailuresByIP(ctx context.Context, q okta.SprayQuery) (okta.SprayResult, error) {
	return track(d, ctx, "list_sign_in_failures_by_ip", func() (okta.SprayResult, error) { return d.Reader.ListSignInFailuresByIP(ctx, q) },
		func(v okta.SprayResult) stageInfo { return truncOf(v.ScannedEvents, v.Truncated) })
}
func (d debugReader) ScanAppSSO(ctx context.Context, q okta.AppSSOQuery) (okta.AppSSOScan, error) {
	return track(d, ctx, "scan_app_sso", func() (okta.AppSSOScan, error) { return d.Reader.ScanAppSSO(ctx, q) },
		func(v okta.AppSSOScan) stageInfo { return truncOf(v.Events, !v.Complete) })
}
func (d debugReader) GetLogEvent(ctx context.Context, uuid string, since, until time.Time, details bool) (okta.LogEventDetail, error) {
	return track(d, ctx, "get_log_event", func() (okta.LogEventDetail, error) { return d.Reader.GetLogEvent(ctx, uuid, since, until, details) }, nil)
}

// ---- why ---------------------------------------------------------------------

// knownReasonCodes are the codes internal/why can return; only these are printed.
func knownReasonCode(code string) string {
	for _, c := range why.Codes() {
		if c.Code == code {
			return code
		}
	}
	return "UNKNOWN"
}

// whyAssignment reports how the assignment check ended.
func (a *appDebug) whyAssignment(err error, scope string) {
	if a == nil {
		return
	}
	switch {
	case errors.Is(err, okta.ErrNotFound):
		a.emit("step=assignment", "result=none")
	case err != nil:
		a.step("assignment", err)
	case scope == okta.ScopeUser:
		a.emit("step=assignment", "result=direct")
	case scope == okta.ScopeGroup:
		a.emit("step=assignment", "result=group")
	default:
		a.emit("step=assignment", "result=unknown")
	}
}

// whyEvaluate reports the evaluation: verdict and the trusted reason codes.
func (a *appDebug) whyEvaluate(verdict string, asm why.Assessment) {
	if a == nil {
		return
	}
	codes := make([]string, 0, len(asm.Reasons))
	for _, r := range asm.Reasons {
		codes = append(codes, knownReasonCode(r.Code))
	}
	v := "UNKNOWN"
	switch verdict {
	case verdictBlocked, verdictInconclusive, verdictNoBlocker:
		v = verdict
	}
	a.emit("step=evaluate", "result=ok", dbgKV("verdict", v), dbgInt("reasons", len(codes)), dbgList("codes", codes))
}
