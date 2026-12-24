package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

const fakeToken = "test-token-not-real"

func validEnv(k string) string {
	return map[string]string{
		config.EnvOrgURL:   "https://dev-123.oktapreview.com",
		config.EnvAPIToken: fakeToken,
	}[k]
}

func emptyEnv(string) string { return "" }

// fakeReader is an in-memory okta.Reader. Only what the tests need is set.
type fakeReader struct {
	users   map[string]okta.User
	groups  map[string][]okta.Group
	factors map[string][]okta.Factor
	apps    []okta.App
	assign  map[string]okta.AppAssignment // key: appID+"/"+userID
	appGrps map[string][]okta.Group
	err     error // if set, every call fails with it
	// logs: session-start failures served by ListSessionStartFailures.
	logs         okta.SessionFailures
	logsErr      error
	logQuery     *okta.SessionFailuresQuery // last query received
	changes      okta.UserChanges
	changesErr   error
	spray        okta.SprayResult
	sprayErr     error
	sprayQuery   *okta.SprayQuery
	changesQuery *okta.UserChangesQuery
	deviceEvents okta.DeviceAccessEvents
	deviceQuery  *okta.DeviceAccessQuery
	// app unused: served by ScanAppSSO.
	sso      okta.AppSSOScan
	ssoErr   error
	ssoQuery *okta.AppSSOQuery
	// why --policies: served by GetPolicySimulation (okta.PolicySimulator).
	sim        okta.PolicySimulation
	simErr     error
	simQueries []okta.PolicySimulationQuery
	// event: served by GetLogEvent.
	event     okta.LogEventDetail
	eventErr  error
	eventCall *eventCall
	// group members (see group_test.go)
	grpList        []okta.GroupRef
	grpMembers     map[string][]okta.GroupMember // by group ID
	grpErr         error
	usersPages     map[string]okta.UsersStatusPage // by status+"/"+after (users_test.go)
	usersCalls     []string
	evidence       map[string]bool  // ListActiveFactorEvidence: user ID -> has an ACTIVE factor (users_no_mfa_test.go)
	evidenceErr    map[string]error // by user ID
	evidenceCalls  []string
	searchPages    map[string]okta.UserSearchPage // by term+"/"+after (user_search_test.go)
	searchCalls    []string
	appsPages      map[string]okta.AppsPage // by after (apps_test.go)
	appsCalls      []string
	groupApps      map[string]okta.AppsPage // by groupID+"|"+after (group_apps_test.go)
	groupAppsCalls []string
	groupStats     map[string]okta.GroupStatsPage // by after (group_empty_test.go)
	groupStatsCall []string
	presence       map[string]bool  // app ID -> has an assignment (app_orphaned_test.go)
	presenceErr    map[string]error // app ID -> error
	presenceCalls  []string
	memberMax      int // max of the last ListGroupMembers call
	groupGets      int
	groupLists     int
	memberCalls    int
	// app get (see app_get_test.go)
	appCfg   map[string]okta.AppConfig
	appLinks map[string]okta.AppLinks
	// app members (see app_test.go)
	appUsers   map[string][]okta.AppUser
	appGroupAs map[string][]okta.Group
	appMemErr  error
	appMemMax  []int
	// admins (see admins_test.go)
	adminList []okta.Admin
	adminErr  error
	// user factors / devices
	factorDet    map[string]okta.FactorDetails
	factorDetErr error
	devices      map[string]okta.UserDevices
	devicesErr   error
	devAccounts  map[string]okta.DeviceAccounts // by device ID
	devAccErr    error
	devAccCalls  []string
	adminMax     []int
	// group source (see group_source_test.go)
	srcEvents  okta.GroupMembershipEvents
	srcErr     error
	srcQuery   *okta.GroupMembershipQuery
	srcRules   map[string]okta.GroupRule
	srcRuleErr error
	srcRuleGet []string
	// user access (see user_access_test.go)
	userApps     map[string]okta.UserAppsPage // by userID+"|"+after
	userAppsErr  error
	userAppsCall []string
}

var _ okta.Reader = (*fakeReader)(nil)

func (f *fakeReader) GetUser(_ context.Context, id string) (okta.User, error) {
	if f.err != nil {
		return okta.User{}, f.err
	}
	u, ok := f.users[id]
	if !ok {
		return okta.User{}, fmt.Errorf("get user %s: %w", id, okta.ErrNotFound)
	}
	return u, nil
}
func (f *fakeReader) GetApp(_ context.Context, id string) (okta.App, error) {
	for _, a := range f.apps {
		if a.ID == id {
			return a, nil
		}
	}
	return okta.App{}, okta.ErrNotFound
}

func (f *fakeReader) GetAppConfig(_ context.Context, id string) (okta.AppConfig, error) {
	if f.err != nil {
		return okta.AppConfig{}, f.err
	}
	if c, ok := f.appCfg[id]; ok {
		return c, nil
	}
	for _, a := range f.apps {
		if a.ID == id {
			return okta.AppConfig{ID: a.ID, Label: a.Label, Name: a.Name, Status: a.Status, SignOnMode: a.SignOnMode}, nil
		}
	}
	return okta.AppConfig{}, okta.ErrNotFound
}

func (f *fakeReader) GetAppLinks(_ context.Context, id string) (okta.AppLinks, error) {
	if f.err != nil {
		return okta.AppLinks{}, f.err
	}
	for _, a := range f.apps {
		if a.ID == id {
			l := f.appLinks[id]
			if l.ID == "" {
				l.ID = a.ID
			}
			if l.Label == "" && l.Name == "" && l.Status == "" {
				l.Label, l.Name, l.Status = a.Label, a.Name, a.Status
			}
			return l, nil
		}
	}
	if l, ok := f.appLinks[id]; ok {
		return l, nil
	}
	return okta.AppLinks{}, okta.ErrNotFound
}

func (f *fakeReader) ListApps(_ context.Context, q string) ([]okta.App, error) {
	var out []okta.App
	for _, a := range f.apps {
		if strings.HasPrefix(strings.ToLower(a.Label), strings.ToLower(q)) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakeReader) GetAppAssignment(_ context.Context, appID, userID string) (okta.AppAssignment, error) {
	if a, ok := f.assign[appID+"/"+userID]; ok {
		return a, nil
	}
	return okta.AppAssignment{}, okta.ErrNotFound
}

func (f *fakeReader) ListAppGroups(_ context.Context, appID string) ([]okta.Group, error) {
	return f.appGrps[appID], nil
}

func (f *fakeReader) ListUserGroups(_ context.Context, id string) ([]okta.Group, error) {
	return f.groups[id], f.err
}
func (f *fakeReader) ListSessionStartFailures(_ context.Context, q okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	f.logQuery = &q
	return f.logs, f.logsErr
}
func (f *fakeReader) ListSignInFailuresByIP(_ context.Context, q okta.SprayQuery) (okta.SprayResult, error) {
	f.sprayQuery = &q
	return f.spray, f.sprayErr
}
func (f *fakeReader) ListDeviceAccessEvents(_ context.Context, q okta.DeviceAccessQuery) (okta.DeviceAccessEvents, error) {
	f.deviceQuery = &q
	return f.deviceEvents, f.err
}
func (f *fakeReader) ListUserChanges(_ context.Context, q okta.UserChangesQuery) (okta.UserChanges, error) {
	f.changesQuery = &q
	return f.changes, f.changesErr
}

type eventCall struct {
	uuid         string
	since, until time.Time
	details      bool
}

func (f *fakeReader) ScanAppSSO(_ context.Context, q okta.AppSSOQuery) (okta.AppSSOScan, error) {
	f.ssoQuery = &q
	return f.sso, f.ssoErr
}
func (f *fakeReader) GetLogEvent(_ context.Context, uuid string, since, until time.Time, details bool) (okta.LogEventDetail, error) {
	f.eventCall = &eventCall{uuid, since, until, details}
	return f.event, f.eventErr
}
func (f *fakeReader) GetGroup(_ context.Context, id string) (okta.GroupRef, error) {
	f.groupGets++
	for _, g := range f.grpList {
		if g.ID == id {
			return g, f.grpErr
		}
	}
	return okta.GroupRef{}, fmt.Errorf("get group %s: %w", id, okta.ErrNotFound)
}
func (f *fakeReader) ListGroupsByName(_ context.Context, q string) ([]okta.GroupRef, error) {
	f.groupLists++
	var out []okta.GroupRef
	for _, g := range f.grpList {
		if strings.HasPrefix(strings.ToLower(g.Name), strings.ToLower(q)) {
			out = append(out, g)
		}
	}
	return out, f.grpErr
}
func (f *fakeReader) ListGroupMembers(_ context.Context, id string, max int) (okta.GroupMembers, error) {
	f.memberCalls++
	f.memberMax = max
	if f.grpErr != nil {
		return okta.GroupMembers{}, f.grpErr
	}
	ms := append([]okta.GroupMember(nil), f.grpMembers[id]...)
	out := okta.GroupMembers{}
	if len(ms) > max {
		ms, out.More = ms[:max], true
	}
	sort.Slice(ms, func(i, j int) bool {
		return ms[i].Login < ms[j].Login || (ms[i].Login == ms[j].Login && ms[i].ID < ms[j].ID)
	})
	out.Members = ms
	return out, nil
}
func (f *fakeReader) ListAppUsers(_ context.Context, id, after string, max int) (okta.AppUsers, error) {
	f.appMemMax = append(f.appMemMax, max)
	if f.appMemErr != nil {
		return okta.AppUsers{}, f.appMemErr
	}
	us := append([]okta.AppUser(nil), f.appUsers[id]...)
	out := okta.AppUsers{}
	offset := 0
	if after != "" {
		if _, err := fmt.Sscanf(after, "%d", &offset); err != nil || offset < 0 || offset > len(us) {
			return out, okta.ErrAPI
		}
	}
	us = us[offset:]
	if len(us) > max {
		us, out.NextAfter = us[:max], fmt.Sprint(offset+max)
	}
	out.Users = us
	return out, nil
}
func (f *fakeReader) ListAppGroupAssignments(_ context.Context, id, after string, max int) (okta.AppGroupAssignments, error) {
	f.appMemMax = append(f.appMemMax, max)
	if f.appMemErr != nil {
		return okta.AppGroupAssignments{}, f.appMemErr
	}
	gs := append([]okta.Group(nil), f.appGroupAs[id]...)
	out := okta.AppGroupAssignments{}
	offset := 0
	if after != "" {
		if _, err := fmt.Sscanf(after, "%d", &offset); err != nil || offset < 0 || offset > len(gs) {
			return out, okta.ErrAPI
		}
	}
	gs = gs[offset:]
	if len(gs) > max {
		gs, out.NextAfter = gs[:max], fmt.Sprint(offset+max)
	}
	out.Groups = gs
	return out, nil
}
func (f *fakeReader) ListAdmins(_ context.Context, max int) (okta.Admins, error) {
	f.adminMax = append(f.adminMax, max)
	if f.adminErr != nil {
		return okta.Admins{}, f.adminErr
	}
	as := append([]okta.Admin(nil), f.adminList...)
	out := okta.Admins{}
	if len(as) > max {
		as, out.More = as[:max], true
	}
	out.Admins = as
	return out, nil
}
func (f *fakeReader) ListFactorDetails(_ context.Context, id string) (okta.FactorDetails, error) {
	if f.err != nil {
		return okta.FactorDetails{}, f.err
	}
	return f.factorDet[id], f.factorDetErr
}
func (f *fakeReader) ListUserDevices(_ context.Context, id string) (okta.UserDevices, error) {
	if f.err != nil {
		return okta.UserDevices{}, f.err
	}
	return f.devices[id], f.devicesErr
}

func (f *fakeReader) ListDeviceAccounts(_ context.Context, deviceID, _ string) (okta.DeviceAccounts, error) {
	f.devAccCalls = append(f.devAccCalls, deviceID)
	if f.err != nil {
		return okta.DeviceAccounts{}, f.err
	}
	return f.devAccounts[deviceID], f.devAccErr
}

func (f *fakeReader) ListFactors(_ context.Context, id string) ([]okta.Factor, error) {
	return f.factors[id], f.err
}

const (
	slackID  = "0oa1slack00000000001"
	jiraID   = "0oa1jira000000000002"
	jiraSMID = "0oa1jirasm0000000003"
)

// aliceReader: alice is LOCKED_OUT, bob is ACTIVE. Slack is granted to the
// Engineering group; there are two Jira apps (for AMBIGUOUS).
func aliceReader() *fakeReader {
	return &fakeReader{
		users: map[string]okta.User{
			"alice@example.com": {ID: "00u1", Login: "alice@example.com", Status: "LOCKED_OUT"},
			"bob@example.com":   {ID: "00u2", Login: "bob@example.com", Status: "ACTIVE"},
			"carol@example.com": {ID: "00u3", Login: "carol@example.com", Status: "SOME_FUTURE_STATUS"},
		},
		groups: map[string][]okta.Group{
			"00u1": {{ID: "00g1", Name: "Engineering"}},
			"00u2": {{ID: "00g1", Name: "Engineering"}, {ID: "00g9", Name: "Everyone"}},
		},
		factors: map[string][]okta.Factor{
			"00u2": {{ID: "f1", Type: "push", Provider: "OKTA", Status: "ACTIVE"}},
			"00u3": {{ID: "f2", Type: "push", Provider: "OKTA", Status: "ACTIVE"}},
		},
		apps: []okta.App{
			{ID: slackID, Label: "Slack", Status: "ACTIVE"},
			{ID: jiraID, Label: "Jira", Status: "ACTIVE"},
			{ID: jiraSMID, Label: "Jira Service Management", Status: "ACTIVE"},
		},
		assign: map[string]okta.AppAssignment{
			slackID + "/00u1": {Scope: okta.ScopeGroup, Status: "ACTIVE"},
			slackID + "/00u2": {Scope: okta.ScopeGroup, Status: "ACTIVE"},
			slackID + "/00u3": {Scope: okta.ScopeUser, Status: "ACTIVE"},
		},
		appGrps: map[string][]okta.Group{slackID: {{ID: "00g1"}}},
	}
}

func depsWith(getenv func(string) string, r okta.Reader) deps {
	return deps{getenv: getenv, newReader: func(config.Config) (okta.Reader, error) { return r, nil }}
}

// runCLI calls run() with captured output.
func runCLI(t *testing.T, d deps, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, d, &out, &errOut)
	return code, out.String(), errOut.String()
}

func decodeEnvelope(t *testing.T, s string) output.Envelope {
	t.Helper()
	var env output.Envelope
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&env); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, s)
	}
	if dec.More() {
		t.Fatalf("stdout has more than one JSON document:\n%s", s)
	}
	if env.SchemaVersion != output.SchemaVersion {
		t.Errorf("schema_version = %q", env.SchemaVersion)
	}
	return env
}

func TestRunExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		d        deps
		args     []string
		wantCode int
	}{
		{"no args shows help", depsWith(emptyEnv, nil), nil, exitOK},
		{"help needs no config", depsWith(emptyEnv, nil), []string{"--help"}, exitOK},
		{"describe needs no config", depsWith(emptyEnv, nil), []string{"describe"}, exitOK},
		{"config ok", depsWith(validEnv, nil), []string{"config"}, exitOK},
		{"config missing env", depsWith(emptyEnv, nil), []string{"config"}, exitError},
		{"unknown command", depsWith(validEnv, nil), []string{"nope"}, exitError},
		{"unknown flag", depsWith(validEnv, nil), []string{"config", "--nope"}, exitError},
		{"bad output flag", depsWith(validEnv, nil), []string{"config", "--output", "yaml"}, exitError},
		{"user get ok", depsWith(validEnv, aliceReader()), []string{"user", "get", "alice@example.com"}, exitOK},
		{"user get needs one arg", depsWith(validEnv, aliceReader()), []string{"user", "get"}, exitError},
		{"user get unknown", depsWith(validEnv, aliceReader()), []string{"user", "get", "bob"}, exitError},
		{"flags after args work", depsWith(validEnv, aliceReader()), []string{"user", "get", "alice@example.com", "-o", "json"}, exitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI(t, tt.d, tt.args...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr)
			}
		})
	}
}

// In JSON mode, failures are a JSON envelope on stdout with a stable code.
func TestJSONErrorCodes(t *testing.T) {
	tests := []struct {
		name     string
		d        deps
		args     []string
		wantCode string
	}{
		{"missing env", depsWith(emptyEnv, nil), []string{"config", "-o", "json"}, codeMissingConfig},
		{"unknown command", depsWith(validEnv, nil), []string{"nope", "-o", "json"}, codeUsage},
		{"unknown flag", depsWith(validEnv, nil), []string{"config", "--nope", "-o", "json"}, codeUsage},
		{"wrong arg count", depsWith(validEnv, aliceReader()), []string{"user", "get", "-o", "json"}, codeUsage},
		{"not found", depsWith(validEnv, aliceReader()), []string{"user", "get", "bob", "-o", "json"}, codeNotFound},
		{"unauthorized", depsWith(validEnv, &fakeReader{err: fmt.Errorf("get user: %w", okta.ErrUnauthorized)}), []string{"user", "get", "x", "-o", "json"}, codeUnauthorized},
		{"rate limited", depsWith(validEnv, &fakeReader{err: fmt.Errorf("get user: %w", okta.ErrRateLimited)}), []string{"user", "get", "x", "-o", "json"}, codeRateLimited},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, tt.d, tt.args...)
			if code != exitError {
				t.Errorf("exit code = %d, want %d", code, exitError)
			}
			if stderr != "" {
				t.Errorf("JSON mode wrote to stderr: %s", stderr)
			}
			env := decodeEnvelope(t, stdout)
			if env.OK || env.Error == nil {
				t.Fatalf("want ok=false with error, got %+v", env)
			}
			if env.Error.Code != tt.wantCode {
				t.Errorf("error.code = %q, want %q (message: %s)", env.Error.Code, tt.wantCode, env.Error.Message)
			}
		})
	}
}

func TestUserGetJSON(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(validEnv, aliceReader()), "user", "get", "alice@example.com", "-o", "json")
	if code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	env := decodeEnvelope(t, stdout)
	if !env.OK || env.Command != "user get" {
		t.Errorf("envelope = %+v", env)
	}
	// Empty lists must be [] not null.
	if !strings.Contains(stdout, `"factors": []`) {
		t.Errorf("factors should be an empty array:\n%s", stdout)
	}
	if !strings.Contains(stdout, `"status": "LOCKED_OUT"`) {
		t.Errorf("missing user status:\n%s", stdout)
	}
}

func TestNeverLeaksToken(t *testing.T) {
	for _, args := range [][]string{
		{"config"}, {"config", "-o", "json"}, {"describe", "-o", "json"},
		{"user", "get", "alice@example.com"}, {"user", "get", "bob", "-o", "json"},
	} {
		_, stdout, stderr := runCLI(t, depsWith(validEnv, aliceReader()), args...)
		if strings.Contains(stdout+stderr, fakeToken) {
			t.Errorf("%v leaked the token", args)
		}
	}
}

// Read-only is a promise to agents: every runnable command must carry the
// annotation, and describe must report read_only for all of them.
func TestEveryCommandIsReadOnly(t *testing.T) {
	root := newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)})
	walk(root, func(c *cobra.Command) {
		if c == root || !c.Runnable() || isMeta(c) {
			return
		}
		if c.Annotations[annotationReadOnly] != "true" {
			t.Errorf("command %q is not annotated read-only", c.CommandPath())
		}
	})
}

func TestDescribeJSON(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	var env struct {
		Result describeResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatal(err)
	}
	d := env.Result
	if !d.ReadOnly || len(d.ErrorCodes) == 0 || len(d.ExitCodes) != 3 {
		t.Errorf("incomplete describe: %+v", d)
	}
	var cmds []string
	for _, c := range d.Commands {
		cmds = append(cmds, c.Command)
		if !c.ReadOnly {
			t.Errorf("%s not read_only", c.Command)
		}
	}
	if got := strings.Join(cmds, ","); got != "access check,admins,app get,app link,app members,app orphaned,app unused,apps,audit,config,describe,doctor,event,group apps,group diff,group empty,group members,group source,init,login,logout,logs changes,logs device-access,logs failures,logs spray,mac status,open app,open group,open user,update,user access,user devices,user diff,user factors,user fastpass,user get,user peers,user psso,user search,user timeline,user troubleshoot,users,users no-mfa,users stale,whoami,why" {
		t.Errorf("commands = %s", got)
	}
	reasons := map[string]bool{}
	for _, c := range d.ReasonCodes {
		reasons[c.Code] = true
	}
	for _, want := range []string{"USER_STATUS_UNKNOWN", "APP_STATUS_UNKNOWN", "USER_LOCKED_OUT", "NOT_ASSIGNED", "NO_MFA_FACTOR"} {
		if !reasons[want] {
			t.Errorf("describe.reason_codes missing %s", want)
		}
	}
}

type whyEnvelope struct {
	OK     bool      `json:"ok"`
	Result whyResult `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Details struct {
			Candidates []okta.App `json:"candidates"`
		} `json:"details"`
	} `json:"error"`
}

func runWhy(t *testing.T, args ...string) (int, whyEnvelope) {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, aliceReader()), append([]string{"why"}, append(args, "-o", "json")...)...)
	var env whyEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("bad JSON: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	return code, env
}

func TestWhy(t *testing.T) {
	t.Run("blocked user exits 1 with ok envelope", func(t *testing.T) {
		code, env := runWhy(t, "alice@example.com", "slack")
		if code != exitProblem {
			t.Errorf("exit = %d, want %d", code, exitProblem)
		}
		if !env.OK || env.Result.Verdict != verdictBlocked {
			t.Errorf("ok=%t verdict=%s, want ok=true BLOCKED", env.OK, env.Result.Verdict)
		}
		if got := env.Result.Assessment.Reasons[0].Code; got != "USER_LOCKED_OUT" {
			t.Errorf("first reason = %s", got)
		}
	})
	t.Run("group assignment names the group", func(t *testing.T) {
		code, env := runWhy(t, "bob@example.com", slackID)
		if code != exitOK || env.Result.Verdict != verdictNoBlocker {
			t.Fatalf("exit=%d verdict=%s", code, env.Result.Verdict)
		}
		if v := env.Result.ViaGroups; len(v) != 1 || v[0].Name != "Engineering" {
			t.Errorf("via_groups = %+v", v)
		}
	})
	t.Run("not assigned", func(t *testing.T) {
		code, env := runWhy(t, "bob@example.com", "Jira")
		if code != exitProblem {
			t.Errorf("exit = %d", code)
		}
		if got := env.Result.Assessment.Reasons[0].Code; got != "NOT_ASSIGNED" {
			t.Errorf("reason = %s", got)
		}
	})
	t.Run("prefix-only match is AMBIGUOUS with candidates", func(t *testing.T) {
		code, env := runWhy(t, "bob@example.com", "Ji")
		if code != exitError || env.Error == nil || env.Error.Code != codeAmbiguous {
			t.Fatalf("exit=%d error=%+v", code, env.Error)
		}
		if n := len(env.Error.Details.Candidates); n != 2 {
			t.Errorf("candidates = %d, want 2", n)
		}
	})
	t.Run("unknown user status is INCONCLUSIVE, exit 1", func(t *testing.T) {
		code, env := runWhy(t, "carol@example.com", "Slack")
		if code != exitProblem || env.Result.Verdict != verdictInconclusive {
			t.Fatalf("exit=%d verdict=%s, want %d INCONCLUSIVE", code, env.Result.Verdict, exitProblem)
		}
		if env.Result.Assessment.Blocked {
			t.Error("unknown status must not be reported as a confirmed blocker")
		}
	})
	t.Run("unknown app", func(t *testing.T) {
		code, env := runWhy(t, "bob@example.com", "Nope")
		if code != exitError || env.Error == nil || env.Error.Code != codeNotFound {
			t.Fatalf("exit=%d error=%+v", code, env.Error)
		}
	})
}

func TestWhyText(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(validEnv, aliceReader()), "why", "alice@example.com", "Slack")
	if code != exitProblem {
		t.Errorf("exit = %d", code)
	}
	for _, want := range []string{"BLOCKED", "USER_LOCKED_OUT", "via group Engineering"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text output missing %q:\n%s", want, stdout)
		}
	}
}
