package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListUserAppsPage(_ context.Context, id, after string, limit int) (okta.UserAppsPage, error) {
	f.userAppsCall = append(f.userAppsCall, fmt.Sprintf("%s|%s|%d", id, after, limit))
	if f.userAppsErr != nil {
		return okta.UserAppsPage{}, f.userAppsErr
	}
	return f.userApps[id+"|"+after], nil
}

const (
	uaJiraID = "0oa2jira00000000002"
	uaDashID = "0oa3dash00000000003"
)

// userAccessWorld: alice (00u1) is in Engineering (00g1) and Platform (00g3).
// Slack is GROUP-assigned to both, Jira to an unrelated group, the dashboard
// directly. Page one has a continuation.
func userAccessWorld() *fakeReader {
	r := appMembersReader()
	r.groups["00u1"] = []okta.Group{{ID: "00g1", Name: "Engineering"}, {ID: "00g3", Name: "Platform"}}
	r.appGroupAs = map[string][]okta.Group{
		slackID:  {{ID: "00g3", Name: "Platform"}, {ID: "00g1", Name: "Engineering"}, {ID: "00g8", Name: "Other"}},
		uaJiraID: {{ID: "00g8", Name: "Other"}},
	}
	r.userApps = map[string]okta.UserAppsPage{
		"00u1|": {NextAfter: "p2", Apps: []okta.UserApp{
			{App: okta.App{ID: uaDashID, Label: "=Dash", Name: "dash", Status: "ACTIVE"}, Scope: okta.ScopeUser, AssignmentStatus: "ACTIVE"},
			{App: okta.App{ID: uaJiraID, Label: "Jira", Name: "jira", Status: "INACTIVE", SignOnMode: "SAML_2_0"}, Scope: okta.ScopeGroup, AssignmentStatus: "PROVISIONED"},
			{App: okta.App{ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE"}, Scope: okta.ScopeGroup, AssignmentStatus: "ACTIVE"},
		}},
		"00u1|p2": {Apps: []okta.UserApp{{App: okta.App{ID: jiraID, Label: "Zed", Name: "zed", Status: "ACTIVE"}, Scope: okta.ScopeUser, AssignmentStatus: "ACTIVE"}}},
	}
	return r
}

type accessProbe struct {
	*fakeReader
	lookups, userGroupReads int
	assignApps              []string
}

func (p *accessProbe) GetUser(ctx context.Context, ref string) (okta.User, error) {
	p.lookups++
	return p.fakeReader.GetUser(ctx, ref)
}
func (p *accessProbe) ListUserGroupsPage(ctx context.Context, id, after string, n int) (okta.UserGroupsPage, error) {
	p.userGroupReads++
	if n != 200 || after != "" {
		return okta.UserGroupsPage{}, okta.ErrAPI
	}
	return p.fakeReader.ListUserGroupsPage(ctx, id, after, n)
}
func (p *accessProbe) ListAppGroupAssignments(ctx context.Context, id, after string, max int) (okta.AppGroupAssignments, error) {
	p.assignApps = append(p.assignApps, id)
	if max != 200 || after != "" {
		return okta.AppGroupAssignments{}, okta.ErrAPI
	}
	return p.fakeReader.ListAppGroupAssignments(ctx, id, after, max)
}

type accessEnv struct {
	OK     bool             `json:"ok"`
	Result userAccessResult `json:"result"`
}

func runAccess(t *testing.T, r okta.Reader, args ...string) (int, accessEnv, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "access"}, args...)...)
	var env accessEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return code, env, out
}

func TestUserAccessRejectsWrongUserBeforeAppLookup(t *testing.T) {
	const ref = "00u1abcd2EFGH3ij4k5L"
	r := userAccessWorld()
	r.users[ref] = okta.User{ID: "00u2abcd2EFGH3ij4k5L"}
	code, env, out := runAccess(t, r, ref, "-o", "json")
	if code != 2 || env.OK || len(r.userAppsCall) != 0 {
		t.Fatalf("code=%d app calls=%v output=%s", code, r.userAppsCall, out)
	}
}

func TestUserAccessJSONContract(t *testing.T) {
	p := &accessProbe{fakeReader: userAccessWorld()}
	code, env, out := runAccess(t, p, "alice@example.com", "-o", "json")
	res := env.Result
	if code != exitOK || !env.OK || res.User.ID != "00u1" || res.Limit != 10 || len(res.Apps) != 3 {
		t.Fatalf("%d %s", code, out)
	}
	dash, jira, slack := res.Apps[0], res.Apps[1], res.Apps[2]
	if dash.Via != "direct" || dash.GroupEvidence != "not_applicable" || dash.Incomplete || len(dash.MatchedGroups) != 0 || dash.MatchedGroups == nil {
		t.Errorf("direct: %+v", dash)
	}
	if jira.Via != "group" || jira.GroupEvidence != "unknown" || jira.AppStatus != "INACTIVE" || jira.AssignmentStatus != "PROVISIONED" || len(jira.MatchedGroups) != 0 || jira.Incomplete {
		t.Errorf("unknown: %+v", jira)
	}
	want := []peerGroup{{ID: "00g1", Name: "Engineering"}, {ID: "00g3", Name: "Platform"}}
	if slack.GroupEvidence != "matched" || !reflect.DeepEqual(slack.MatchedGroups, want) {
		t.Errorf("multiple groups: %+v", slack)
	}
	if !res.AppsTruncated || !res.Truncated || res.NextCursor == "" || res.RowsIncomplete != 0 || res.UserGroupsIncomplete {
		t.Errorf("truncation: %+v", res)
	}
	if !strings.Contains(res.Note, "not a claim of effective access") {
		t.Errorf("note: %q", res.Note)
	}
	// Budget: one lookup, one app page, one shared user-groups read, one
	// assignment read per GROUP app only.
	if p.lookups != 1 || len(p.userAppsCall) != 1 || p.userGroupReads != 1 || !reflect.DeepEqual(p.assignApps, []string{uaJiraID, slackID}) {
		t.Errorf("calls: lookups=%d apps=%v ug=%d assign=%v", p.lookups, p.userAppsCall, p.userGroupReads, p.assignApps)
	}
	if p.userAppsCall[0] != "00u1||10" {
		t.Errorf("call: %v", p.userAppsCall)
	}
	for _, k := range []string{`"via"`, `"group_evidence"`, `"matched_groups"`, `"app_status"`, `"assignment_status"`, `"incomplete"`, `"apps_truncated"`, `"rows_incomplete"`, `"user_groups_incomplete"`} {
		if !strings.Contains(out, k) {
			t.Errorf("missing %s", k)
		}
	}
}

func TestUserAccessOnlyDirectSkipsGroupReads(t *testing.T) {
	r := userAccessWorld()
	r.userApps["00u1|"] = okta.UserAppsPage{Apps: r.userApps["00u1|"].Apps[:1]}
	p := &accessProbe{fakeReader: r}
	code, env, _ := runAccess(t, p, "alice@example.com", "-o", "json")
	if code != exitOK || p.userGroupReads != 0 || len(p.assignApps) != 0 || env.Result.Truncated || env.Result.NextCursor != "" {
		t.Errorf("%d %+v ug=%d assign=%v", code, env.Result, p.userGroupReads, p.assignApps)
	}
}

func TestUserAccessEmptyAndLimit(t *testing.T) {
	r := userAccessWorld()
	r.userApps = nil
	code, env, out := runAccess(t, r, "alice@example.com", "--limit", "20", "-o", "json")
	if code != exitOK || env.Result.Apps == nil || len(env.Result.Apps) != 0 || r.userAppsCall[0] != "00u1||20" {
		t.Errorf("%d %s %v", code, out, r.userAppsCall)
	}
	code, text, _ := runCLI(t, depsWith(validEnv, r), "user", "access", "alice@example.com")
	if code != exitOK || !strings.Contains(text, "No app assignments found.") {
		t.Errorf("%d %s", code, text)
	}
}

func TestUserAccessResumeCursor(t *testing.T) {
	r := userAccessWorld()
	_, env, _ := runAccess(t, r, "alice@example.com", "--limit", "3", "-o", "json")
	cur := env.Result.NextCursor
	code, env2, out := runAccess(t, r, "alice@example.com", "--after", cur, "-o", "json")
	if code != exitOK || len(env2.Result.Apps) != 1 || env2.Result.Limit != 3 || env2.Result.Truncated || r.userAppsCall[1] != "00u1|p2|3" {
		t.Fatalf("%d %s %v", code, out, r.userAppsCall)
	}
	for name, args := range map[string][]string{
		"limit mismatch": {"alice@example.com", "--after", cur, "--limit", "4"},
		"user mismatch":  {"bob@example.com", "--after", cur},
		"junk":           {"alice@example.com", "--after", "junk"},
		"empty":          {"alice@example.com", "--after", ""},
		"tampered":       {"alice@example.com", "--after", cur + "A"},
	} {
		before := len(r.userAppsCall)
		code, env, out := runAccess(t, r, append(args, "-o", "json")...)
		if code != exitError || env.OK || errCode(t, out) != "USAGE" || len(r.userAppsCall) != before {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
}

func TestUserAccessInvalidInputBeforeIO(t *testing.T) {
	for name, args := range map[string][]string{
		"limit 0":  {"alice@example.com", "--limit", "0"},
		"limit 21": {"alice@example.com", "--limit", "21"},
		"blank":    {" "},
		"slash":    {"a/b"},
		"extra":    {"a", "b"},
		"none":     {},
	} {
		p := &accessProbe{fakeReader: userAccessWorld()}
		code, out, _ := runCLI(t, depsWith(validEnv, p), append(append([]string{"user", "access"}, args...), "-o", "json")...)
		if code != exitError || errCode(t, out) != "USAGE" || p.lookups != 0 || len(p.userAppsCall) != 0 {
			t.Errorf("%s: %d %s lookups=%d", name, code, out, p.lookups)
		}
	}
}

func TestUserAccessClippedSources(t *testing.T) {
	// Assigned groups clipped for one app: only that GROUP row is incomplete.
	r := userAccessWorld()
	many := []okta.Group{{ID: "00g1", Name: "Engineering"}}
	for i := 0; i < 200; i++ {
		many = append(many, okta.Group{ID: fmt.Sprintf("00gx%03d", i), Name: "X"})
	}
	r.appGroupAs[slackID] = many
	r.userApps["00u1|"] = okta.UserAppsPage{Apps: r.userApps["00u1|"].Apps} // no app continuation
	code, env, out := runAccess(t, r, "alice@example.com", "-o", "json")
	res := env.Result
	if code != exitOK || res.AppsTruncated || res.NextCursor != "" || !res.Truncated || res.RowsIncomplete != 1 ||
		res.Apps[1].Incomplete || !res.Apps[2].Incomplete || res.Apps[2].GroupEvidence != "matched" || res.UserGroupsIncomplete {
		t.Fatalf("%d %s", code, out)
	}
	_, text, _ := runCLI(t, depsWith(validEnv, r), "user", "access", "alice@example.com")
	if !strings.Contains(text, "[incomplete]") || !strings.Contains(text, "Truncated: yes") {
		t.Errorf("text: %s", text)
	}

	// The user's groups are clipped: every GROUP row is incomplete, even unknown ones.
	r = userAccessWorld()
	cl := &userGroupsClipped{fakeReader: r}
	code, env, out = runAccess(t, cl, "alice@example.com", "-o", "json")
	res = env.Result
	if code != exitOK || !res.UserGroupsIncomplete || res.RowsIncomplete != 2 || !res.Apps[1].Incomplete || !res.Apps[2].Incomplete || res.Apps[0].Incomplete || !res.AppsTruncated || res.NextCursor == "" {
		t.Fatalf("%d %s", code, out)
	}
}

type userGroupsClipped struct{ *fakeReader }

func (u *userGroupsClipped) ListUserGroupsPage(ctx context.Context, id, after string, n int) (okta.UserGroupsPage, error) {
	p, err := u.fakeReader.ListUserGroupsPage(ctx, id, after, n)
	p.NextAfter = "more"
	return p, err
}

func TestUserAccessErrorsAreAllOrNothing(t *testing.T) {
	type mut func(*fakeReader)
	for name, m := range map[string]mut{
		"apps forbidden":      func(r *fakeReader) { r.userAppsErr = okta.ErrForbidden },
		"assignments failing": func(r *fakeReader) { r.appMemErr = okta.ErrForbidden },
		"user groups empty id": func(r *fakeReader) {
			r.groups["00u1"] = append(r.groups["00u1"], okta.Group{ID: "", Name: "Ghost"})
		},
		"assigned group empty id": func(r *fakeReader) {
			r.appGroupAs[slackID] = append(r.appGroupAs[slackID], okta.Group{ID: "", Name: "Ghost"})
		},
		"assigned group slash id": func(r *fakeReader) {
			r.appGroupAs[slackID] = append(r.appGroupAs[slackID], okta.Group{ID: "a/b", Name: "Ghost"})
		},
		"bad scope": func(r *fakeReader) {
			pg := r.userApps["00u1|"]
			pg.Apps[0].Scope = "WHATEVER"
		},
		"duplicate app": func(r *fakeReader) {
			pg := r.userApps["00u1|"]
			pg.Apps[1].App.ID = pg.Apps[0].App.ID
		},
		"bad app id": func(r *fakeReader) {
			pg := r.userApps["00u1|"]
			pg.Apps[0].App.ID = ""
		},
		"repeated cursor": func(r *fakeReader) {
			pg := r.userApps["00u1|p2"]
			pg.NextAfter = "p2"
			r.userApps["00u1|p2"] = pg
		},
	} {
		r := userAccessWorld()
		m(r)
		args := []string{"alice@example.com", "-o", "json"}
		if name == "repeated cursor" {
			_, env, _ := runAccess(t, r, "alice@example.com", "-o", "json")
			args = []string{"alice@example.com", "--after", env.Result.NextCursor, "-o", "json"}
		}
		code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "access"}, args...)...)
		if code != exitError || strings.Contains(out, `"apps"`) || strings.Contains(out, `"matched_groups"`) || decodeEnvelope(t, out).OK {
			t.Errorf("%s: %d %s", name, code, out)
		}
		code, out, _ = runCLI(t, depsWith(validEnv, r), append([]string{"user", "access"}, append(args[:len(args)-1], "csv")...)...)
		if code != exitError || out != "" {
			t.Errorf("%s csv: %d %q", name, code, out)
		}
	}
	// A user the lookup cannot find never reaches the apps read.
	r := userAccessWorld()
	code, _, _ := runCLI(t, depsWith(validEnv, r), "user", "access", "nobody@example.com", "-o", "json")
	if code != exitError || len(r.userAppsCall) != 0 {
		t.Errorf("unknown user: %d %v", code, r.userAppsCall)
	}
}

func TestUserAccessTextAndCSV(t *testing.T) {
	code, text, _ := runCLI(t, depsWith(validEnv, userAccessWorld()), "user", "access", "alice@example.com")
	if code != exitOK {
		t.Fatalf("%d %s", code, text)
	}
	for _, want := range []string{"User: alice@example.com (00u1)", "Engineering (00g1), Platform (00g3)", "unknown", "direct", "Truncated: more apps exist; resume with --after (next_cursor: ua1.", "not a claim of effective access"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	code, out, meta := runCLI(t, depsWith(validEnv, userAccessWorld()), "user", "access", "alice@example.com", "-o", "csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if code != exitOK || err != nil || len(rows) != 4 {
		t.Fatalf("%d %v %q", code, err, out)
	}
	if strings.Join(rows[0], ",") != "app_id,label,name,app_status,sign_on_mode,scope,via,assignment_status,group_evidence,matched_groups,incomplete" {
		t.Errorf("header %v", rows[0])
	}
	if rows[1][1] != "'=Dash" {
		t.Errorf("formula cell not neutralised: %q", rows[1][1])
	}
	if rows[3][9] != "Engineering (00g1), Platform (00g3)" || rows[3][10] != "false" || rows[2][8] != "unknown" {
		t.Errorf("rows: %v", rows)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(meta), &m); err != nil || m["truncated"] != true || m["user_id"] != "00u1" || !strings.HasPrefix(fmt.Sprint(m["next_cursor"]), "ua1.") {
		t.Errorf("meta %v %q", err, meta)
	}
}

func TestUserAccessScopeGuardIsUsersAndApps(t *testing.T) {
	if got := commandScopes["user access"]; !reflect.DeepEqual(got, []string{scopeUsers, scopeApps}) {
		t.Errorf("scopes %v", got)
	}
	if got := methodScopes["ListUserAppsPage"]; !reflect.DeepEqual(got, []string{scopeApps}) {
		t.Errorf("method scopes %v", got)
	}
}
