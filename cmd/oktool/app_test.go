package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yuandrk/okt/internal/config"
	"reflect"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	enduserID  = "0oa1enduser000000001"
	emptyAppID = "0oa1emptyapp00000002"
)

func appMembersReader() *fakeReader {
	r := aliceReader()
	r.apps = append(r.apps,
		okta.App{ID: enduserID, Label: "Okta Dashboard", Name: "okta_enduser", Status: "ACTIVE"},
		okta.App{ID: emptyAppID, Label: "Empty", Name: "empty", Status: "INACTIVE"},
	)
	r.apps[0].Name = "slack"
	r.appUsers = map[string][]okta.AppUser{
		slackID: {
			{ID: "00u3", Login: "carol@example.com", Status: "ACTIVE", Scope: okta.ScopeUser},
			{ID: "00u1", Login: "alice@example.com", Status: "LOCKED_OUT", Scope: okta.ScopeGroup},
			{ID: "00u2", Login: "bob@example.com", Status: "ACTIVE", Scope: okta.ScopeGroup},
		},
		enduserID: {{ID: "00u1", Login: "alice@example.com", Status: "ACTIVE", Scope: okta.ScopeUser}},
	}
	r.appGroupAs = map[string][]okta.Group{slackID: {{ID: "00g1", Name: "Engineering"}, {ID: "00g2", Name: "Ops"}}}
	return r
}

type appEnv struct {
	OK     bool             `json:"ok"`
	Result appMembersResult `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Details struct {
			Candidates []okta.App `json:"candidates"`
		} `json:"details"`
	} `json:"error"`
}

func appMembers(t *testing.T, r *fakeReader, args ...string) (int, appEnv, string) {
	t.Helper()
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"app", "members"}, args...)...)
	var env appEnv
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("decode: %v\n%s", err, stdout)
	}
	return code, env, stdout
}

func TestAppMembersByLabelAndID(t *testing.T) {
	for _, ref := range []string{"slack", slackID} {
		r := appMembersReader()
		code, env, _ := appMembers(t, r, ref, "-o", "json")
		res := env.Result
		if code != exitOK || !env.OK || res.App != (appRef{ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE"}) {
			t.Fatalf("%s: code=%d env=%+v", ref, code, env)
		}
		if len(res.Users) != 3 || res.UsersTruncated || res.GroupsTruncated || len(res.Groups) != 2 || res.BuiltIn || res.Note != "" {
			t.Errorf("%s: %+v", ref, res)
		}
		scopes := map[string]string{}
		for _, u := range res.Users {
			scopes[u.Login] = u.Scope
		}
		if scopes["carol@example.com"] != "USER" || scopes["alice@example.com"] != "GROUP" {
			t.Errorf("scopes: %v", scopes)
		}
		if len(r.appMemMax) != 2 || r.appMemMax[0] != 20 || r.appMemMax[1] != 20 {
			t.Errorf("limits: %v", r.appMemMax)
		}
	}
}

func TestAppMembersLimitPerListTruncation(t *testing.T) {
	r := appMembersReader()
	code, env, _ := appMembers(t, r, "Slack", "--limit", "2", "-o", "json")
	// 3 users > 2 (truncated); exactly 2 groups at limit 2 (not truncated): flags are per list.
	if code != exitOK || !env.Result.UsersTruncated || env.Result.GroupsTruncated || len(env.Result.Users) != 2 || len(env.Result.Groups) != 2 {
		t.Errorf("code=%d %+v", code, env.Result)
	}
	_, env, _ = appMembers(t, r, "Slack", "--limit", "1", "-o", "json")
	if !env.Result.UsersTruncated || !env.Result.GroupsTruncated || len(env.Result.Groups) != 1 {
		t.Errorf("limit 1: %+v", env.Result)
	}
}

func TestAppMembersEmptyListsAreArrays(t *testing.T) {
	_, _, out := appMembers(t, appMembersReader(), "Empty", "-o", "json")
	c := compactJSON(out)
	if !strings.Contains(c, `"users":[]`) || !strings.Contains(c, `"groups":[]`) {
		t.Errorf("empty lists must be []: %s", out)
	}
}

func TestAppMembersBuiltIn(t *testing.T) {
	code, env, _ := appMembers(t, appMembersReader(), "Okta Dashboard", "-o", "json")
	if code != exitOK || !env.Result.BuiltIn || !strings.Contains(env.Result.Note, "without an assignment") {
		t.Errorf("code=%d %+v", code, env.Result)
	}
	// Match is on the technical name, never the label.
	r := appMembersReader()
	r.apps = append(r.apps, okta.App{ID: "0oa1fakebuiltin00003", Label: "okta_enduser", Name: "custom", Status: "ACTIVE"})
	_, env, _ = appMembers(t, r, "0oa1fakebuiltin00003", "-o", "json")
	if env.Result.BuiltIn {
		t.Error("label must not make an app built-in")
	}
}

func TestAppMembersLimitValidationAndBlank(t *testing.T) {
	for _, l := range []string{"0", "-1", "1001"} {
		r := appMembersReader()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "app", "members", "Slack", "--limit", l, "-o", "json")
		if code != exitError || errCode(t, stdout) != codeUsage || len(r.appMemMax) != 0 {
			t.Errorf("limit %s: code=%d %s", l, code, stdout)
		}
	}
	if code, _, _ := appMembers(t, appMembersReader(), "Slack", "--limit", "1000", "-o", "json"); code != exitOK {
		t.Error("limit 1000 must be accepted")
	}
	for _, ref := range []string{"", "   "} {
		r := appMembersReader()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "app", "members", ref, "-o", "json")
		if code != exitError || errCode(t, stdout) != codeUsage || len(r.appMemMax) != 0 {
			t.Errorf("blank %q: code=%d %s", ref, code, stdout)
		}
	}
}

func TestAppMembersResolutionErrors(t *testing.T) {
	cases := []struct {
		name, ref, code string
		cands           int
	}{
		{"prefix only", "Jira S", codeAmbiguous, 1},
		{"several prefix", "Jir", codeAmbiguous, 2},
		{"not found", "Nope", codeNotFound, 0},
		{"unknown ID", "0oa1unknown000000009", codeNotFound, 0},
	}
	for _, c := range cases {
		r := appMembersReader()
		code, env, _ := appMembers(t, r, c.ref, "-o", "json")
		if code != exitError || env.Error == nil || env.Error.Code != c.code || len(env.Error.Details.Candidates) != c.cands || len(r.appMemMax) != 0 {
			t.Errorf("%s: code=%d env=%+v", c.name, code, env)
		}
	}
}

func TestAppMembersAPIErrorFailsClosed(t *testing.T) {
	r := appMembersReader()
	r.appMemErr = errors.Join(okta.ErrAPI, errors.New("boom"))
	code, env, _ := appMembers(t, r, "Slack", "-o", "json")
	if code != exitError || env.Error == nil || env.Error.Code != codeOktaAPI || len(env.Result.Users) != 0 {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestAppMembersText(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, appMembersReader()), "app", "members", "Slack", "--limit", "2")
	for _, want := range []string{"App: Slack (", "alice@example.com", "Truncated: more user assignment source pages", "Engineering", "not a sign-in guarantee"} {
		if code != exitOK || !strings.Contains(out, want) {
			t.Errorf("missing %q (code=%d)\n%s", want, code, out)
		}
	}
	_, out, _ = runCLI(t, depsWith(validEnv, appMembersReader()), "app", "members", "Okta Dashboard")
	if !strings.Contains(out, "Built-in Okta app") {
		t.Errorf("built-in note missing:\n%s", out)
	}
}

func TestAppMembersDescribeAndReadOnly(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	var found bool
	for _, c := range d.Commands {
		if c.Command == "app members" {
			found = true
			if !c.ReadOnly || c.WritesLocalState {
				t.Errorf("flags: %+v", c)
			}
			defaults := map[string]string{"limit": "20", "after": "", "scope": ""}
			for _, f := range c.Flags {
				if d, ok := defaults[f.Name]; ok {
					if f.Default != d {
						t.Errorf("%s default %q, want %q", f.Name, f.Default, d)
					}
					delete(defaults, f.Name)
				}
				if f.Name == "snapshot" {
					t.Error("app members must have no --snapshot")
				}
			}
			if len(defaults) > 0 {
				t.Errorf("missing flags: %v", defaults)
			}
		}
	}
	if !found {
		t.Error("app members missing from describe")
	}
}

func TestAppFixtureIDsAreValid(t *testing.T) {
	for _, id := range []string{enduserID, emptyAppID, "0oa1unknown000000009", "0oa1fakebuiltin00003"} {
		if !looksLikeAppID(id) {
			t.Errorf("%q is not a valid 20-char app ID", id)
		}
	}
}

func TestAppMembersResumeAsymmetric(t *testing.T) {
	for _, longUsers := range []bool{false, true} {
		r := appMembersReader()
		if !longUsers {
			r.appUsers[slackID] = r.appUsers[slackID][:1]
		}
		var users, groups []string
		var cursor string
		for page := 0; ; page++ {
			if page > 3 {
				t.Fatal("did not finish")
			}
			args := []string{"Slack", "--limit", "1", "-o", "json"}
			if page != 0 {
				args = append(args, "--after", cursor)
			}
			code, e, _ := appMembers(t, r, args...)
			if code != exitOK {
				t.Fatal(e)
			}
			for _, u := range e.Result.Users {
				users = append(users, u.ID)
			}
			for _, g := range e.Result.Groups {
				groups = append(groups, g.ID)
			}
			cursor = e.Result.NextCursor
			if cursor == "" {
				break
			}
		}
		expected := "00u3"
		if longUsers {
			expected += ",00u1,00u2"
		}
		if strings.Join(users, ",") != expected || strings.Join(groups, ",") != "00g1,00g2" || len(r.appMemMax) != len(users)+len(groups) {
			t.Fatalf("users %v groups %v calls %v", users, groups, r.appMemMax)
		}
	}
}
func TestAppMembersFilteredPages(t *testing.T) {
	for _, scope := range []string{"GROUP", "USER"} {
		r := appMembersReader()
		args := []string{"Slack", "--scope", scope, "--limit", "1", "-o", "json"}
		var cursor string
		for i, source := range r.appUsers[slackID] {
			a := append([]string{}, args...)
			if i > 0 {
				a = append(a, "--after", cursor)
			}
			code, e, out := appMembers(t, r, a...)
			v := e.Result
			cursor = v.NextCursor
			if code != exitOK || v.GroupsQueried || !strings.Contains(out, `"groups_queried"`) || len(v.Groups) != 0 || v.GroupsTruncated || len(r.appMemMax) != i+1 || v.FilterNote == "" || v.Scope != scope || (cursor != "") != (i < 2) || v.UsersTruncated != (i < 2) {
				t.Fatal(out)
			}
			if source.Scope == scope {
				if len(v.Users) != 1 || v.Users[0].ID != source.ID {
					t.Fatal(out)
				}
			} else if len(v.Users) != 0 {
				t.Fatal(out)
			}
		}
	}
}
func TestAppMembersRejectsInvalidContinuationAndScope(t *testing.T) {
	_, e, _ := appMembers(t, appMembersReader(), "Slack", "--limit", "1", "-o", "json")
	cursor := e.Result.NextCursor
	for _, args := range [][]string{{"Empty", "--after", cursor}, {"Slack", "--after", cursor, "--scope", "GROUP"}, {"Slack", "--after="}, {"Slack", "--after", "junk"}, {"Slack", "--after", strings.Repeat("A", maxAppCursorBytes+1)}, {"Slack", "--scope="}, {"Slack", "--scope", "user"}} {
		r := appMembersReader()
		code, e, _ := appMembers(t, r, append(args, "-o", "json")...)
		if code != exitError || e.Error == nil || e.Error.Code != codeUsage || len(r.appMemMax) != 0 {
			t.Fatalf("code=%d error=%+v calls=%v", code, e.Error, r.appMemMax)
		}
	}
}

func TestAppCursorStrictRoundTrip(t *testing.T) {
	worst := strings.Repeat("<", 1024)
	c := appCursor{Version: 1, App: slackID, Users: worst, Groups: worst, Limit: 20}
	encoded, err := c.encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := parseAppCursor(encoded)
	if err != nil || back != c {
		t.Fatal("could not round-trip maximum cursor")
	}
	for _, bad := range []string{`{"v":1,"app":"` + slackID + `","scope":"","groups":""}`, `{"v":1,"app":"` + slackID + `","scope":"","users":"x","users":"y","groups":""}`, `{"v":1,"app":"` + slackID + `","scope":"GROUP","users":"x","groups":"y"}`} {
		if _, err := parseAppCursor(base64.RawURLEncoding.EncodeToString([]byte(bad))); err == nil {
			t.Errorf("accepted malformed state %s", bad)
		}
	}
}

type appGroupsForbidden struct{ *fakeReader }

func (r appGroupsForbidden) ListAppGroupAssignments(context.Context, string, string, int) (okta.AppGroupAssignments, error) {
	return okta.AppGroupAssignments{}, okta.ErrForbidden
}
func TestAppGroupFailureSuppressesUsers(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, appGroupsForbidden{appMembersReader()}), "app", "members", "Slack", "-o", "json")
	if code != exitError || strings.Contains(out, "carol@example.com") || errCode(t, out) != codeForbidden {
		t.Fatal(out)
	}
}

func TestExplicitAppIDMismatchBeforeReader(t *testing.T) {
	_, first, _ := appMembers(t, appMembersReader(), "Slack", "--limit", "1", "-o", "json")
	d := depsWith(validEnv, nil)
	d.newReader = func(config.Config) (okta.Reader, error) { t.Fatal("built reader for mismatched ID"); return nil, nil }
	for _, id := range []string{emptyAppID, "0oa1unknown000000009"} {
		code, out, _ := runCLI(t, d, "app", "members", id, "--after", first.Result.NextCursor, "-o", "json")
		if code != exitError || errCode(t, out) != codeUsage {
			t.Fatal(out)
		}
	}
}

func TestAppHelpIDExample(t *testing.T) {
	cmd := newAppMembersCmd(&rootOptions{})
	for _, line := range strings.Split(cmd.Example, "\n") {
		args := strings.Fields(line)
		if len(args) >= 4 && strings.HasPrefix(args[3], "0oa") {
			if !looksLikeAppID(args[3]) {
				t.Fatal("invalid example ID", line)
			}
			return
		}
	}
	t.Fatal("missing example ID")
}

func TestGroupMinimumLimitReplay(t *testing.T) {
	r := appMembersReader()
	id := "app.with-nonstandard-id"
	r.apps[0].ID = id
	r.appGroupAs[id] = nil
	for i := 0; i < 25; i++ {
		r.appGroupAs[id] = append(r.appGroupAs[id], okta.Group{ID: fmt.Sprintf("group:%d", i)})
	}
	args := []string{"Slack", "--limit", "7", "-o", "json"}
	var got []okta.Group
	for i, n := range []int{7, 7, 6, 5} {
		code, e, out := appMembers(t, r, args...)
		v := e.Result
		if code != exitOK || len(v.Groups) != n || v.GroupsTruncated != (i < 3) || (v.NextCursor != "") != (i < 3) {
			t.Fatal(out)
		}
		got = append(got, v.Groups...)
		args = []string{"Slack", "--after", v.NextCursor, "-o", "json"} // omitted limit is restored, not reset to default
		if i == 0 {
			calls := len(r.appMemMax)
			code, bad, _ := appMembers(t, r, append(args, "--limit", "20")...)
			if code != exitError || bad.Error == nil || bad.Error.Code != codeUsage || len(r.appMemMax) != calls {
				t.Fatal("accepted changed limit")
			}
		}
	}
	if !reflect.DeepEqual(got, r.appGroupAs[id]) || !reflect.DeepEqual(r.appMemMax, []int{7, 20, 20, 20, 20}) {
		t.Fatalf("ids=%v requests=%v", got, r.appMemMax)
	}
}
func TestGroupReplayWithFreshNextTokens(t *testing.T) {
	groups := make([]okta.Group, 25)
	for i := range groups {
		groups[i].ID = fmt.Sprintf("group%02d", i)
	}
	c := appCursor{Limit: 7}
	var got []okta.Group
	for i, want := range []int{7, 7, 6, 5} {
		page := okta.AppGroupAssignments{Groups: groups[:20], NextAfter: fmt.Sprintf("fresh-%d", i)}
		if i == 3 {
			if c.Groups != "fresh-2" {
				t.Fatalf("next request must use latest token, got %q", c.Groups)
			}
			page = okta.AppGroupAssignments{Groups: groups[20:]}
		} else if c.Groups != "" {
			t.Fatalf("advanced before consuming first page: %q", c.Groups)
		}
		rows, err := c.consumeGroupPage(page)
		if err != nil || len(rows) != want {
			t.Fatalf("step %d: rows=%d err=%v", i, len(rows), err)
		}
		got = append(got, rows...)
	}
	if !reflect.DeepEqual(groups, got) || c.Groups != "" || c.Skip != 0 {
		t.Fatal("did not finish with the complete original list")
	}
}

func TestChangedGroupReplayFailsClosed(t *testing.T) {
	r := appMembersReader()
	_, e, _ := appMembers(t, r, "Slack", "--limit", "1", "-o", "json")
	r.appGroupAs[slackID][0].ID = "changed"
	code, e, out := appMembers(t, r, "Slack", "--after", e.Result.NextCursor, "-o", "json")
	if code != exitError || e.Error == nil || e.Error.Code != codeOktaAPI || strings.Contains(out, "alice@example.com") {
		t.Fatal(out)
	}
}
