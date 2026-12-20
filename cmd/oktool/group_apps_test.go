package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListGroupAppsPage(_ context.Context, groupID, after string, limit int) (okta.AppsPage, error) {
	f.groupAppsCalls = append(f.groupAppsCalls, groupID+"|"+after+"|"+strconv.Itoa(limit))
	if f.err != nil {
		return okta.AppsPage{}, f.err
	}
	return f.groupApps[groupID+"|"+after], nil
}

func groupAppsWorld() *fakeReader {
	r := groupReader()
	r.groupApps = map[string]okta.AppsPage{
		adminsID + "|": {NextAfter: "p2", Apps: []okta.App{
			{ID: "0oa1aaaaaaaaaaaaaaaa", Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
			{ID: "0oa2aaaaaaaaaaaaaaaa", Label: "=Evil\x1b[31m", Name: "evil", Status: "INACTIVE", SignOnMode: "OPENID_CONNECT"},
		}},
		adminsID + "|p2": {Apps: []okta.App{{ID: "0oa3aaaaaaaaaaaaaaaa", Label: "Zoom", Name: "zoom", Status: "ACTIVE"}}},
	}
	return r
}

type groupAppsEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		Group      okta.GroupRef   `json:"group"`
		Apps       json.RawMessage `json:"apps"`
		Truncated  bool            `json:"truncated"`
		NextCursor string          `json:"next_cursor"`
	} `json:"result"`
}

func runGroupApps(t *testing.T, r okta.Reader, args ...string) (int, groupAppsEnv, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"group", "apps"}, args...)...)
	var env groupAppsEnv
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("bad JSON: %v\n%s", err, out)
		}
	}
	return code, env, out
}

func TestGroupAppsValidation(t *testing.T) {
	for name, args := range map[string][]string{
		"no arg":     {},
		"two args":   {adminsID, "x"},
		"blank":      {"  "},
		"padded":     {" Admins"},
		"control":    {"Ad\x01min"},
		"too long":   {strings.Repeat("a", 257)},
		"bad id":     {"00g1admins/000000001"},
		"limit 0":    {adminsID, "--limit", "0"},
		"limit 201":  {adminsID, "--limit", "201"},
		"bad after":  {adminsID, "--after", "junk"},
		"empty aft.": {adminsID, "--after", ""},
	} {
		r := groupAppsWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append(append([]string{"group", "apps"}, args...), "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.groupAppsCalls) != 0 || r.groupGets+r.groupLists != 0 {
			t.Errorf("%s: %d %s %s calls=%v", name, code, out, errOut, r.groupAppsCalls)
		}
	}
}

func TestGroupAppsJSONPaginationAndBinding(t *testing.T) {
	for _, ref := range []string{adminsID, "admins"} {
		r := groupAppsWorld()
		code, env, out := runGroupApps(t, r, ref, "--limit", "7", "-o", "json")
		if code != exitOK || env.Result.Group.ID != adminsID || !env.Result.Truncated || env.Result.NextCursor == "" ||
			r.groupAppsCalls[0] != adminsID+"||7" || !strings.Contains(compact(out), `"sign_on_mode":"SAML_2_0"`) {
			t.Fatalf("%s: %d %v\n%s", ref, code, r.groupAppsCalls, out)
		}
		cur := env.Result.NextCursor
		code, env, out = runGroupApps(t, r, ref, "--after", cur, "-o", "json")
		if code != exitOK || r.groupAppsCalls[1] != adminsID+"|p2|7" || env.Result.Truncated || strings.Contains(out, "next_cursor") {
			t.Fatalf("%s: %d %v\n%s", ref, code, r.groupAppsCalls, out)
		}
		n := len(r.groupAppsCalls)
		for name, args := range map[string][]string{
			"other group id":   {opsID},
			"other group name": {"Empty"},
			"other limit":      {ref, "--limit", "8"},
		} {
			code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"group", "apps", "--after", cur, "-o", "json"}, args...)...)
			if code != exitError || errCode(t, out) != codeUsage {
				t.Errorf("%s: %d %s", name, code, out)
			}
		}
		if len(r.groupAppsCalls) != n {
			t.Errorf("mismatched cursors reached Okta: %v", r.groupAppsCalls)
		}
		// Same limit explicitly repeated is accepted.
		if code, _, _ := runGroupApps(t, r, ref, "--after", cur, "--limit", "7", "-o", "json"); code != exitOK {
			t.Errorf("repeated limit: %d", code)
		}
	}
}

func TestGroupAppsDefaultLimitAndEmpty(t *testing.T) {
	r := groupAppsWorld()
	code, env, out := runGroupApps(t, r, emptyGrpID, "-o", "json")
	if code != exitOK || r.groupAppsCalls[0] != emptyGrpID+"||20" || string(env.Result.Apps) != "[]" || env.Result.Truncated {
		t.Fatalf("%d %v\n%s", code, r.groupAppsCalls, out)
	}
	code, text, _ := runCLI(t, depsWith(validEnv, r), "group", "apps", emptyGrpID)
	if code != exitOK || !strings.Contains(text, "Apps: 0") || !strings.Contains(text, "not effective access") {
		t.Fatalf("%d %s", code, text)
	}
}

func TestGroupAppsAmbiguityAndErrors(t *testing.T) {
	r := groupAppsWorld()
	for name, ref := range map[string]string{"prefix": "Admin", "duplicate": "ops"} {
		code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "apps", ref, "-o", "json")
		if code != exitError || errCode(t, out) != "AMBIGUOUS" {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "apps", "Nope", "-o", "json")
	if code != exitError || errCode(t, out) != codeNotFound || !strings.Contains(errHint(t, out), "No group with this ID or name") {
		t.Errorf("not found: %d %s", code, out)
	}
	if len(r.groupAppsCalls) != 0 {
		t.Errorf("apps read after failed resolution: %v", r.groupAppsCalls)
	}
}

func TestGroupAppsTextAndCSVSafety(t *testing.T) {
	d := depsWith(validEnv, groupAppsWorld())
	code, out, _ := runCLI(t, d, "group", "apps", "Admins")
	if code != exitOK || !strings.Contains(out, "Group: Admins ("+adminsID) || !strings.Contains(out, "LABEL") || !strings.Contains(out, "0oa1aaaaaaaaaaaaaaaa") ||
		!strings.Contains(out, "Truncated:") || !strings.Contains(out, "Assignments only") || strings.Contains(out, "\x1b") {
		t.Fatalf("%d %q", code, out)
	}
	code, out, errOut := runCLI(t, d, "group", "apps", "Admins", "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,label,name,status,sign_on_mode\n") || !strings.Contains(out, "'=Evil") ||
		!strings.Contains(errOut, `"truncated":true`) || !strings.Contains(errOut, adminsID) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
}

func TestGroupAppsCursorRoundTrip(t *testing.T) {
	c := groupAppsCursor{groupID: adminsID, after: "abc", limit: 20}
	got, err := parseGroupAppsCursor(c.encode())
	if err != nil || got != c {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", c.encode() + "x", "ga2." + adminsID + ".20.YWJj", "ga1." + adminsID + ".0.YWJj", "ga1." + adminsID + ".201.YWJj", "ga1.a/b.20.YWJj", "ga1." + adminsID + ".20."} {
		if _, err := parseGroupAppsCursor(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
