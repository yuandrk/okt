package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListAppsPage(_ context.Context, q, status, after string, limit int) (okta.AppsPage, error) {
	f.appsCalls = append(f.appsCalls, q+"|"+status+"|"+after+"|"+strconv.Itoa(limit))
	if f.err != nil {
		return okta.AppsPage{}, f.err
	}
	return f.appsPages[after], nil
}

func appsWorld() *fakeReader {
	return &fakeReader{appsPages: map[string]okta.AppsPage{
		"": {NextAfter: "p2", Apps: []okta.App{
			{ID: "0oa1aaaaaaaaaaaaaaaa", Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
			{ID: "0oa2aaaaaaaaaaaaaaaa", Label: "=Evil", Name: "evil", Status: "INACTIVE", SignOnMode: "OPENID_CONNECT"},
		}},
		"p2": {Apps: []okta.App{{ID: "0oa3aaaaaaaaaaaaaaaa", Label: "Zoom", Name: "zoom", Status: "ACTIVE"}}},
	}}
}

func TestAppsValidation(t *testing.T) {
	for name, args := range map[string][]string{
		"status":     {"apps", "--status", "active"},
		"limit 0":    {"apps", "--limit", "0"},
		"limit 201":  {"apps", "--limit", "201"},
		"bad after":  {"apps", "--after", "junk"},
		"positional": {"apps", "x"},
	} {
		r := appsWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.appsCalls) != 0 {
			t.Errorf("%s: %d %s %s calls=%v", name, code, out, errOut, r.appsCalls)
		}
	}
}

func TestAppsJSONCursorAndBinding(t *testing.T) {
	r := appsWorld()
	d := depsWith(validEnv, r)
	code, out, _ := runCLI(t, d, "apps", "--search", "sl", "--status", "ACTIVE", "-o", "json")
	var env struct{ Result appsResult }
	if code != exitOK || json.Unmarshal([]byte(out), &env) != nil {
		t.Fatalf("%d %s", code, out)
	}
	res := env.Result
	if len(res.Apps) != 2 || !res.Truncated || res.NextCursor == "" || r.appsCalls[0] != "sl|ACTIVE||50" || !strings.Contains(compact(out), `"sign_on_mode":"SAML_2_0"`) {
		t.Fatalf("%v\n%s", r.appsCalls, out)
	}
	_, out, _ = runCLI(t, d, "apps", "--search", "sl", "--status", "ACTIVE", "--after", res.NextCursor, "-o", "json")
	if r.appsCalls[1] != "sl|ACTIVE|p2|50" || strings.Contains(out, "next_cursor") {
		t.Fatalf("%v\n%s", r.appsCalls, out)
	}
	n := len(r.appsCalls)
	for name, args := range map[string][]string{
		"search": {"--search", "other", "--status", "ACTIVE"},
		"status": {"--search", "sl"},
		"limit":  {"--search", "sl", "--status", "ACTIVE", "--limit", "7"},
	} {
		code, out, _ := runCLI(t, d, append([]string{"apps", "--after", res.NextCursor, "-o", "json"}, args...)...)
		if code != exitError || errCode(t, out) != codeUsage {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if len(r.appsCalls) != n {
		t.Errorf("mismatched cursors reached Okta: %v", r.appsCalls)
	}
}

func TestAppsTextAndCSV(t *testing.T) {
	d := depsWith(validEnv, appsWorld())
	code, out, _ := runCLI(t, d, "apps")
	if code != exitOK || !strings.Contains(out, "LABEL  STATUS") || !strings.Contains(out, "SIGN-ON") || !strings.Contains(out, "0oa1aaaaaaaaaaaaaaaa") || !strings.Contains(out, "Truncated:") {
		t.Fatalf("%d %s", code, out)
	}
	code, out, errOut := runCLI(t, d, "apps", "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,label,name,status,sign_on_mode\n") || !strings.Contains(out, "'=Evil") || !strings.Contains(errOut, `"truncated":true`) {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "apps")
	if code != exitOK || !strings.Contains(out, "No apps found.") {
		t.Fatalf("empty: %d %s", code, out)
	}
}

func errHint(t *testing.T, out string) string {
	t.Helper()
	env := decodeEnvelope(t, out)
	if env.Error == nil {
		t.Fatalf("no error: %s", out)
	}
	return env.Error.Hint
}

func TestNotFoundHintsPerKind(t *testing.T) {
	d := depsWith(validEnv, &fakeReader{})
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"app label": {[]string{"app", "get", "Nope"}, "okt apps --search"},
		"app id":    {[]string{"app", "get", "0oaXXXXXXXXXXXXXXXXX"}, "okt apps --search"},
		"group":     {[]string{"group", "members", "Nope"}, "No group with this ID or name"},
		"user":      {[]string{"user", "get", "nobody@example.com"}, "logins are exact"},
	} {
		code, out, _ := runCLI(t, d, append(tc.args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeNotFound || !strings.Contains(errHint(t, out), tc.want) {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if strings.Contains(hintFor(codeNotFound), "okt apps") {
		t.Error("static NOT_FOUND hint must stay user-oriented")
	}
}
