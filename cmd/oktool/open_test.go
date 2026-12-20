package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

func TestAdminHostDerivation(t *testing.T) {
	cases := []struct{ org, want string }{
		{"https://dev-123.okta.com", "dev-123-admin.okta.com"},
		{"https://dev-123-admin.okta.com", "dev-123-admin.okta.com"},
		{"https://acme.oktapreview.com", "acme-admin.oktapreview.com"},
		{"https://acme.okta-emea.com", "acme-admin.okta-emea.com"},
		{"https://ACME.Okta.com", "acme-admin.okta.com"},
	}
	for _, c := range cases {
		got, err := adminHost(c.org)
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v", c.org, got, err)
		}
	}
	for _, org := range []string{"https://acme.okta-gov.com", "https://acme.okta.mil", "https://acme.trexcloud.com", "https://login.example.com", "https://okta.com", "https://a.b.okta.com", "https://dev-1.okta.com:8443", "https://evil-okta.com", "https://dev-1.okta.com.evil.io"} {
		_, err := adminHost(org)
		var ue usageError
		if !errors.As(err, &ue) {
			t.Errorf("%s: want usage error, got %v", org, err)
		}
	}
	// Paths in the org URL are rejected by config before they reach us.
	if _, err := config.NormalizeOrgURL("https://dev-1.okta.com/admin", "x"); err == nil {
		t.Error("config must reject paths")
	}
}

func TestAdminURLBuilding(t *testing.T) {
	org := "https://dev-1.okta.com"
	cases := []struct{ kind, id, name, want string }{
		{"user", "00u1", "", "https://dev-1-admin.okta.com/admin/user/profile/view/00u1"},
		{"group", "00g1", "", "https://dev-1-admin.okta.com/admin/group/00g1"},
		{"app", "0oa1", "oidc_client", "https://dev-1-admin.okta.com/admin/app/oidc_client/instance/0oa1/"},
		{"user", "a b?x#y%z", "", "https://dev-1-admin.okta.com/admin/user/profile/view/a%20b%3Fx%23y%25z"},
	}
	for _, c := range cases {
		got, err := adminURL(org, c.kind, c.id, c.name)
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v", c.kind, got, err)
		}
	}
	for _, bad := range []string{"", "a/b", "../x", "a b", "slack?x", "a/b/c"} {
		if _, err := adminURL(org, "app", "0oa1", bad); !errors.Is(err, okta.ErrAPI) || !strings.Contains(err.Error(), "unexpected app name") {
			t.Errorf("app name %q: %v", bad, err)
		}
	}
	for _, id := range []string{"", "a/b", "..", "x\ny"} {
		if _, err := adminURL(org, "group", id, ""); !errors.Is(err, okta.ErrAPI) {
			t.Errorf("id %q: %v", id, err)
		}
	}
}

func openReader() *fakeReader {
	r := appMembersReader()
	g := groupReader()
	r.grpList, r.grpMembers = g.grpList, g.grpMembers
	return r
}

func runOpen(t *testing.T, env func(string) string, opened *[]string, openErr error, args ...string) (int, string, string) {
	t.Helper()
	d := depsWith(env, openReader())
	d.interactive = func() bool { return true }
	d.browser = func(_ context.Context, u string) error {
		*opened = append(*opened, u)
		return openErr
	}
	return runCLI(t, d, append([]string{"open"}, args...)...)
}

func TestOpenKinds(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"user", "alice@example.com"}, "https://dev-123-admin.oktapreview.com/admin/user/profile/view/00u1"},
		{[]string{"app", "Slack"}, "https://dev-123-admin.oktapreview.com/admin/app/slack/instance/" + slackID + "/"},
		{[]string{"group", "admins"}, "https://dev-123-admin.oktapreview.com/admin/group/" + adminsID},
	}
	for _, c := range cases {
		var opened []string
		code, out, errOut := runOpen(t, validEnv, &opened, nil, c.args...)
		if code != exitOK || !strings.Contains(out, c.want+"\n") || len(opened) != 1 || opened[0] != c.want || strings.Contains(errOut, "Note:") {
			t.Errorf("%v: %d %q %q opened=%v", c.args, code, out, errOut, opened)
		}
		// --print and -o json never open the browser.
		opened = nil
		code, out, _ = runOpen(t, validEnv, &opened, nil, append(c.args, "--print")...)
		if code != exitOK || len(opened) != 0 || !strings.Contains(out, c.want) {
			t.Errorf("%v --print: %d %q %v", c.args, code, out, opened)
		}
		code, out, _ = runOpen(t, validEnv, &opened, nil, append(c.args, "-o", "json")...)
		env := decodeEnvelope(t, out)
		if code != exitOK || len(opened) != 0 || !env.OK || !strings.Contains(compact(out), `"kind":"`+c.args[0]+`"`) || !strings.Contains(compact(out), `"url":"`+c.want+`"`) {
			t.Errorf("%v json: %d %q %v", c.args, code, out, opened)
		}
	}
}

func TestOpenBrowserFailureStillPrintsURL(t *testing.T) {
	var opened []string
	code, out, errOut := runOpen(t, validEnv, &opened, errors.New("boom"), "group", "Admins")
	if code != exitOK || !strings.Contains(out, "/admin/group/"+adminsID) || !strings.Contains(errOut, "could not start a browser") || len(opened) != 1 {
		t.Errorf("%d %q %q", code, out, errOut)
	}
}

func TestOpenErrors(t *testing.T) {
	var opened []string
	for _, c := range []struct {
		args []string
		code string
	}{
		{[]string{"user", "nobody@example.com"}, "NOT_FOUND"},
		{[]string{"app", "Nope"}, "NOT_FOUND"},
		{[]string{"group", "Nope"}, "NOT_FOUND"},
		{[]string{"group", "Ad"}, "AMBIGUOUS"},
		{[]string{"user", " "}, "USAGE"},
		{[]string{"user", "a/b"}, "USAGE"},
		{[]string{"app"}, "USAGE"},
	} {
		code, out, _ := runOpen(t, validEnv, &opened, nil, append(c.args, "-o", "json")...)
		if code != exitError || !strings.Contains(compact(out), `"code":"`+c.code+`"`) {
			t.Errorf("%v: %d %s", c.args, code, out)
		}
	}
	custom := func(k string) string {
		if k == config.EnvOrgURL {
			return "https://login.example.com"
		}
		return validEnv(k)
	}
	code, out, _ := runOpen(t, custom, &opened, nil, "user", "alice@example.com", "-o", "json")
	if code != exitError || !strings.Contains(compact(out), `"code":"USAGE"`) || !strings.Contains(out, "custom domain") {
		t.Errorf("custom domain: %d %s", code, out)
	}
	if len(opened) != 0 {
		t.Error("errors must never open a browser")
	}
}

func TestOpenUnexpectedAppName(t *testing.T) {
	r := openReader()
	r.apps[0].Name = "../evil"
	d := depsWith(validEnv, r)
	d.browser = func(context.Context, string) error { t.Error("must not open"); return nil }
	code, out, _ := runCLI(t, d, "open", "app", "Slack", "-o", "json")
	if code != exitError || !strings.Contains(out, "unexpected app name") {
		t.Errorf("%d %s", code, out)
	}
}

func TestOpenTextKeepsOrgLine(t *testing.T) {
	var opened []string
	_, out, errOut := runOpen(t, validEnv, &opened, nil, "user", "alice@example.com", "--print")
	if out == "" || !strings.HasPrefix(errOut, "Org: https://dev-123.oktapreview.com") {
		t.Errorf("%q", out)
	}
}

func TestOpenNeverLaunchesBrowserOutsideTerminal(t *testing.T) {
	for name, mod := range map[string]func(*deps, *func(string) string){
		"no tty":  func(d *deps, _ *func(string) string) { d.interactive = func() bool { return false } },
		"nil tty": func(d *deps, _ *func(string) string) { d.interactive = nil },
		"CI": func(d *deps, _ *func(string) string) {
			d.lookupEnv = func(k string) (string, bool) { return "true", k == "CI" }
		},
	} {
		var opened []string
		env := validEnv
		d := depsWith(env, openReader())
		d.interactive = func() bool { return true }
		d.browser = func(_ context.Context, u string) error { opened = append(opened, u); return nil }
		mod(&d, &env)
		if name == "CI" {
			orig := d.lookupEnv
			d.lookupEnv = func(k string) (string, bool) {
				if k == "CI" {
					return orig(k)
				}
				v := validEnv(k)
				return v, v != ""
			}
		}
		code, out, _ := runCLI(t, d, "open", "group", "Admins")
		if code != exitOK || len(opened) != 0 || !strings.Contains(out, "/admin/group/"+adminsID) {
			t.Errorf("%s: %d %q %v", name, code, out, opened)
		}
	}
}

func TestOpenPrintTextStdoutIsOnlyTheURL(t *testing.T) {
	var opened []string
	code, out, errOut := runOpen(t, validEnv, &opened, nil, "user", "alice@example.com", "--print")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != exitOK || len(lines) != 1 || !strings.HasPrefix(lines[0], "https://") || !strings.HasPrefix(errOut, "Org: https://dev-123.oktapreview.com") {
		t.Errorf("%d stdout=%q stderr=%q", code, out, errOut)
	}
}

func TestOpenBadHostFailsBeforeAnyOutputOrRequest(t *testing.T) {
	custom := func(k string) string {
		if k == config.EnvOrgURL {
			return "https://id.example.com"
		}
		return validEnv(k)
	}
	called := false
	d := depsWith(custom, nil)
	d.newReader = func(config.Config) (okta.Reader, error) { called = true; return openReader(), nil }
	code, out, errOut := runCLI(t, d, "open", "user", "alice@example.com")
	if code != exitError || out != "" || called || strings.Contains(errOut, "Org:") || !strings.Contains(errOut, "cannot be derived") {
		t.Errorf("%d %q %q reader=%v", code, out, errOut, called)
	}
}
