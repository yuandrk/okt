package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

// probeFake is an okta.Reader that can only be probed.
type probeFake struct {
	okta.Reader
	calls []string
	errs  map[string]error
}

func (p *probeFake) ProbeRead(_ context.Context, area string) error {
	p.calls = append(p.calls, area)
	return p.errs[area]
}

type doctorOut struct {
	OK       bool          `json:"ok"`
	AuthMode string        `json:"auth_mode"`
	Checks   []doctorCheck `json:"checks"`
}

func runDoctorJSON(t *testing.T, d deps) (int, doctorOut, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, d, "doctor", "-o", "json")
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}
	var env struct {
		Result doctorOut `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	return code, env.Result, stdout
}

func (o doctorOut) check(t *testing.T, name string) doctorCheck {
	t.Helper()
	for _, c := range o.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", name, o.Checks)
	return doctorCheck{}
}

func TestDoctorSSWSAllOK(t *testing.T) {
	r := &probeFake{}
	code, out, stdout := runDoctorJSON(t, depsWith(validEnv, r))
	if code != exitOK || !out.OK || out.AuthMode != "ssws_env" || len(out.Checks) != 8 {
		t.Fatalf("%d %s", code, stdout)
	}
	if out.check(t, "session").Status != checkSkipped || out.check(t, "scopes").Status != checkSkipped {
		t.Errorf("%s", stdout)
	}
	if strings.Join(r.calls, ",") != "users,groups,apps,logs,roles" {
		t.Errorf("calls %v", r.calls)
	}
	sc := out.check(t, "scopes")
	for _, want := range []string{"not OAuth scope-limited", "owner's effective permissions", "read-only service identity"} {
		if !strings.Contains(sc.Detail, want) {
			t.Errorf("scopes detail %q lacks %q", sc.Detail, want)
		}
	}
	if sc.Detail != sswsScopesDetail || out.check(t, "session").Detail != "not used with an SSWS token" {
		t.Errorf("details: %s", stdout)
	}
	if strings.Contains(stdout, fakeToken) {
		t.Error("token leaked")
	}
	_, text, _ := runCLI(t, depsWith(validEnv, &probeFake{}), "doctor")
	if strings.Contains(text, fakeToken) || !strings.Contains(text, "config         PASS    ssws_env") || !strings.Contains(text, "session        SKIP    not used with an SSWS token") ||
		!strings.Contains(text, "scopes         SKIP    "+sswsScopesDetail) || !strings.Contains(text, "CHECK") || !strings.Contains(text, "AUTH MODE  ssws_env") ||
		!strings.Contains(text, "RESULT     PASS") {
		t.Errorf("text: %s", text)
	}
}

func TestDoctorSSWSForbiddenRoles(t *testing.T) {
	r := &probeFake{errs: map[string]error{okta.AreaRoles: fmt.Errorf("probe: %w", okta.ErrForbidden)}}
	code, out, stdout := runDoctorJSON(t, depsWith(validEnv, r))
	c := out.check(t, "access:roles")
	if code != exitProblem || out.OK || c.Status != checkFail || c.Detail != codeForbidden || !strings.Contains(c.Fix, "minimum read access") || !strings.Contains(c.Fix, "if your commands need roles") || !strings.Contains(c.Fix, "possibly") {
		t.Fatalf("%d %s", code, stdout)
	}
	for _, bad := range []string{"Read-only administrator", "Super Admin", "administrator", "role that can"} {
		if strings.Contains(c.Fix, bad) {
			t.Errorf("fix suggests %q: %s", bad, c.Fix)
		}
	}
	if out.check(t, "access:users").Status != checkOK {
		t.Error("other areas must still be checked")
	}
	_, text, _ := runCLI(t, depsWith(validEnv, r), "doctor")
	if !strings.Contains(text, "access:roles   FAIL    FORBIDDEN") || !strings.Contains(text, "FIXES\n  access:roles  Okta refused the roles read (HTTP 403)") ||
		!strings.Contains(text, "RESULT     FAIL") || strings.Contains(text, "pass the fix lines") {
		t.Errorf("text: %s", text)
	}
}

func TestDoctorSSWSUnauthorizedAndAPIErrors(t *testing.T) {
	r := &probeFake{errs: map[string]error{okta.AreaGroups: okta.ErrUnauthorized}}
	code, out, _ := runDoctorJSON(t, depsWith(validEnv, r))
	if code != exitProblem || out.check(t, "access:groups").Fix != "check OKTA_API_TOKEN (missing, revoked or expired?)" ||
		out.check(t, "access:apps").Status != checkSkipped || len(r.calls) != 2 {
		t.Errorf("%d %+v calls=%v", code, out.Checks, r.calls)
	}
	r = &probeFake{errs: map[string]error{okta.AreaApps: okta.ErrRateLimited, okta.AreaLogs: okta.ErrAPI}}
	_, out, _ = runDoctorJSON(t, depsWith(validEnv, r))
	if out.check(t, "access:apps").Detail != codeRateLimited || out.check(t, "access:logs").Detail != codeOktaAPI || out.OK {
		t.Errorf("%+v", out.Checks)
	}
}

func TestDoctorNoConfig(t *testing.T) {
	r := &probeFake{}
	code, out, stdout := runDoctorJSON(t, depsWith(emptyEnv, r))
	c := out.check(t, "config")
	if code != exitProblem || c.Status != checkFail || !strings.Contains(c.Fix, "okt init") || !strings.Contains(c.Fix, "OKTA_API_TOKEN") || len(r.calls) != 0 {
		t.Fatalf("%d %s", code, stdout)
	}
	for _, n := range []string{"session", "scopes", "access:users", "access:roles"} {
		if out.check(t, n).Status != checkSkipped {
			t.Errorf("%s not skipped", n)
		}
	}
}

func TestDoctorInvalidSSWSConfig(t *testing.T) {
	env := func(k string) string {
		if k == "OKTA_ORG_URL" {
			return "https://dev-123.okta.com/SYNTH-PATH"
		}
		if k == envProfile {
			return ""
		}
		return fakeToken
	}
	code, out, stdout := runDoctorJSON(t, depsWith(env, &probeFake{}))
	if code != exitProblem || out.check(t, "config").Detail != codeInvalidConfig || strings.Contains(stdout, "SYNTH-PATH") || strings.Contains(stdout, fakeToken) {
		t.Errorf("%d %s", code, stdout)
	}
}

func TestDoctorBrowserAllOK(t *testing.T) {
	r := &probeFake{}
	e := newSessionEnv(t, r, auth.Scopes)
	code, out, stdout := runDoctorJSON(t, e.d)
	s := out.check(t, "session")
	if code != exitOK || out.AuthMode != "browser_session" || s.Status != checkOK || s.ExpiresAt == "" || len(r.calls) != 5 {
		t.Fatalf("%d %s", code, stdout)
	}
	if strings.Contains(stdout, synthAccess) {
		t.Error("token leaked")
	}
	if e.profiles.saves != 0 || e.secrets.sets != 0 {
		t.Error("doctor must not write")
	}
}

func TestDoctorBrowserExpiredSession(t *testing.T) {
	r := &probeFake{}
	e := newSessionEnv(t, r, auth.Scopes)
	e.d.now = func() time.Time { return time.Now().Add(48*time.Hour).AddDate(20, 0, 0) }
	code, out, stdout := runDoctorJSON(t, e.d)
	s := out.check(t, "session")
	if code != exitProblem || s.Status != checkFail || s.Detail != "expired" || !strings.Contains(s.Fix, "okt login") || len(r.calls) != 0 || len(e.tokens) != 0 {
		t.Fatalf("%d %s", code, stdout)
	}
	if out.check(t, "scopes").Status != checkSkipped || out.check(t, "access:users").Status != checkSkipped {
		t.Errorf("%s", stdout)
	}
	if e.secrets.sets != 0 {
		t.Error("expired session must not be touched")
	}
}

func TestDoctorBrowserMissingProfileAndSession(t *testing.T) {
	e := newSessionEnv(t, &probeFake{}, auth.Scopes)
	e.secrets.m = map[string]string{}
	code, out, _ := runDoctorJSON(t, e.d)
	if code != exitProblem || out.check(t, "session").Detail[:7] != "missing" || !strings.Contains(out.check(t, "session").Fix, "okt login") {
		t.Errorf("%d %+v", code, out.Checks)
	}
}

func TestDoctorBrowserMissingRolesScope(t *testing.T) {
	r := &probeFake{}
	var granted []string
	for _, s := range auth.Scopes {
		if s != scopeRoles {
			granted = append(granted, s)
		}
	}
	e := newSessionEnv(t, r, granted)
	code, out, stdout := runDoctorJSON(t, e.d)
	sc := out.check(t, "scopes")
	if code != exitProblem || sc.Status != checkFail || !strings.Contains(sc.Detail, scopeRoles) || !strings.Contains(sc.Detail, "admins") ||
		!strings.Contains(sc.Fix, "okt login") {
		t.Fatalf("%d %s", code, stdout)
	}
	if a := out.check(t, "access:roles"); a.Status != checkSkipped || a.Detail != "scope not granted" {
		t.Errorf("%+v", a)
	}
	for _, n := range []string{"users", "groups", "apps", "logs"} {
		if out.check(t, "access:"+n).Status != checkOK {
			t.Errorf("%s not ok", n)
		}
	}
	for _, c := range r.calls {
		if c == okta.AreaRoles {
			t.Fatal("roles probe must never be called")
		}
	}
	if len(r.calls) != 4 {
		t.Errorf("calls %v", r.calls)
	}
}

func TestDoctorBrowserUnauthorizedSuggestsLogin(t *testing.T) {
	r := &probeFake{errs: map[string]error{okta.AreaUsers: okta.ErrUnauthorized}}
	e := newSessionEnv(t, r, auth.Scopes)
	code, out, _ := runDoctorJSON(t, e.d)
	if code != exitProblem || !strings.Contains(out.check(t, "access:users").Fix, "okt login") {
		t.Errorf("%d %+v", code, out.Checks)
	}
}

func TestProbeGuardRefusesUngrantedScope(t *testing.T) {
	r := &probeFake{}
	g := probeGuard{p: r, granted: map[string]bool{scopeUsers: true}}
	if err := g.ProbeRead(context.Background(), okta.AreaUsers); err != nil {
		t.Fatal(err)
	}
	for _, area := range []string{okta.AreaRoles, okta.AreaLogs, "nope"} {
		if err := g.ProbeRead(context.Background(), area); !errors.Is(err, errScopeNotDeclared) {
			t.Errorf("%s: %v", area, err)
		}
	}
	if len(r.calls) != 1 {
		t.Errorf("calls %v", r.calls)
	}
}

func TestDoctorDescribeContract(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	for _, c := range d.Commands {
		if c.Command == "doctor" {
			if !c.ReadOnly || c.WritesLocalState || c.Interactive || len(c.RequiredScopes) != 0 {
				t.Errorf("doctor spec: %+v", c)
			}
			return
		}
	}
	t.Error("doctor not described")
}

type errProfiles struct{ err error }

func (e errProfiles) Load() (auth.Profile, error) { return auth.Profile{}, e.err }
func (e errProfiles) Save(auth.Profile) error     { return e.err }
func (e errProfiles) Preflight() error            { return e.err }

func TestDoctorCancelledDuringLoadIsToolError(t *testing.T) {
	for name, setup := range map[string]func(e *sessionEnv) context.Context{
		"store returns Canceled": func(e *sessionEnv) context.Context {
			e.secrets.getErr = context.Canceled
			return context.Background()
		},
		"pre-cancelled context": func(e *sessionEnv) context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := &probeFake{}
			e := newSessionEnv(t, r, auth.Scopes)
			ctx := setup(e)
			var out, errOut bytes.Buffer
			code := run(ctx, []string{"doctor", "-o", "json"}, e.d, &out, &errOut)
			env := decodeEnvelope(t, out.String())
			if code != exitError || env.Error == nil || env.Error.Code != codeCancelled || len(r.calls) != 0 {
				t.Errorf("%d %s", code, out.String())
			}
		})
	}
}

func TestDoctorProfileFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		detail   string
		fix      string
		notInFix string
	}{
		"damaged":     {fmt.Errorf("%w: unreadable profile file", auth.ErrInvalidProfile), "damaged", "docs/browser-login.md", "HOME"},
		"unavailable": {auth.ErrProfileWrite, "profile store unavailable", "check HOME", "damaged"},
		"io error":    {errors.New("permission denied"), "profile store unavailable", "check HOME", "damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			r := &probeFake{}
			d := depsWith(emptyEnv, r)
			d.lookupEnv = func(string) (string, bool) { return "", false }
			d.authDeps = authDeps{profiles: errProfiles{tc.err}, secrets: &memSecrets{m: map[string]string{}}}
			code, out, stdout := runDoctorJSON(t, d)
			c := out.check(t, "config")
			if code != exitProblem || c.Status != checkFail || !strings.Contains(c.Detail, tc.detail) || !strings.Contains(c.Fix, tc.fix) ||
				strings.Contains(c.Fix+c.Detail, tc.notInFix) || out.check(t, "session").Status != checkSkipped || len(r.calls) != 0 {
				t.Fatalf("%d %s", code, stdout)
			}
			if name == "damaged" && strings.Contains(c.Fix, "blindly") {
				t.Error("fix")
			}
		})
	}
}

func TestForbiddenHintSSWSLeastPrivilegeAndBrowserCeiling(t *testing.T) {
	var hint string
	for _, e := range errorSpecs {
		if e.Code == codeForbidden {
			hint = e.Hint
		}
	}
	for _, want := range []string{"not OAuth scope-limited", "effective permissions", "non-personal read-only service identity", "minimum read access", "ceiling", "matching admin permissions"} {
		if !strings.Contains(hint, want) {
			t.Errorf("hint lacks %q: %s", want, hint)
		}
	}
	if strings.Contains(hint, "read-only administrator") {
		t.Errorf("hint names a broad role: %s", hint)
	}
}

func TestDoctorTextStyledAlignedAndPlainMatches(t *testing.T) {
	const esc = "\x1b["
	res := doctorResult{AuthMode: "browser_session", Checks: []doctorCheck{
		okCheck("config", "browser_session, org https://x\x1b[31m.example"),
		{Name: "session", Status: checkOK, Detail: "active", ExpiresAt: "2026-01-01T00:00:00Z"},
		skipCheck("scopes", "no active session"),
		failCheck("access:users", "FORBIDDEN", "ask for read access\u202e"),
	}}
	var plain, styled strings.Builder
	if err := printDoctor(&plain, res, styler{}); err != nil {
		t.Fatal(err)
	}
	if err := printDoctor(&styled, res, styler{on: true}); err != nil {
		t.Fatal(err)
	}
	if got := stripSGR(styled.String()); got != plain.String() {
		t.Errorf("styled minus SGR differs from plain:\n%q\n%q", got, plain.String())
	}
	for _, want := range []string{"AUTH MODE  browser_session\n", "RESULT     FAIL\n", "CHECK         STATUS  DETAILS\n", "session       PASS    active, expires 2026-01-01T00:00:00Z\n",
		"scopes        SKIP    no active session\n", "access:users  FAIL    FORBIDDEN\n", "\nFIXES\n  access:users  \"ask for read access"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("plain lacks %q:\n%s", want, plain.String())
		}
	}
	for _, want := range []string{esc + "1mAUTH MODE" + esc + "0m", esc + "1;31mFAIL" + esc + "0m", esc + "32mPASS" + esc + "0m", esc + "2mSKIP" + esc + "0m", esc + "31mFAIL" + esc + "0m", esc + "1mFIXES" + esc + "0m"} {
		if !strings.Contains(styled.String(), want) {
			t.Errorf("styled lacks %q:\n%q", want, styled.String())
		}
	}
	if strings.Contains(plain.String(), "\x1b") || strings.Contains(plain.String(), "\u202e") {
		t.Errorf("tenant control characters leaked: %q", plain.String())
	}
}
