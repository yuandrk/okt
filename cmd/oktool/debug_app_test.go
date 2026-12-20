package main

// --debug (application stages): synthetic checks only. No tenant, credential
// or network; fakes and the in-process httptest cost server.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

func appLines(stderr string) []string {
	var out []string
	for _, l := range splitLines(stderr) {
		if strings.HasPrefix(l, "[DEBUG] app ") {
			out = append(out, l)
		}
	}
	return out
}

var appLineRE = regexp.MustCompile(`^\[DEBUG\] app (run|auth|call|step=[a-z_]+|result)( [a-z_]+=[A-Za-z0-9_.:,-]+)+$`)

// assertAppShape: every app line fits the grammar and carries no tenant value.
func assertAppShape(t *testing.T, lines []string) {
	t.Helper()
	for _, l := range lines {
		if !appLineRE.MatchString(l) {
			t.Errorf("app line outside the grammar: %q", l)
		}
		for _, leak := range []string{"dev-1.okta.com", "SYNTH", "alice", "example.com", "00u1", "0oa1", "00g", "cursor", "http", "?", "Bearer", "SSWS", "secretprofile", "Slack", "invalid"} {
			if strings.Contains(l, leak) {
				t.Errorf("app line leaks %q: %q", leak, l)
			}
		}
	}
}

func hasLine(lines []string, parts ...string) bool {
	for _, l := range lines {
		ok := true
		for _, p := range parts {
			if !strings.Contains(l, p) {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestDebugAppOffByDefault(t *testing.T) {
	c := newCostServer(t)
	_, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "user", "get", "alice@example.com", "-o", "json", "--api-stats")
	if strings.Contains(stderr, "[DEBUG]") || strings.Contains(stderr, "app ") {
		t.Errorf("debug output without the flag: %q", stderr)
	}
}

// SSWS: version, command, how the profile was chosen, no OAuth fields at all.
func TestDebugAppSSWSRunAndAuth(t *testing.T) {
	c := newCostServer(t)
	code, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "user", "get", "alice@example.com", "-o", "json", "--debug")
	lines := appLines(stderr)
	if code != exitOK || len(lines) != 6 {
		t.Fatalf("exit=%d lines=%q", code, lines)
	}
	assertAppShape(t, lines)
	if lines[0] != "[DEBUG] app run version=dev command=user.get output=json profile_source=default" {
		t.Errorf("run line: %q", lines[0])
	}
	if lines[1] != "[DEBUG] app auth mode=ssws result=ok" {
		t.Errorf("auth line: %q", lines[1])
	}
	for _, l := range lines[:2] {
		for _, banned := range []string{"required", "granted", "missing", "okta."} {
			if strings.Contains(l, banned) {
				t.Errorf("SSWS line has OAuth field %q: %q", banned, l)
			}
		}
	}
	if !hasLine(lines, "call n=1 method=get_user result=ok") || !hasLine(lines, "method=list_user_groups_page page=1 result=ok count=1 next=false") {
		t.Errorf("stages missing: %q", lines)
	}
	if last := lines[len(lines)-1]; last != "[DEBUG] app result command=user.get category=OK exit=0" {
		t.Errorf("result line: %q", last)
	}
}

func TestDebugAppVersionOnlyCanonical(t *testing.T) {
	prev := version
	defer func() { version = prev }()
	for in, want := range map[string]string{
		"dev": "dev", "v1.2.3": "v1.2.3", "1.2.3": "unknown",
		"v1.2.3-rc1": "unknown", "v1.2.3+build": "unknown", "v1.2": "unknown", "v01.2.3": "unknown",
		"abc\n[DEBUG] forged": "unknown", "": "unknown", "v1.2.3 extra": "unknown",
		"v" + strings.Repeat("9", 64) + ".0.0": "unknown",
	} {
		version = in
		if got := debugVersion(); got != want {
			t.Errorf("version %q: got %q, want %q", in, got, want)
		}
	}
}

// The profile source is reported, never the profile name.
func TestDebugAppProfileSource(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"flag", nil, []string{"describe", "-o", "json", "--profile", "secretprofile"}, "profile_source=flag"},
		{"env", map[string]string{"OKTOOL_PROFILE": "secretprofile"}, []string{"describe", "-o", "json"}, "profile_source=env"},
		{"default", nil, []string{"describe", "-o", "json"}, "profile_source=default"},
		{"update skips profile", nil, []string{"update", "-o", "json"}, "profile_source=none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := depsWith(func(k string) string { return tc.env[k] }, nil)
			d.lookupEnv = func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok }
			_, _, stderr := runCLI(t, d, append(tc.args, "--debug")...)
			lines := appLines(stderr)
			if len(lines) == 0 || !strings.Contains(lines[0], tc.want) {
				t.Fatalf("want %q in %q", tc.want, lines)
			}
			assertAppShape(t, lines)
		})
	}
}

// A rejected profile name never appears; the source does.
func TestDebugAppBadProfileNameNotEchoed(t *testing.T) {
	d := depsWith(emptyEnv, nil)
	_, _, stderr := runCLI(t, d, "describe", "--profile", "BAD NAME\x1b[31m", "--debug")
	if strings.Contains(strings.Join(appLines(stderr), "\n"), "BAD") {
		t.Errorf("profile name echoed: %q", stderr)
	}
	if lines := appLines(stderr); len(lines) < 1 || !strings.Contains(lines[0], "profile_source=flag") {
		t.Errorf("lines: %q", lines)
	}
}

// OAuth: required, granted (known scopes only) and missing, flag-specific
// requirements included, before any request.
func TestDebugAppOAuthScopes(t *testing.T) {
	t.Run("missing policies scope names the flag", func(t *testing.T) {
		e := newSessionEnv(t, scopeFake(), auth.Scopes)
		code, _, stderr := runCLI(t, e.d, "why", "alice@example.com", "Slack", "--policies", "-o", "json", "--debug")
		lines := appLines(stderr)
		if code != exitError || len(e.tokens) != 0 {
			t.Fatalf("exit=%d tokens=%v", code, e.tokens)
		}
		assertAppShape(t, lines)
		want := "[DEBUG] app auth mode=oauth required=okta.apps.read,okta.policies.read,okta.users.read granted=okta.apps.read,okta.groups.read,okta.logs.read,okta.roles.read,okta.users.read missing=okta.policies.read flags=policies result=fail category=INSUFFICIENT_SCOPE"
		if !hasLine(lines, want) {
			t.Errorf("want %q in %q", want, lines)
		}
		if lines[len(lines)-1] != "[DEBUG] app result command=why category=INSUFFICIENT_SCOPE exit=2" {
			t.Errorf("last: %q", lines[len(lines)-1])
		}
	})
	t.Run("plain why has no flag requirement", func(t *testing.T) {
		e := newSessionEnv(t, scopeFake(), auth.Scopes)
		_, _, stderr := runCLI(t, e.d, append(append([]string(nil), commandArgs["why"]...), "--debug")...)
		if !hasLine(appLines(stderr), "auth mode=oauth required=okta.apps.read,okta.users.read granted=", "missing=none flags=none result=ok") {
			t.Errorf("lines: %q", appLines(stderr))
		}
	})
	t.Run("unknown granted scopes are never printed", func(t *testing.T) {
		e := newSessionEnv(t, scopeFake(), append(append([]string(nil), auth.Scopes...), "evil.custom.scope", "okta.users.manage"))
		_, _, stderr := runCLI(t, e.d, append(append([]string(nil), commandArgs["user get"]...), "--debug")...)
		if strings.Contains(stderr, "evil") || strings.Contains(stderr, "manage") {
			t.Errorf("unknown scope leaked: %q", stderr)
		}
	})
}

// No session at all: mode none, stable category, no scope fields.
func TestDebugAppNoCredentials(t *testing.T) {
	d := depsWith(emptyEnv, nil)
	code, _, stderr := runCLI(t, d, "user", "get", "alice@example.com", "-o", "json", "--debug")
	lines := appLines(stderr)
	if code != exitError || !hasLine(lines, "auth mode=none result=fail category=MISSING_CONFIG") {
		t.Fatalf("exit=%d lines=%q", code, lines)
	}
	assertAppShape(t, lines)
}

// why: each step is visible, with trusted reason codes and no tenant values.
func TestDebugAppWhySteps(t *testing.T) {
	e := newSessionEnv(t, scopeFake(), auth.Scopes)
	code, out, stderr := runCLI(t, e.d, append(append([]string(nil), commandArgs["why"]...), "--debug")...)
	lines := appLines(stderr)
	assertAppShape(t, lines)
	if !hasLine(lines, "step=resolve_user method=get_user result=ok") ||
		!hasLine(lines, "step=resolve_app", "result=ok") ||
		!hasLine(lines, "step=assignment method=get_app_assignment") ||
		!hasLine(lines, "step=user_groups method=list_user_groups") ||
		!hasLine(lines, "step=app_groups method=list_app_groups") ||
		!hasLine(lines, "step=factors method=list_factors") ||
		!hasLine(lines, "step=evaluate result=ok verdict=") {
		t.Errorf("stages: %q", lines)
	}
	// Same verdict and exit as without the flag.
	e2 := newSessionEnv(t, scopeFake(), auth.Scopes)
	code2, out2, _ := runCLI(t, e2.d, commandArgs["why"]...)
	if code != code2 || out != out2 {
		t.Errorf("--debug changed the result: %d/%d\n%s\n%s", code, code2, out, out2)
	}
	// Reason codes are the ones internal/why defines.
	for _, l := range lines {
		if !strings.Contains(l, "step=evaluate") {
			continue
		}
		m := regexp.MustCompile(`codes=(\S+)`).FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("no codes: %q", l)
		}
		for _, c := range strings.Split(m[1], ",") {
			if c != "none" && knownReasonCode(c) != c {
				t.Errorf("untrusted code %q", c)
			}
		}
	}
}

func TestDebugAppWhyFailureStages(t *testing.T) {
	t.Run("user not found", func(t *testing.T) {
		e := newSessionEnv(t, scopeFake(), auth.Scopes)
		code, _, stderr := runCLI(t, e.d, "why", "nobody@example.com", "Slack", "-o", "json", "--debug")
		lines := appLines(stderr)
		if code != exitError || !hasLine(lines, "step=resolve_user method=get_user result=fail category=NOT_FOUND") || hasLine(lines, "step=evaluate") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
		assertAppShape(t, lines)
	})
	t.Run("app not found", func(t *testing.T) {
		e := newSessionEnv(t, scopeFake(), auth.Scopes)
		code, _, stderr := runCLI(t, e.d, "why", "alice@example.com", "No such app", "-o", "json", "--debug")
		lines := appLines(stderr)
		if code != exitError || !hasLine(lines, "step=resolve_app result=fail category=NOT_FOUND") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
		for _, l := range lines {
			if strings.Contains(l, "such") {
				t.Errorf("app label echoed: %q", l)
			}
		}
	})
	t.Run("ambiguous app reports a count only", func(t *testing.T) {
		r := scopeFake()
		r.apps = append(r.apps, okta.App{ID: "0oa9zzzzzzzzzzzzzzzz", Label: "Slack", Name: "slack2", Status: "ACTIVE"})
		e := newSessionEnv(t, r, auth.Scopes)
		_, _, stderr := runCLI(t, e.d, "why", "alice@example.com", "Slack", "-o", "json", "--debug")
		lines := appLines(stderr)
		if len(lines) > 0 && hasLine(lines, "category=AMBIGUOUS") && !hasLine(lines, "candidates=") {
			t.Errorf("lines: %q", lines)
		}
		assertAppShape(t, lines)
	})
	t.Run("assignment lookup failure is not 'none'", func(t *testing.T) {
		var buf bytes.Buffer
		a := newAppDebug(okta.NewDebugSink(&buf))
		a.whyAssignment(okta.ErrNotFound, "")
		a.whyAssignment(fmt.Errorf("x: %w", okta.ErrForbidden), "")
		a.whyAssignment(nil, okta.ScopeUser)
		a.whyAssignment(nil, okta.ScopeGroup)
		want := "[DEBUG] app step=assignment result=none\n[DEBUG] app step=assignment result=fail category=FORBIDDEN\n[DEBUG] app step=assignment result=direct\n[DEBUG] app step=assignment result=group\n"
		if buf.String() != want {
			t.Errorf("got %q", buf.String())
		}
	})
}

// why --policies: the simulation stage, ok and failed, never alters the verdict.
func TestDebugAppPolicySimulation(t *testing.T) {
	granted := append(append([]string(nil), auth.Scopes...), auth.ScopePolicies)
	run := func(r *fakeReader, extra ...string) (int, string, []string) {
		e := newSessionEnv(t, r, granted)
		code, out, stderr := runCLI(t, e.d, append([]string{"why", "alice@example.com", "Slack", "--policies", "-o", "json"}, extra...)...)
		return code, out, appLines(stderr)
	}
	r := scopeFake()
	r.sim = okta.PolicySimulation{Evaluations: []okta.PolicyEvaluation{{PolicyTypes: []string{"ACCESS_POLICY"}, Status: "MATCH"}}}
	c1, o1, _ := run(r)
	r = scopeFake()
	r.sim = okta.PolicySimulation{Evaluations: []okta.PolicyEvaluation{{PolicyTypes: []string{"ACCESS_POLICY"}, Status: "MATCH"}}}
	c2, o2, lines := run(r, "--debug")
	if c1 != c2 || o1 != o2 {
		t.Errorf("--debug changed the result")
	}
	if !hasLine(lines, "auth mode=oauth", "okta.policies.read", "flags=policies", "missing=none") ||
		!hasLine(lines, "step=policy_simulation method=get_policy_simulation result=ok count=1") ||
		!hasLine(lines, "step=policy_simulation result=ok") {
		t.Errorf("lines: %q", lines)
	}
	assertAppShape(t, lines)

	r = scopeFake()
	r.simErr = fmt.Errorf("simulate: %w", okta.ErrForbidden)
	code, _, lines := run(r, "--debug")
	if code != exitError || !hasLine(lines, "step=policy_simulation method=get_policy_simulation result=fail category=FORBIDDEN") || !hasLine(lines, "step=policy_simulation result=fail category=FORBIDDEN") {
		t.Errorf("exit=%d lines=%q", code, lines)
	}
}

// Pages: a counter per call kind within the run, item counts, continuation
// as a boolean; the cursor itself is never printed.
func TestDebugAppPagesCountsAndContinuation(t *testing.T) {
	var buf bytes.Buffer
	app := newAppDebug(okta.NewDebugSink(&buf))
	r := (&appsPagesFake{pages: []okta.AppsPage{
		{Apps: make([]okta.App, 200), NextAfter: "SECRET-CURSOR-1"},
		{Apps: make([]okta.App, 7)},
	}})
	w := debugReader{Reader: r, app: app}
	ctx := context.Background()
	p1, _ := w.ListAppsPage(ctx, "q", "", "", 200)
	p2, _ := w.ListAppsPage(ctx, "q", "", p1.NextAfter, 200)
	if len(p2.Apps) != 7 {
		t.Fatal("results altered")
	}
	want := "[DEBUG] app call n=1 method=list_apps_page page=1 result=ok count=200 next=true\n[DEBUG] app call n=2 method=list_apps_page page=2 result=ok count=7 next=false\n"
	if buf.String() != want {
		t.Errorf("got %q", buf.String())
	}
	if strings.Contains(buf.String(), "SECRET") {
		t.Error("cursor leaked")
	}
}

type appsPagesFake struct {
	okta.Reader
	pages []okta.AppsPage
	n     int
}

func (f *appsPagesFake) ListAppsPage(context.Context, string, string, string, int) (okta.AppsPage, error) {
	f.n++
	return f.pages[f.n-1], nil
}

// The wrapper only observes: errors, results and call counts are untouched.
func TestDebugAppWrapperPassThroughErrors(t *testing.T) {
	boom := fmt.Errorf("secret tenant text alice@example.com: %w", okta.ErrRateLimited)
	var buf bytes.Buffer
	w := debugReader{Reader: &fakeReader{err: boom}, app: newAppDebug(okta.NewDebugSink(&buf))}
	_, err := w.GetUser(context.Background(), "alice@example.com")
	if !errors.Is(err, okta.ErrRateLimited) || err != boom {
		t.Fatalf("error changed: %v", err)
	}
	if buf.String() != "[DEBUG] app call n=1 method=get_user result=fail category=RATE_LIMITED\n" {
		t.Errorf("got %q", buf.String())
	}
}

// The sink itself refuses control characters, and nothing follows CloseApp.
func TestDebugSinkAppLineGuards(t *testing.T) {
	var buf bytes.Buffer
	s := okta.NewDebugSink(&buf)
	s.AppLine("run x=1\n[DEBUG] forged\x1b[31m é")
	s.CloseApp()
	s.AppLine("late")
	got := buf.String()
	if strings.Count(got, "\n") != 1 || strings.ContainsAny(got[:len(got)-1], "\n\x1b") || strings.Contains(got, "late") {
		t.Errorf("got %q", got)
	}
	if dbgVal("a b") != "invalid" || dbgVal("x\ny") != "invalid" || dbgVal("") != "invalid" || dbgVal(strings.Repeat("a", 65)) != "invalid" {
		t.Error("dbgVal accepted an unsafe value")
	}
}

// The plan's stable ordering: app lines never follow the CSV metadata object
// or the --api-stats JSON; the app result precedes the http totals.
func TestDebugAppNeverAfterMetadata(t *testing.T) {
	for _, args := range [][]string{
		{"users", "--status", "LOCKED_OUT", "-o", "csv", "--debug"},
		{"users", "--status", "LOCKED_OUT", "-o", "csv", "--debug", "--api-stats"},
		{"user", "get", "alice@example.com", "-o", "json", "--debug", "--api-stats"},
		{"user", "get", "nobody-missing@example.com", "-o", "json", "--debug", "--api-stats"},
	} {
		c := newCostServer(t)
		_, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), args...)
		lines := splitLines(stderr)
		lastApp, summary, jsonAt := -1, -1, -1
		for i, l := range lines {
			switch {
			case strings.HasPrefix(l, "[DEBUG] app "):
				lastApp = i
			case strings.HasPrefix(l, "[DEBUG] http summary"):
				summary = i
			case strings.HasPrefix(l, "{"):
				jsonAt = i
			}
		}
		if lastApp < 0 || (summary >= 0 && lastApp > summary) || (jsonAt >= 0 && lastApp > jsonAt) {
			t.Errorf("%v: app line after totals or metadata: %q", args, stderr)
		}
		if jsonAt >= 0 && jsonAt != len(lines)-1 {
			t.Errorf("%v: JSON is not the last line: %q", args, stderr)
		}
		assertAppShape(t, appLines(stderr))
	}
}

// CSV: the result line is written before the metadata and states that the
// exit code is not known yet.
func TestDebugAppCSVResultBeforeMetadata(t *testing.T) {
	c := newCostServer(t)
	_, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "users", "--status", "LOCKED_OUT", "-o", "csv", "--debug")
	lines := appLines(stderr)
	if last := lines[len(lines)-1]; last != "[DEBUG] app result command=users state=output-written" {
		t.Errorf("last app line: %q", last)
	}
	if !hasLine(lines, "method=list_users_by_status_page page=1 result=ok count=1 next=false") {
		t.Errorf("page line missing: %q", lines)
	}
}

// Errors from the API across the HTTP layer show up as categories at the
// stage and the final result, without raw text.
func TestDebugAppAPIErrorCategories(t *testing.T) {
	c := newCostServer(t)
	d := scripted(c, 0, func(n int, req *http.Request) (*http.Response, error, bool) {
		return synthResp(403, nil, `{"errorCode":"E0000006","errorSummary":"Bearer SYNTH-COST-TOKEN alice@example.com"}`), nil, true
	})
	code, _, stderr := runCLI(t, d, "user", "get", "alice@example.com", "-o", "json", "--debug")
	lines := appLines(stderr)
	assertAppShape(t, lines)
	if code != exitError || !hasLine(lines, "method=get_user result=fail category=FORBIDDEN") || lines[len(lines)-1] != "[DEBUG] app result command=user.get category=FORBIDDEN exit=2" {
		t.Errorf("exit=%d lines=%q", code, lines)
	}
}

// Findings are not tool errors: category FINDING, exit 1.
func TestDebugAppFindingResult(t *testing.T) {
	e := newSessionEnv(t, scopeFake(), auth.Scopes)
	code, _, stderr := runCLI(t, e.d, append(append([]string(nil), commandArgs["why"]...), "--debug")...)
	lines := appLines(stderr)
	want := "[DEBUG] app result command=why category=OK exit=0"
	if code == exitProblem {
		want = "[DEBUG] app result command=why category=FINDING exit=1"
	}
	if lines[len(lines)-1] != want {
		t.Errorf("code=%d last=%q", code, lines[len(lines)-1])
	}
}

// Budget stop: the stage shows the stable category, the http line the stop.
func TestDebugAppBudgetStop(t *testing.T) {
	c := newCostServer(t)
	code, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "user", "get", "alice@example.com", "-o", "json", "--max-requests", "1", "--debug")
	lines := appLines(stderr)
	if code != exitError || !hasLine(lines, "result=fail category=REQUEST_BUDGET_EXCEEDED") || lines[len(lines)-1] != "[DEBUG] app result command=user.get category=REQUEST_BUDGET_EXCEEDED exit=2" {
		t.Errorf("exit=%d lines=%q", code, lines)
	}
}

// Help documents the new lines; describe carries the same flag text.
func TestDebugAppHelpMentionsAppLines(t *testing.T) {
	_, desc, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	for _, want := range []string{"[DEBUG] app lines", "OAuth scopes", "reason codes"} {
		if !strings.Contains(desc, want) {
			t.Errorf("describe lacks %q", want)
		}
	}
}
