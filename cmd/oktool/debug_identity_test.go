package main

// --debug for doctor and whoami: synthetic fakes only, no tenant, credential
// or network.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

const identitySSWSToken = "ssws-secret-token"

var identityLeaks = []string{"dev-1.okta.com", identitySSWSToken, synthAccess, synthClient, "alice", "example.com", "00uME", "Alice", "Bearer", "SSWS", "http"}

func identityEnvDeps(r okta.Reader) deps {
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: identitySSWSToken}
	d := depsWith(func(k string) string { return env[k] }, r)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	return d
}

func scopesWithout(drop ...string) []string {
	var out []string
	for _, s := range auth.Scopes {
		if !containsString(drop, s) {
			out = append(out, s)
		}
	}
	return out
}

// assertIdentityLines: grammar and no tenant value in any app line.
func assertIdentityLines(t *testing.T, lines []string) {
	t.Helper()
	for _, l := range lines {
		if !appLineRE.MatchString(l) {
			t.Errorf("app line outside the grammar: %q", l)
		}
		for _, leak := range identityLeaks {
			if strings.Contains(l, leak) {
				t.Errorf("app line leaks %q: %q", leak, l)
			}
		}
	}
}

func TestDebugIdentityDoctorSSWS(t *testing.T) {
	r := &probeFake{errs: map[string]error{"groups": okta.NewAPIError("probe", 403)}}
	code, out, stderr := runCLI(t, identityEnvDeps(r), "doctor", "-o", "json", "--debug")
	lines := appLines(stderr)
	assertIdentityLines(t, lines)
	if code != exitProblem || out == "" {
		t.Fatalf("exit=%d", code)
	}
	for _, want := range []string{
		"[DEBUG] app auth mode=ssws result=ok",
		"step=doctor_config result=ok",
		"step=doctor_session result=skipped reason=not_applicable",
		"step=doctor_scopes result=skipped reason=ssws_not_scope_limited",
		"step=doctor_access_users result=ok",
		"step=doctor_access_groups result=fail category=FORBIDDEN",
		"step=doctor_access_roles result=ok",
	} {
		if !hasLine(lines, want) {
			t.Errorf("missing %q in %q", want, lines)
		}
	}
	for _, l := range lines[:2] {
		if strings.Contains(l, "okta.") || strings.Contains(l, "required") || strings.Contains(l, "granted") {
			t.Errorf("SSWS line has OAuth fields: %q", l)
		}
	}
	if lines[len(lines)-1] != "[DEBUG] app result command=doctor category=FINDING exit=1" {
		t.Errorf("last: %q", lines[len(lines)-1])
	}
}

func TestDebugIdentityDoctorOAuthLimitedScopes(t *testing.T) {
	r := &probeFake{}
	e := newSessionEnv(t, r, scopesWithout(scopeGroups, scopeRoles))
	code, _, stderr := runCLI(t, e.d, "doctor", "-o", "json", "--debug")
	lines := appLines(stderr)
	assertIdentityLines(t, lines)
	if code != exitProblem {
		t.Fatalf("exit=%d", code)
	}
	want := "[DEBUG] app auth mode=oauth required=okta.apps.read,okta.groups.read,okta.logs.read,okta.roles.read,okta.users.read granted=okta.apps.read,okta.logs.read,okta.users.read missing=okta.groups.read,okta.roles.read flags=none result=ok"
	if !hasLine(lines, want) {
		t.Errorf("auth line: want %q in %q", want, lines)
	}
	for _, w := range []string{
		"step=doctor_session result=ok",
		"step=doctor_scopes result=fail category=INSUFFICIENT_SCOPE",
		"step=doctor_access_users result=ok",
		"step=doctor_access_groups result=skipped reason=scope_not_granted",
		"step=doctor_access_roles result=skipped reason=scope_not_granted",
		"step=doctor_access_logs result=ok",
	} {
		if !hasLine(lines, w) {
			t.Errorf("missing %q in %q", w, lines)
		}
	}
	// Skipped areas made no request, with or without the flag.
	if strings.Join(r.calls, ",") != "users,apps,logs" {
		t.Errorf("probe calls: %v", r.calls)
	}
}

func TestDebugIdentityDoctorOAuthRejectedAndFailures(t *testing.T) {
	r := &probeFake{errs: map[string]error{"groups": okta.NewAPIError("probe", 401), "users": errors.New("raw alice@example.com text")}}
	e := newSessionEnv(t, r, auth.Scopes)
	code, _, stderr := runCLI(t, e.d, "doctor", "-o", "json", "--debug")
	lines := appLines(stderr)
	assertIdentityLines(t, lines)
	if code != exitProblem {
		t.Fatalf("exit=%d", code)
	}
	for _, w := range []string{
		"step=doctor_scopes result=ok",
		"step=doctor_access_users result=fail category=INTERNAL",
		"step=doctor_access_groups result=fail category=UNAUTHORIZED",
		"step=doctor_access_apps result=skipped reason=credential_rejected",
	} {
		if !hasLine(lines, w) {
			t.Errorf("missing %q in %q", w, lines)
		}
	}
	if !hasLine(lines, "missing=none") {
		t.Errorf("full scope set should report missing=none: %q", lines)
	}
}

func TestDebugIdentityDoctorSessionAndConfigFailures(t *testing.T) {
	t.Run("expired session", func(t *testing.T) {
		r := &probeFake{}
		e := newSessionEnv(t, r, auth.Scopes)
		e.d.now = func() time.Time { return time.Now().AddDate(20, 0, 0) }
		code, _, stderr := runCLI(t, e.d, "doctor", "-o", "json", "--debug")
		lines := appLines(stderr)
		assertIdentityLines(t, lines)
		if code != exitProblem || len(r.calls) != 0 || len(e.tokens) != 0 {
			t.Fatalf("exit=%d calls=%v", code, r.calls)
		}
		for _, w := range []string{"auth mode=oauth result=fail category=LOGIN_REQUIRED", "step=doctor_session result=fail category=LOGIN_REQUIRED", "step=doctor_scopes result=skipped reason=no_session", "step=doctor_access_users result=skipped reason=no_session"} {
			if !hasLine(lines, w) {
				t.Errorf("missing %q in %q", w, lines)
			}
		}
	})
	t.Run("no credentials", func(t *testing.T) {
		code, _, stderr := runCLI(t, depsWith(emptyEnv, nil), "doctor", "-o", "json", "--debug")
		lines := appLines(stderr)
		assertIdentityLines(t, lines)
		if code != exitProblem || !hasLine(lines, "auth mode=none result=fail category=MISSING_CONFIG") || !hasLine(lines, "step=doctor_config result=fail category=MISSING_CONFIG") || !hasLine(lines, "step=doctor_access_users result=skipped reason=config_failed") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
	})
	t.Run("invalid ssws config", func(t *testing.T) {
		env := map[string]string{config.EnvOrgURL: "http://evil.example.com/?x=1", config.EnvAPIToken: identitySSWSToken}
		d := depsWith(func(k string) string { return env[k] }, &probeFake{})
		d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
		code, _, stderr := runCLI(t, d, "doctor", "-o", "json", "--debug")
		lines := appLines(stderr)
		for _, l := range lines {
			if strings.Contains(l, "evil") || strings.Contains(l, identitySSWSToken) {
				t.Errorf("leak: %q", l)
			}
		}
		if code != exitProblem || !hasLine(lines, "auth mode=ssws result=fail category=INVALID_CONFIG") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
	})
}

func TestDebugIdentityWhoamiSSWS(t *testing.T) {
	r := &meFake{user: aliceMe}
	code, _, stderr := runCLI(t, identityEnvDeps(r), "whoami", "-o", "json", "--debug")
	lines := appLines(stderr)
	assertIdentityLines(t, lines)
	if code != exitOK || len(r.calls) != 1 {
		t.Fatalf("exit=%d calls=%v", code, r.calls)
	}
	if !hasLine(lines, "[DEBUG] app auth mode=ssws result=ok") || !hasLine(lines, "[DEBUG] app step=whoami_identity result=ok") {
		t.Errorf("lines: %q", lines)
	}
	for _, l := range lines {
		if strings.Contains(l, "okta.") || strings.Contains(l, "required") {
			t.Errorf("SSWS line has OAuth fields: %q", l)
		}
	}
	// Identity unknown (403) is a status, not a failure.
	r2 := &meFake{err: okta.NewAPIError("get user", 403)}
	code, _, stderr = runCLI(t, identityEnvDeps(r2), "whoami", "-o", "json", "--debug")
	lines = appLines(stderr)
	if code != exitOK || !hasLine(lines, "step=whoami_identity result=unknown category=FORBIDDEN") || lines[len(lines)-1] != "[DEBUG] app result command=whoami category=OK exit=0" {
		t.Errorf("exit=%d lines=%q", code, lines)
	}
	// A transport error is a tool failure.
	r3 := &meFake{err: errors.New("dial tcp 10.0.0.1: alice@example.com")}
	code, _, stderr = runCLI(t, identityEnvDeps(r3), "whoami", "-o", "json", "--debug")
	lines = appLines(stderr)
	assertIdentityLines(t, lines)
	if code != exitError || !hasLine(lines, "step=whoami_identity result=fail category=INTERNAL") {
		t.Errorf("exit=%d lines=%q", code, lines)
	}
}

// whoami: only the identity read needs okta.users.read; the other scopes are
// reported as granted but never as required.
func TestDebugIdentityWhoamiOAuth(t *testing.T) {
	t.Run("active", func(t *testing.T) {
		r := &meFake{user: aliceMe}
		e := newSessionEnv(t, r, scopesWithout(scopeGroups, scopeLogs))
		code, _, stderr := runCLI(t, e.d, "whoami", "-o", "json", "--debug")
		lines := appLines(stderr)
		assertIdentityLines(t, lines)
		want := "[DEBUG] app auth mode=oauth required=okta.users.read granted=okta.apps.read,okta.roles.read,okta.users.read missing=none flags=none result=ok"
		if code != exitOK || !hasLine(lines, want) || !hasLine(lines, "step=whoami_identity result=ok") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
	})
	t.Run("users scope missing: no request", func(t *testing.T) {
		r := &meFake{user: aliceMe}
		e := newSessionEnv(t, r, scopesWithout(scopeUsers))
		code, _, stderr := runCLI(t, e.d, "whoami", "-o", "json", "--debug")
		lines := appLines(stderr)
		assertIdentityLines(t, lines)
		if code != exitOK || len(r.calls) != 0 || len(e.tokens) != 0 ||
			!hasLine(lines, "required=okta.users.read", "missing=okta.users.read", "result=ok") ||
			!hasLine(lines, "step=whoami_identity result=skipped reason=insufficient_scope") {
			t.Errorf("exit=%d calls=%v lines=%q", code, r.calls, lines)
		}
	})
	t.Run("expired session: no request", func(t *testing.T) {
		r := &meFake{user: aliceMe}
		e := newSessionEnv(t, r, auth.Scopes)
		e.d.now = func() time.Time { return time.Now().AddDate(20, 0, 0) }
		code, _, stderr := runCLI(t, e.d, "whoami", "-o", "json", "--debug")
		lines := appLines(stderr)
		assertIdentityLines(t, lines)
		if code != exitOK || len(r.calls) != 0 || !hasLine(lines, "auth mode=oauth result=fail category=LOGIN_REQUIRED") || !hasLine(lines, "step=whoami_identity result=skipped reason=no_session") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
	})
	t.Run("no credentials", func(t *testing.T) {
		code, _, stderr := runCLI(t, depsWith(emptyEnv, nil), "whoami", "-o", "json", "--debug")
		lines := appLines(stderr)
		if code != exitError || !hasLine(lines, "auth mode=none result=fail category=MISSING_CONFIG") {
			t.Errorf("exit=%d lines=%q", code, lines)
		}
	})
}

// With and without --debug: same exit, stdout and requests for both commands.
func TestDebugIdentityParity(t *testing.T) {
	type tc struct {
		name string
		run  func(extra ...string) (int, string, int)
	}
	cases := []tc{
		{"doctor ssws", func(extra ...string) (int, string, int) {
			r := &probeFake{errs: map[string]error{"apps": okta.NewAPIError("probe", 403)}}
			code, out, _ := runCLI(t, identityEnvDeps(r), append([]string{"doctor", "-o", "json"}, extra...)...)
			return code, out, len(r.calls)
		}},
		{"doctor oauth", func(extra ...string) (int, string, int) {
			r := &probeFake{}
			e := newSessionEnv(t, r, scopesWithout(scopeLogs))
			code, out, _ := runCLI(t, e.d, append([]string{"doctor", "-o", "json"}, extra...)...)
			return code, out, len(r.calls) + len(e.tokens)
		}},
		{"whoami oauth", func(extra ...string) (int, string, int) {
			r := &meFake{user: aliceMe}
			e := newSessionEnv(t, r, auth.Scopes)
			code, out, _ := runCLI(t, e.d, append([]string{"whoami", "-o", "json"}, extra...)...)
			return code, out, len(r.calls) + len(e.tokens)
		}},
		{"whoami ssws", func(extra ...string) (int, string, int) {
			r := &meFake{err: okta.NewAPIError("get user", 404)}
			code, out, _ := runCLI(t, identityEnvDeps(r), append([]string{"whoami", "-o", "json"}, extra...)...)
			return code, out, len(r.calls)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c1, o1, n1 := c.run()
			c2, o2, n2 := c.run("--debug")
			if c1 != c2 || o1 != o2 || n1 != n2 {
				t.Errorf("--debug changed behavior: exit %d/%d requests %d/%d\n%s\n%s", c1, c2, n1, n2, o1, o2)
			}
		})
	}
}

// Every step line of doctor stays inside the grammar for all scope subsets.
func TestDebugIdentityDoctorEveryScopeSubset(t *testing.T) {
	areas := []string{scopeUsers, scopeGroups, scopeApps, scopeLogs, scopeRoles}
	for mask := 0; mask < 1<<len(areas); mask++ {
		var granted []string
		for i, s := range areas {
			if mask&(1<<i) != 0 {
				granted = append(granted, s)
			}
		}
		t.Run(fmt.Sprintf("mask%02d", mask), func(t *testing.T) {
			r := &probeFake{}
			e := newSessionEnv(t, r, granted)
			_, _, stderr := runCLI(t, e.d, "doctor", "-o", "json", "--debug")
			lines := appLines(stderr)
			assertIdentityLines(t, lines)
			if got := len(r.calls); got != len(granted) {
				t.Errorf("%d probes for %d granted scopes", got, len(granted))
			}
		})
	}
}

// Off by default and nil-safe: no app lines, and the helpers tolerate nil.
func TestDebugIdentityOffAndNilSafe(t *testing.T) {
	r := &meFake{user: aliceMe}
	_, _, stderr := runCLI(t, identityEnvDeps(r), "whoami", "-o", "json")
	if strings.Contains(stderr, "[DEBUG]") {
		t.Errorf("debug output without the flag: %q", stderr)
	}
	var a *appDebug
	a.doctorStep(okCheck("config", "x"))
	a.doctorStep(failCheck("access:users", "x", "y"))
	a.emit("step=x")
	a.auth("ssws", nil, nil)
}

// A hostile detail or a name the code does not know never reaches a line.
func TestDebugIdentityDoctorStepGuards(t *testing.T) {
	var buf strings.Builder
	a := newAppDebug(okta.NewDebugSink(&buf))
	a.doctorStep(failCheck("access:users", "alice@example.com\n[DEBUG] forged", "fix"))
	a.doctorStep(failCheck("config", "free text", "fix").withCat("SECRET_VALUE"))
	a.doctorStep(skipCheck("session", "some other text"))
	got := buf.String()
	for _, w := range []string{"step=doctor_access_users result=fail category=UNKNOWN", "step=doctor_config result=fail category=UNKNOWN", "step=doctor_session result=skipped reason=other"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	if strings.Contains(got, "alice") || strings.Contains(got, "forged") || strings.Count(got, "\n") != 3 {
		t.Errorf("leak or extra lines: %q", got)
	}
}
