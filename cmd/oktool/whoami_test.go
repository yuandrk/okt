package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// meFake answers GetUser("me") only and records every call.
type meFake struct {
	okta.Reader
	calls []string
	user  okta.User
	err   error
}

func (m *meFake) GetUser(_ context.Context, id string) (okta.User, error) {
	m.calls = append(m.calls, id)
	return m.user, m.err
}

var aliceMe = okta.User{ID: "00uME", Login: "alice@example.com", DisplayName: "Alice A", Status: "ACTIVE"}

type whoamiOut struct {
	Result whoamiResult `json:"result"`
	Error  *struct{ Code string }
}

func runWhoami(t *testing.T, d deps, args ...string) (int, whoamiOut, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, d, append([]string{"whoami", "-o", "json"}, args...)...)
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}
	var out whoamiOut
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	if strings.Contains(stdout, synthAccess) {
		t.Error("token leaked")
	}
	return code, out, stdout
}

func TestWhoamiBrowserActive(t *testing.T) {
	r := &meFake{user: aliceMe}
	e := newSessionEnv(t, r, auth.Scopes)
	code, out, stdout := runWhoami(t, e.d)
	res := out.Result
	if code != exitOK || res.AuthMode != "browser_session" || res.Profile != "default" || res.OrgURL != "https://dev-1.okta.com" ||
		res.Session != "active" || res.ExpiresAt == "" || len(res.Scopes) != len(auth.Scopes) ||
		res.Identity == nil || res.Identity.ID != "00uME" || res.Identity.Login != "alice@example.com" || res.Identity.DisplayName != "Alice A" || res.Identity.Status != "ACTIVE" ||
		res.IdentityUnknownReason != "" {
		t.Fatalf("%d %s", code, stdout)
	}
	if len(r.calls) != 1 || r.calls[0] != "me" || len(e.tokens) != 1 || e.tokens[0] != synthAccess {
		t.Errorf("calls=%v tokens=%v", r.calls, e.tokens)
	}
	if e.profiles.saves != 0 || e.secrets.sets != 0 {
		t.Error("whoami must not write")
	}
	code, text, _ := runCLI(t, e.d, "whoami")
	if code != exitOK || !strings.Contains(text, "alice@example.com (00uME)") || !strings.Contains(text, "expires in 1h00m") || !strings.Contains(text, "scopes: okta.") || strings.Contains(text, synthAccess) {
		t.Errorf("text: %d %q", code, text)
	}
}

func TestWhoamiExpiredMakesNoRequest(t *testing.T) {
	r := &meFake{user: aliceMe}
	e := newSessionEnv(t, r, auth.Scopes)
	e.d.now = func() time.Time { return time.Now().AddDate(20, 0, 0) }
	code, out, stdout := runWhoami(t, e.d)
	if code != exitOK || out.Result.Session != "expired" || out.Result.Identity != nil || out.Result.IdentityUnknownReason != codeLoginRequired ||
		!strings.Contains(out.Result.Fix, "okt login") || len(r.calls) != 0 || len(e.tokens) != 0 || e.secrets.sets != 0 {
		t.Fatalf("%d %s", code, stdout)
	}
	if !strings.Contains(stdout, `"identity": null`) {
		t.Errorf("identity must be null: %s", stdout)
	}
}

func TestWhoamiMissingScopeMakesNoRequest(t *testing.T) {
	var granted []string
	for _, s := range auth.Scopes {
		if s != scopeUsers {
			granted = append(granted, s)
		}
	}
	r := &meFake{user: aliceMe}
	e := newSessionEnv(t, r, granted)
	code, out, stdout := runWhoami(t, e.d)
	if code != exitOK || out.Result.Identity != nil || out.Result.IdentityUnknownReason != codeInsufficientScope || len(r.calls) != 0 || len(e.tokens) != 0 {
		t.Fatalf("%d %s", code, stdout)
	}
}

func TestWhoamiForbiddenIsNotAFailure(t *testing.T) {
	for err, want := range map[error]string{okta.NewAPIError("get user", 403): codeForbidden, okta.NewAPIError("get user", 401): codeUnauthorized, okta.NewAPIError("get user", 404): codeNotFound, okta.NewAPIError("get user", 429): codeRateLimited, okta.NewAPIError("get user", 500): codeOktaAPI} {
		r := &meFake{err: err}
		e := newSessionEnv(t, r, auth.Scopes)
		code, out, stdout := runWhoami(t, e.d)
		if code != exitOK || out.Result.Identity != nil || out.Result.IdentityUnknownReason != want || out.Result.Session != "active" {
			t.Errorf("%v: %d %s", err, code, stdout)
		}
	}
	e := newSessionEnv(t, &meFake{err: okta.NewAPIError("get user", 403)}, auth.Scopes)
	_, text, _ := runCLI(t, e.d, "whoami")
	if !strings.Contains(text, "identity unknown: FORBIDDEN") {
		t.Errorf("text: %q", text)
	}
}

func TestWhoamiSSWS(t *testing.T) {
	r := &meFake{user: aliceMe}
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "ssws-secret-token"}
	d := depsWith(func(k string) string { return env[k] }, r)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	code, out, stdout := runWhoami(t, d)
	if code != exitOK || out.Result.AuthMode != "ssws_env" || out.Result.Identity == nil || out.Result.Identity.ID != "00uME" || out.Result.Profile != "" || len(r.calls) != 1 || strings.Contains(stdout, "ssws-secret-token") {
		t.Fatalf("%d %s", code, stdout)
	}
	r2 := &meFake{err: okta.NewAPIError("get user", 403)}
	d = depsWith(func(k string) string { return env[k] }, r2)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	code, out, stdout = runWhoami(t, d)
	if code != exitOK || out.Result.Identity != nil || out.Result.IdentityUnknownReason != codeForbidden {
		t.Fatalf("%d %s", code, stdout)
	}
	env[config.EnvAPIToken] = ""
	if code, _, _ := runCLI(t, d, "whoami", "-o", "json"); code != exitError {
		t.Errorf("invalid env: %d", code)
	}
}

func TestWhoamiNoConfigLikeConfig(t *testing.T) {
	r := &meFake{user: aliceMe}
	e := newSessionEnv(t, r, auth.Scopes)
	e.profiles.p = nil
	wc, wout, _ := runCLI(t, e.d, "whoami", "-o", "json")
	cc, cout, _ := runCLI(t, e.d, "config", "-o", "json")
	if wc != exitError || cc != exitError || errCode(t, wout) != codeMissingConfig || errCode(t, cout) != codeMissingConfig || len(r.calls) != 0 {
		t.Errorf("whoami %d %s / config %d %s", wc, wout, cc, cout)
	}
}

func TestWhoamiNamedProfileAndEnvConflict(t *testing.T) {
	r := &meFake{user: aliceMe}
	e := newSessionEnv(t, r, auth.Scopes)
	now, _ := time.Parse(time.RFC3339, synthNow)
	p, _ := auth.NewProfile("https://dev-1.okta.com", synthClient)
	p.Name = "prod"
	if err := auth.SaveSession(context.Background(), e.secrets, p, auth.Session{AccessToken: synthAccess, Expiry: now.Add(30 * time.Minute), Scopes: auth.Scopes}); err != nil {
		t.Fatal(err)
	}
	code, out, stdout := runWhoami(t, e.d, "--profile", "prod")
	if code != exitOK || out.Result.Profile != "prod" || out.Result.Session != "active" || out.Result.Identity == nil {
		t.Fatalf("%d %s", code, stdout)
	}
	if code, text, _ := runCLI(t, e.d, "whoami", "--profile", "prod"); code != exitOK || !strings.Contains(text, "profile prod") || !strings.Contains(text, "expires in 30m") {
		t.Errorf("text: %q", text)
	}
	// Expired named profile: the fix names the profile.
	e.d.now = func() time.Time { return now.AddDate(20, 0, 0) }
	if _, out, _ := runWhoami(t, e.d, "--profile", "prod"); !strings.Contains(out.Result.Fix, "--profile prod") {
		t.Errorf("fix: %q", out.Result.Fix)
	}
	// Unknown named profile.
	e.profiles.p = nil
	if code, o, _ := runCLI(t, e.d, "whoami", "-o", "json", "--profile", "nope"); code != exitError || errCode(t, o) != codeMissingConfig {
		t.Errorf("%d %s", code, o)
	}
	// Env conflict.
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "x"}
	d := depsWith(func(k string) string { return env[k] }, r)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if code, o, _ := runCLI(t, d, "whoami", "-o", "json", "--profile", "prod"); code != exitError || errCode(t, o) != codeUsage {
		t.Errorf("%d %s", code, o)
	}
}

func TestWhoamiGuardRefusesOtherScopes(t *testing.T) {
	g := scopeGuard{Reader: &meFake{user: aliceMe}, allowed: map[string]bool{scopeUsers: true}}
	if _, err := g.GetApp(context.Background(), "0oa1"); !errors.Is(err, errScopeNotDeclared) {
		t.Errorf("GetApp through the whoami guard: %v", err)
	}
}

func TestWhoamiTransportAndDecodeErrorsAreToolErrors(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("get user me: %w: %v", okta.ErrAPI, errors.New("dial tcp 10.0.0.1:443: connect: connection refused")),
		fmt.Errorf("decode user: %w", errors.New("bad json")),
		context.Canceled,
	} {
		e := newSessionEnv(t, &meFake{err: err}, auth.Scopes)
		code, stdout, _ := runCLI(t, e.d, "whoami", "-o", "json")
		if code != exitError || decodeEnvelope(t, stdout).Error == nil {
			t.Errorf("%v: %d %s", err, code, stdout)
		}
		// SSWS path too.
		env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "x"}
		d := depsWith(func(k string) string { return env[k] }, &meFake{err: err})
		d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
		if code, stdout, _ := runCLI(t, d, "whoami", "-o", "json"); code != exitError || decodeEnvelope(t, stdout).Error == nil {
			t.Errorf("ssws %v: %d %s", err, code, stdout)
		}
	}
}
