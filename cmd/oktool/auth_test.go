package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

const (
	synthClient = "0oaSYNTHETIC00001"
	synthCode   = "synthetic-code-0001"
	synthAccess = "synthetic-access-token-0001"
	synthNow    = "2030-01-02T03:04:05Z"
)

type memProfiles struct {
	p       *auth.Profile
	saveErr error
	preErr  error
	saves   int
}

func (m *memProfiles) Load() (auth.Profile, error) {
	if m.p == nil {
		return auth.Profile{}, auth.ErrNoProfile
	}
	return *m.p, nil
}
func (m *memProfiles) Preflight() error { return m.preErr }
func (m *memProfiles) Save(p auth.Profile) error {
	if m.saveErr != nil {
		return m.saveErr
	}
	m.saves++
	m.p = &p
	return nil
}

type memSecrets struct {
	m                map[string]string
	getErr           error
	setErr           error
	block            bool
	gets, sets, dels int
}

func (s *memSecrets) Get(ctx context.Context, k string) (string, error) {
	s.gets++
	if s.block {
		<-ctx.Done() // a hung OS store
		return "", ctx.Err()
	}
	if s.getErr != nil {
		return "", s.getErr
	}
	v, ok := s.m[k]
	if !ok {
		return "", auth.ErrSecretNotFound
	}
	return v, nil
}
func (s *memSecrets) Set(_ context.Context, k, v string) error {
	s.sets++
	if s.setErr != nil {
		return s.setErr
	}
	s.m[k] = v
	return nil
}
func (s *memSecrets) Delete(ctx context.Context, k string) error {
	s.dels++
	if s.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if _, ok := s.m[k]; !ok {
		return auth.ErrSecretNotFound
	}
	delete(s.m, k)
	return nil
}

// world is a fully synthetic environment: fake org, fake browser, in-memory
// stores. Nothing real is touched.
type world struct {
	t         *testing.T
	srv       *httptest.Server
	client    *http.Client
	profiles  *memProfiles
	secrets   *memSecrets
	stdin     string
	tty       bool
	now       time.Time
	opened    atomic.Int32
	callback  func(redirect, state string) // nil: valid callback
	tokenJSON func() string

	mu         sync.Mutex
	challenge  string
	reqScope   string // scope of the last authorization request
	tokenCalls int
	logAuth    [][]string // Authorization headers seen on /api/v1/logs
	otherCalls int
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, profiles: &memProfiles{}, secrets: &memSecrets{m: map[string]string{}}, tty: true}
	w.now, _ = time.Parse(time.RFC3339, synthNow)
	w.tokenJSON = func() string {
		return fmt.Sprintf(`{"token_type":"Bearer","expires_in":3600,"access_token":%q,"scope":%q}`, synthAccess, auth.Scope)
	}
	w.srv = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case auth.TokenPath:
			w.tokenCalls++
			_ = r.ParseForm()
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if r.PostForm.Get("code") != synthCode || base64.RawURLEncoding.EncodeToString(sum[:]) != w.challenge {
				rw.WriteHeader(400)
				fmt.Fprint(rw, `{"error":"invalid_grant"}`)
				return
			}
			fmt.Fprint(rw, w.tokenJSON())
		case "/api/v1/logs":
			w.logAuth = append(w.logAuth, r.Header.Values("Authorization"))
			fmt.Fprint(rw, `[{"uuid":"e1","eventType":"user.session.start","published":"2030-01-02T01:00:00.000Z","actor":{"id":"00u1abcd2EFGH3ij4k5L","alternateId":"alice@example.com"},"outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"}}]`)
		default:
			w.otherCalls++
			rw.WriteHeader(404)
			fmt.Fprint(rw, `{"errorCode":"E0000007","errorSummary":"x"}`)
		}
	}))
	t.Cleanup(w.srv.Close)
	c := w.srv.Client()
	tr := c.Transport.(*http.Transport).Clone()
	addr := w.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	c.Transport = tr
	w.client = c
	return w
}

func (w *world) browser(ctx context.Context, authURL string) error {
	w.opened.Add(1)
	u, _ := url.Parse(authURL)
	q := u.Query()
	w.mu.Lock()
	w.challenge = q.Get("code_challenge")
	w.reqScope = q.Get("scope")
	w.mu.Unlock()
	redirect, state := q.Get("redirect_uri"), q.Get("state")
	if w.callback != nil {
		w.callback(redirect, state)
		return nil
	}
	return w.hit(redirect + "?code=" + synthCode + "&state=" + url.QueryEscape(state))
}

func (w *world) hit(u string) error {
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

func (w *world) deps(env map[string]string) deps {
	d := depsWith(func(k string) string { return env[k] }, nil)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok } // never the real environment
	d.newReader = func(cfg config.Config) (okta.Reader, error) {
		return okta.NewSDKReader(cfg.OrgURL, cfg.Token, okta.Options{HTTPClient: w.client, NoRetries: true})
	}
	d.authDeps = authDeps{
		profiles:    w.profiles,
		secrets:     w.secrets,
		interactive: func() bool { return w.tty },
		stdin:       strings.NewReader(w.stdin),
		browser:     w.browser,
		httpClient:  w.client,
		listen:      func() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") },
		now:         func() time.Time { return w.now },
		newSessionReader: func(p auth.Profile, token string) (okta.Reader, error) {
			return okta.NewBearerSDKReader(p.OrgURL, token, okta.Options{HTTPClient: w.client, NoRetries: true})
		},
	}
	return d
}

func (w *world) initArgs() []string {
	return []string{"init", "--org", w.srv.URL, "--client-id", synthClient}
}

func logsArgs() []string {
	return []string{"logs", "failures", "--user", "alice@example.com", "-o", "json"}
}

func assertNoLeak(t *testing.T, outs ...string) {
	t.Helper()
	for _, o := range outs {
		for _, secret := range []string{synthAccess, synthCode, "code_challenge", "state="} {
			if strings.Contains(o, secret) {
				t.Errorf("output leaks %q: %s", secret, o)
			}
		}
	}
}

// compact removes insignificant whitespace so substring checks on indented
// JSON are stable.
func compact(s string) string {
	var b bytes.Buffer
	if json.Compact(&b, []byte(s)) != nil {
		return s
	}
	return b.String()
}

func errCode(t *testing.T, stdout string) string {
	t.Helper()
	env := decodeEnvelope(t, stdout)
	if env.OK || env.Error == nil {
		t.Fatalf("want failure envelope: %s", stdout)
	}
	return env.Error.Code
}

func TestInitThenLogsUsesBearerSession(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })

	code, stdout, stderr := runCLI(t, w.deps(nil), w.initArgs()...)
	if code != exitOK {
		t.Fatalf("init: code=%d out=%q err=%q", code, stdout, stderr)
	}
	assertNoLeak(t, stdout, stderr)
	if w.opened.Load() != 1 || w.profiles.p == nil || w.profiles.p.OrgURL != w.srv.URL || w.profiles.p.ClientID != synthClient {
		t.Fatalf("browser=%d profile=%+v", w.opened.Load(), w.profiles.p)
	}
	if len(w.secrets.m) != 1 || w.secrets.sets != 1 {
		t.Fatalf("secure store entries = %d", len(w.secrets.m))
	}

	code, stdout, stderr = runCLI(t, w.deps(nil), logsArgs()...)
	if code != exitOK {
		t.Fatalf("logs: code=%d out=%q err=%q", code, stdout, stderr)
	}
	if len(w.logAuth) != 1 || len(w.logAuth[0]) != 1 || w.logAuth[0][0] != "Bearer "+synthAccess {
		t.Errorf("logs Authorization = %q", w.logAuth)
	}
	if !strings.Contains(stdout, "INVALID_CREDENTIALS") || w.opened.Load() != 1 {
		t.Errorf("stdout=%s browser=%d (logs must not open a browser)", stdout, w.opened.Load())
	}

	// config explains the mode without leaking.
	_, cfgOut, _ := runCLI(t, w.deps(nil), "config", "-o", "json")
	for _, want := range []string{`"auth_mode":"browser_session"`, `"session":"active"`, `"applies_to":["access check","admins","app get","app link","app members","app orphaned","app unused","apps","audit","event","group apps","group diff","group empty","group members","group source","logs changes","logs device-access","logs failures","logs spray","open app","open group","open user","user access","user devices","user diff","user factors","user fastpass","user get","user peers","user psso","user search","user timeline","user troubleshoot","users","users no-mfa","users stale","why"]`, `"scope":"` + auth.Scope + `"`, `"granted_scopes":[`} {
		if !strings.Contains(compact(cfgOut), want) {
			t.Errorf("config missing %s: %s", want, cfgOut)
		}
	}
	assertNoLeak(t, cfgOut)

	// login renews the saved profile (no flags, no prompts).
	w.now = w.now.Add(30 * time.Minute)
	code, _, stderr = runCLI(t, w.deps(nil), "login")
	if code != exitOK || w.opened.Load() != 2 {
		t.Fatalf("login: code=%d err=%q opened=%d", code, stderr, w.opened.Load())
	}
}

func TestInitPromptsOnTTY(t *testing.T) {
	w := newWorld(t)
	w.stdin = w.srv.URL + "\n" + synthClient + "\n"
	code, _, stderr := runCLI(t, w.deps(nil), "init")
	if code != exitOK || w.profiles.p == nil || !strings.Contains(stderr, "Okta org URL") {
		t.Fatalf("code=%d profile=%+v stderr=%q", code, w.profiles.p, stderr)
	}
	// EOF on a prompt is a usage error, not a hang.
	w2 := newWorld(t)
	code, stdout, _ := runCLI(t, w2.deps(nil), "init", "-o", "text")
	if code != exitError || w2.opened.Load() != 0 {
		t.Errorf("empty stdin: code=%d stdout=%q", code, stdout)
	}
}

func TestInteractiveCommandsRefuseJSONAndNonTTY(t *testing.T) {
	for _, tc := range []struct {
		name string
		tty  bool
		args []string
	}{
		{"init json", true, append(newWorld(t).initArgs(), "-o", "json")},
		{"login json", true, []string{"login", "-o", "json"}},
		{"init no tty", false, newWorld(t).initArgs()},
		{"login no tty", false, []string{"login"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.tty = tc.tty
			w.profiles.p = &auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
			code, stdout, stderr := runCLI(t, w.deps(nil), tc.args...)
			if code != exitError {
				t.Fatalf("code = %d", code)
			}
			_, hint, _ := strings.Cut(stderr, "Hint:")
			if strings.Contains(strings.Join(tc.args, " "), "json") {
				env := decodeEnvelope(t, stdout)
				if env.Error == nil || env.Error.Code != codeInteractiveRequired {
					t.Fatalf("error = %+v", env.Error)
				}
				hint = env.Error.Hint
			} else if !strings.Contains(stderr, codeInteractiveRequired) {
				t.Errorf("stderr = %q", stderr)
			}
			for _, want := range []string{"separate terminal", "--output text", "agent", "!", "pipe"} {
				if !strings.Contains(hint, want) {
					t.Errorf("hint %q lacks %q", hint, want)
				}
			}
			if w.opened.Load() != 0 || w.secrets.gets+w.secrets.sets+w.secrets.dels != 0 || w.profiles.saves != 0 || w.srv.Listener == nil {
				t.Error("a refused command must not open a browser or touch stores")
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.tokenCalls != 0 {
				t.Error("no network expected")
			}
		})
	}
}

func TestLogsWithoutUsableSessionIsStableToolError(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })

	// no profile, no env: MISSING_CONFIG as before
	code, stdout, _ := runCLI(t, w.deps(nil), logsArgs()...)
	if code != exitError || errCode(t, stdout) != codeMissingConfig {
		t.Errorf("no profile: %d %s", code, stdout)
	}

	w.profiles.p = &auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
	// profile but no session
	code, stdout, _ = runCLI(t, w.deps(nil), logsArgs()...)
	if code != exitError || errCode(t, stdout) != codeLoginRequired {
		t.Errorf("missing session: %d %s", code, stdout)
	}
	_, _, stderr := runCLI(t, w.deps(nil), "logs", "failures", "--user", "a@example.com")
	if !strings.Contains(stderr, "okt login") {
		t.Errorf("human hint must name `okt login`: %q", stderr)
	}

	// expired session
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatal("init")
	}
	w.now = w.now.Add(2 * time.Hour)
	opened := w.opened.Load()
	code, stdout, _ = runCLI(t, w.deps(nil), logsArgs()...)
	if code != exitError || errCode(t, stdout) != codeLoginRequired || w.opened.Load() != opened {
		t.Errorf("expired: %d %s", code, stdout)
	}
	_, cfgOut, _ := runCLI(t, w.deps(nil), "config", "-o", "json")
	if !strings.Contains(compact(cfgOut), `"session":"expired"`) {
		t.Errorf("config: %s", cfgOut)
	}

	// secure store unavailable
	w.secrets.getErr = errors.New("dbus SECRET-DETAIL")
	code, stdout, stderr = runCLI(t, w.deps(nil), logsArgs()...)
	if code != exitError || errCode(t, stdout) != codeLocalStore || strings.Contains(stdout+stderr, "SECRET-DETAIL") {
		t.Errorf("store down: %d %s", code, stdout)
	}
	if len(w.logAuth) != 0 {
		t.Error("no API call may happen without a valid session")
	}
}

func TestCIEnvironmentPrecedenceNeverMixesSessions(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatal("init")
	}
	getsBefore := w.secrets.gets

	// complete env: SSWS wins, session untouched
	env := map[string]string{config.EnvOrgURL: w.srv.URL, config.EnvAPIToken: "synthetic-ssws-token"}
	if code, out, _ := runCLI(t, w.deps(env), logsArgs()...); code != exitOK {
		t.Fatalf("env logs: %s", out)
	}
	if got := w.logAuth[len(w.logAuth)-1]; len(got) != 1 || got[0] != "SSWS synthetic-ssws-token" {
		t.Errorf("Authorization = %q", got)
	}
	if w.secrets.gets != getsBefore {
		t.Error("the secure store must not be read when CI env is configured")
	}
	_, cfgOut, _ := runCLI(t, w.deps(env), "config", "-o", "json")
	if !strings.Contains(compact(cfgOut), `"auth_mode":"ssws_env"`) || strings.Contains(cfgOut, "synthetic-ssws-token") {
		t.Errorf("config: %s", cfgOut)
	}

	// partial / invalid env: fail, never complete from the session
	calls := len(w.logAuth)
	for name, e := range map[string]map[string]string{
		"token only": {config.EnvAPIToken: "x-token"},
		"org only":   {config.EnvOrgURL: w.srv.URL},
		"bad org":    {config.EnvOrgURL: "http://insecure.example.com", config.EnvAPIToken: "x-token"},
		"blank":      {config.EnvOrgURL: "  "},
	} {
		code, stdout, _ := runCLI(t, w.deps(e), logsArgs()...)
		c := errCode(t, stdout)
		if code != exitError || (c != codeMissingConfig && c != codeInvalidConfig) {
			t.Errorf("%s: code=%d %s", name, code, stdout)
		}
	}
	if len(w.logAuth) != calls || w.secrets.gets != getsBefore {
		t.Error("partial env must not fall back to the saved session")
	}
}

func TestInitFailuresChangeNothing(t *testing.T) {
	old := auth.Profile{OrgURL: "https://old.okta.com", ClientID: "0oaOLDOLDOLD01", Scope: auth.Scope}
	cases := map[string]func(w *world){
		"denied": func(w *world) {
			w.callback = func(r, s string) {
				_ = w.hit(r + "?error=access_denied&error_description=SECRET-DESC&state=" + url.QueryEscape(s))
			}
		},
		"state mismatch then denial": func(w *world) {
			w.callback = func(r, s string) {
				_ = w.hit(r + "?code=" + synthCode + "&state=bad") // ignored, does not end the flow
				_ = w.hit(r + "?error=access_denied&state=" + url.QueryEscape(s))
			}
		},
		"scope widened": func(w *world) {
			w.tokenJSON = func() string {
				return `{"token_type":"Bearer","expires_in":3600,"access_token":"` + synthAccess + `","scope":"` + auth.Scope + ` okta.users.manage"}`
			}
		},
		"refresh token": func(w *world) {
			w.tokenJSON = func() string {
				return `{"token_type":"Bearer","expires_in":3600,"access_token":"` + synthAccess + `","refresh_token":"r"}`
			}
		},
		"secure store write fails": func(w *world) { w.secrets.setErr = errors.New("locked SECRET-DETAIL") },
		"secure store unavailable": func(w *world) { w.secrets.getErr = errors.New("no dbus SECRET-DETAIL") },
		"profile write fails":      func(w *world) { w.profiles.saveErr = auth.ErrProfileWrite },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			o := old
			w.profiles.p = &o
			setup(w)
			code, stdout, stderr := runCLI(t, w.deps(nil), w.initArgs()...)
			if code != exitError {
				t.Fatalf("code = %d", code)
			}
			assertNoLeak(t, stdout, stderr)
			if strings.Contains(stdout+stderr, "SECRET") {
				t.Errorf("leak: %q %q", stdout, stderr)
			}
			if w.profiles.p == nil || *w.profiles.p != old {
				t.Errorf("working profile was replaced: %+v", w.profiles.p)
			}
			if len(w.secrets.m) != 0 {
				t.Errorf("orphaned secret left: %d", len(w.secrets.m))
			}
		})
	}
}

func TestInitSwitchingProfilesRemovesOldSession(t *testing.T) {
	w := newWorld(t)
	old := auth.Profile{OrgURL: "https://old.okta.com", ClientID: "0oaOLDOLDOLD01", Scope: auth.Scope}
	w.profiles.p = &old
	w.secrets.m[old.SecretKey()] = `{"access_token":"old","expires_at":"2031-01-01T00:00:00Z"}`
	if code, _, e := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatalf("init: %s", e)
	}
	if _, ok := w.secrets.m[old.SecretKey()]; ok || len(w.secrets.m) != 1 {
		t.Errorf("old session must be removed, store=%v", w.secrets.m)
	}
}

func TestLoginWithoutProfileAndLogout(t *testing.T) {
	w := newWorld(t)
	code, stdout, stderr := runCLI(t, w.deps(nil), "login")
	if code != exitError || !strings.Contains(stderr, codeLoginRequired) || !strings.Contains(stderr, "okt init") || w.opened.Load() != 0 {
		t.Errorf("login w/o profile: %d %q %q", code, stdout, stderr)
	}
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatal("init")
	}
	code, stdout, _ = runCLI(t, w.deps(nil), "logout", "-o", "json")
	if code != exitOK || !strings.Contains(compact(stdout), `"signed_out":true`) || len(w.secrets.m) != 0 || w.profiles.p == nil {
		t.Errorf("logout: %d %s store=%d", code, stdout, len(w.secrets.m))
	}
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	_, stdout, _ = runCLI(t, w.deps(nil), logsArgs()...)
	if errCode(t, stdout) != codeLoginRequired {
		t.Errorf("after logout: %s", stdout)
	}
}

func TestDescribeExplainsAuthAndSideEffects(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	if !strings.Contains(d.ReadOnlyMeans, "does not mean no side effects") || len(d.AuthModes) != 2 {
		t.Errorf("describe: %+v", d.ReadOnlyMeans)
	}
	for _, e := range d.Env {
		if e.Name == envProfile { // profile selection, not an SSWS variable
			continue
		}
		if e.Required || !strings.Contains(e.UsedFor, "ssws_env") {
			t.Errorf("env %s must be required only for SSWS: %+v", e.Name, e)
		}
	}
	flags := map[string][2]bool{}
	for _, c := range d.Commands {
		flags[c.Command] = [2]bool{c.WritesLocalState, c.Interactive}
		if !c.ReadOnly {
			t.Errorf("%s: read_only must stay true (no Okta mutation)", c.Command)
		}
	}
	want := map[string][2]bool{"init": {true, true}, "login": {true, true}, "logout": {true, false}, "why": {false, false}, "logs failures": {false, false}, "logs spray": {false, false}, "audit": {false, false}, "logs changes": {false, false}, "group members": {false, false}, "app members": {false, false}, "app unused": {false, false}, "admins": {false, false}}
	for k, v := range want {
		if flags[k] != v {
			t.Errorf("%s flags = %v, want %v", k, flags[k], v)
		}
	}
}

func TestEmptyButPresentEnvBlocksSessionFallback(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatal("init")
	}
	gets := w.secrets.gets
	for name, env := range map[string]map[string]string{
		"both empty":   {config.EnvOrgURL: "", config.EnvAPIToken: ""},
		"token empty":  {config.EnvAPIToken: ""},
		"org empty":    {config.EnvOrgURL: ""},
		"empty + good": {config.EnvOrgURL: w.srv.URL, config.EnvAPIToken: ""},
	} {
		code, stdout, _ := runCLI(t, w.deps(env), logsArgs()...)
		if c := errCode(t, stdout); code != exitError || c != codeMissingConfig {
			t.Errorf("%s logs: %d %s", name, code, stdout)
		}
		code, stdout, _ = runCLI(t, w.deps(env), "config", "-o", "json")
		if c := errCode(t, stdout); code != exitError || c != codeMissingConfig {
			t.Errorf("%s config: %d %s", name, code, stdout)
		}
	}
	if w.secrets.gets != gets || len(w.logAuth) != 0 {
		t.Error("present-but-empty env must not read the session or call the API")
	}
}

func TestExplicitCIRefusesInteractiveEvenOnTTY(t *testing.T) {
	for _, v := range []string{"true", "TRUE", "1", "yes"} {
		w := newWorld(t) // tty = true
		code, _, stderr := runCLI(t, w.deps(map[string]string{"CI": v}), w.initArgs()...)
		if code != exitError || !strings.Contains(stderr, codeInteractiveRequired) {
			t.Errorf("CI=%s: %d %q", v, code, stderr)
		}
		if w.opened.Load() != 0 || w.secrets.gets+w.secrets.sets != 0 || w.profiles.saves != 0 {
			t.Errorf("CI=%s touched browser or stores", v)
		}
	}
	w := newWorld(t)
	if code, _, e := runCLI(t, w.deps(map[string]string{"CI": "false"}), w.initArgs()...); code != exitOK {
		t.Errorf("CI=false must not block a human: %s", e)
	}
}

func TestPromptCancelledByContext(t *testing.T) {
	w := newWorld(t)
	pr, pw := io.Pipe() // a terminal that never produces input
	t.Cleanup(func() { pw.Close() })
	d := w.deps(nil)
	d.stdin = pr
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out, errOut bytes.Buffer
	go func() { done <- run(ctx, []string{"init"}, d, &out, &errOut) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case code := <-done:
		if code != exitError || !strings.Contains(errOut.String(), codeCancelled) {
			t.Errorf("code=%d err=%q", code, errOut.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("prompt did not return after cancellation")
	}
	if w.opened.Load() != 0 || w.secrets.gets+w.secrets.sets != 0 || w.profiles.saves != 0 {
		t.Error("cancelled prompt touched browser or stores")
	}
}

func TestFailedReinitKeepsValidProfileAndSession(t *testing.T) {
	w := newWorld(t)
	if code, _, e := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatal(e)
	}
	saved := *w.profiles.p
	key := saved.SecretKey()
	before := w.secrets.m[key]
	savesBefore := w.profiles.saves

	// Same profile again, then the secure store lies/fails: old session stays.
	w.secrets.setErr = errors.New("locked")
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitError {
		t.Error("want failure")
	}
	w.secrets.setErr = nil
	if w.secrets.m[key] != before || *w.profiles.p != saved {
		t.Error("valid session/profile changed by a failed re-init")
	}
	// A successful identical re-init refreshes the session without rewriting the profile.
	w.now = w.now.Add(10 * time.Minute)
	if code, _, e := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK || w.profiles.saves != savesBefore {
		t.Errorf("identical profile rewritten: saves %d→%d %s", savesBefore, w.profiles.saves, e)
	}
	// Failed login (denied) keeps the session too.
	cur := w.secrets.m[key]
	w.callback = func(r, s string) { _ = w.hit(r + "?error=access_denied&state=" + url.QueryEscape(s)) }
	if code, _, _ := runCLI(t, w.deps(nil), "login"); code != exitError || w.secrets.m[key] != cur {
		t.Error("denied login altered the session")
	}
}

type brokenProfiles struct{ memProfiles }

func (b *brokenProfiles) Load() (auth.Profile, error) {
	return auth.Profile{}, fmt.Errorf("%w: unreadable profile file", auth.ErrInvalidProfile)
}

func TestInitDoesNotOverwriteDamagedProfile(t *testing.T) {
	w := newWorld(t)
	bp := &brokenProfiles{}
	d := w.deps(nil)
	d.profiles = bp
	code, _, stderr := runCLI(t, d, w.initArgs()...)
	if code != exitError || !strings.Contains(stderr, codeInvalidConfig) || bp.saves != 0 || w.opened.Load() != 0 || len(w.secrets.m) != 0 {
		t.Errorf("code=%d saves=%d opened=%d err=%q", code, bp.saves, w.opened.Load(), stderr)
	}
}

func TestUnauthorizedHintCoversBrowserSession(t *testing.T) {
	h := hintFor(codeUnauthorized)
	if !strings.Contains(h, "okt login") || !strings.Contains(h, "SSWS") {
		t.Errorf("UNAUTHORIZED hint = %q", h)
	}
}

func TestBlockedSecureStoreIsCancellableForLogsConfigAndInit(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	w.profiles.p = &auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
	w.secrets.block = true
	for _, args := range [][]string{logsArgs(), {"config", "-o", "json"}, {"logout"}, w.initArgs()} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		var out, errOut bytes.Buffer
		done := make(chan int, 1)
		go func() { done <- run(ctx, args, w.deps(nil), &out, &errOut) }()
		select {
		case code := <-done:
			if code != exitError || !strings.Contains(out.String()+errOut.String(), codeCancelled) {
				t.Errorf("%v: code=%d out=%s err=%s", args, code, out.String(), errOut.String())
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%v hung on a blocked store", args)
		}
		cancel()
	}
	if w.opened.Load() != 0 || len(w.logAuth) != 0 {
		t.Error("blocked store must stop before the browser and the API")
	}
}

func TestConfigDirUnavailableFailsBeforeBrowser(t *testing.T) {
	w := newWorld(t)
	d := w.deps(nil)
	d.profiles = unavailableProfiles{}
	code, _, stderr := runCLI(t, d, w.initArgs()...)
	if code != exitError || !strings.Contains(stderr, codeLocalStore) || w.opened.Load() != 0 || w.secrets.sets != 0 {
		t.Errorf("no config dir: %d %q", code, stderr)
	}
	// A config dir that exists but cannot be written (preflight).
	w.profiles.preErr = auth.ErrProfileWrite
	code, _, stderr = runCLI(t, w.deps(nil), w.initArgs()...)
	if code != exitError || !strings.Contains(stderr, codeLocalStore) || w.opened.Load() != 0 {
		t.Errorf("unwritable config dir: %d %q", code, stderr)
	}
	w.profiles.preErr = nil
	w.profiles.p = &auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
	w.profiles.preErr = auth.ErrProfileWrite
	if code, _, _ := runCLI(t, w.deps(nil), "login"); code != exitError || w.opened.Load() != 0 {
		t.Error("login must also fail before the browser")
	}
}

func TestLogoutIsIdempotentAndHonest(t *testing.T) {
	w := newWorld(t)
	for i := 0; i < 2; i++ { // no profile at all
		code, out, _ := runCLI(t, w.deps(nil), "logout", "-o", "json")
		c := compact(out)
		if code != exitOK || !strings.Contains(c, `"signed_out":true`) || !strings.Contains(c, `"session_existed":false`) {
			t.Errorf("no profile: %d %s", code, out)
		}
	}
	runCLI(t, w.deps(nil), w.initArgs()...)
	_, out, _ := runCLI(t, w.deps(nil), "logout", "-o", "json")
	if !strings.Contains(compact(out), `"session_existed":true`) {
		t.Errorf("first logout: %s", out)
	}
	_, out, _ = runCLI(t, w.deps(nil), "logout")
	if !strings.Contains(out, "no saved session was found") || strings.Contains(out, "deleted") {
		t.Errorf("second logout must not claim a deletion: %q", out)
	}
}

func TestDescribeListsSSWSCommandsAndConfigIsNotReadiness(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	got := strings.Join(d.AuthModes[0].Commands, ",")
	if got != "access check,admins,app get,app link,app members,app orphaned,app unused,apps,audit,doctor,event,group apps,group diff,group empty,group members,group source,logs changes,logs device-access,logs failures,logs spray,open app,open group,open user,user access,user devices,user diff,user factors,user fastpass,user get,user peers,user psso,user search,user timeline,user troubleshoot,users,users no-mfa,users stale,whoami,why" || strings.Join(d.AuthModes[1].Commands, ",") != got {
		t.Errorf("auth modes: %v", d.AuthModes)
	}
	w := newWorld(t)
	runCLI(t, w.deps(nil), w.initArgs()...)
	_, out, _ := runCLI(t, w.deps(nil), "config", "-o", "json")
	if !strings.Contains(out, "why") || !strings.Contains(out, "note") || strings.Contains(out, "logs failures only") {
		t.Errorf("config must say the session serves every read command: %s", out)
	}
}
