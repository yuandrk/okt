package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// Central credential-hygiene suite. It runs every command in the
// describe inventory with synthetic canary credentials, on success and failure
// paths, in both output formats, and asserts that no canary reaches stdout,
// stderr or a JSON envelope. Everything is in-process: fake readers, a local
// httptest TLS server, in-memory stores, no browser, no keychain, no real
// tenant, no user files.

const (
	hygSSWS    = "SYNTH-SSWS-CANARY-9e41d07a"          // SSWS API token
	hygRefresh = "SYNTH-OAUTH-REFRESH-CANARY-b7c03f12" // OAuth refresh token
	hygID      = "SYNTH-OAUTH-IDTOKEN-CANARY-55aa1e90" // OAuth id token
	hygDesc    = "SYNTH-CALLBACK-DESC-CANARY-c4d8"     // text an OAuth error callback carries
)

// hygCanaries are the strings that must never be printed. synthAccess is the
// session access token every session test saves (see auth_test.go).
func hygCanaries() []string {
	return []string{hygSSWS, hygRefresh, hygID, hygDesc, synthAccess, synthCode}
}

// assertClean fails if any canary, in its plain form or inside a header-style
// credential, appears in any captured stream.
func assertClean(t *testing.T, what string, streams map[string]string) {
	t.Helper()
	for stream, text := range streams {
		for _, c := range hygCanaries() {
			if strings.Contains(text, c) {
				t.Errorf("%s: %s leaks %q:\n%s", what, stream, c, text)
			}
		}
		for _, h := range []string{"Bearer ", "SSWS "} {
			if strings.Contains(text, h+"SYNTH") || strings.Contains(text, h+"synthetic") {
				t.Errorf("%s: %s contains an Authorization credential:\n%s", what, stream, text)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Inventory

// hygieneArgs is one JSON-mode invocation per non-interactive command. It
// extends commandArgs (the reader commands) with the commands that do not use
// an Okta reader. interactiveCommands run in TestInteractiveCommands...
var hygieneArgs = func() map[string][]string {
	m := map[string][]string{
		"whoami":     {"whoami", "-o", "json"},
		"doctor":     {"doctor", "-o", "json"},
		"config":     {"config", "-o", "json"},
		"describe":   {"describe", "-o", "json"},
		"logout":     {"logout", "-o", "json"},
		"update":     {"update", "-o", "json"},
		"mac status": {"mac", "status", "-o", "json"},
	}
	for k, v := range commandArgs {
		m[k] = v
	}
	return m
}()

var interactiveCommands = []string{"init", "login"}

// commandsOnTheWire are the commands that must reach Okta when credentials are
// valid (the failing-HTTP scenarios then really exercise error rendering).
func commandsOnTheWire() map[string]bool {
	m := map[string]bool{"whoami": true, "doctor": true}
	for k := range commandScopes {
		if !strings.HasPrefix(k, "open ") { // open only prints a console URL
			m[k] = true
		}
	}
	return m
}

// hygProbeFake lets doctor run against the fake org; whoami needs the "me" user.
type hygProbeFake struct{ *fakeReader }

func (hygProbeFake) ProbeRead(context.Context, string) error { return nil }

func hygReader() okta.Reader {
	r := scopeFake()
	r.users["me"] = okta.User{ID: "00umine", Login: "me@example.com", Status: "ACTIVE"}
	return hygProbeFake{r}
}

// TestHygieneInventoryMatchesDescribe ties the suite to the real command
// tree: a new command that is not handled here fails the build of this test.
func TestHygieneInventoryMatchesDescribe(t *testing.T) {
	code, stdout, stderr := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatalf("describe: %d %s", code, stderr)
	}
	var d struct {
		Result struct {
			Commands []struct {
				Command string `json:"command"`
			} `json:"commands"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		t.Fatal(err)
	}
	inventory := map[string]bool{}
	for _, c := range d.Result.Commands {
		inventory[c.Command] = true
	}
	if len(inventory) < 25 {
		t.Fatalf("describe lists only %d commands", len(inventory))
	}
	handled := map[string]bool{}
	for k := range hygieneArgs {
		handled[k] = true
	}
	for _, k := range interactiveCommands {
		handled[k] = true
	}
	var missing, stale []string
	for c := range inventory {
		if !handled[c] {
			missing = append(missing, c)
		}
	}
	for c := range handled {
		if !inventory[c] {
			stale = append(stale, c)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("commands in describe but not covered by the credential-hygiene suite: %v (add them to hygieneArgs or interactiveCommands)", missing)
	}
	if len(stale) > 0 {
		t.Errorf("suite covers commands that describe no longer lists: %v", stale)
	}
	// The wire set must itself be inside the inventory.
	for c := range commandsOnTheWire() {
		if !inventory[c] {
			t.Errorf("commandsOnTheWire names unknown command %q", c)
		}
	}
}

// ---------------------------------------------------------------------------
// Fake Okta server that reflects credentials, the worst case for a client.

type echoOkta struct {
	srv    *httptest.Server
	client *http.Client
	mu     sync.Mutex
	auth   []string // Authorization header of every request
}

func newEchoOkta(t *testing.T) *echoOkta {
	e := &echoOkta{}
	e.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Authorization")
		e.mu.Lock()
		e.auth = append(e.auth, a)
		e.mu.Unlock()
		// Reflect the credential everywhere a server could put text.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo-Authorization", a)
		w.Header().Set("Www-Authenticate", `Bearer error="invalid_token", error_description="`+a+`"`)
		w.WriteHeader(http.StatusInternalServerError)
		body, _ := json.Marshal(map[string]any{
			"errorCode":    "E0000009",
			"errorSummary": "internal error for " + a,
			"errorCauses":  []map[string]string{{"errorSummary": a}},
			"errorLink":    "E0000009",
			"errorId":      "oae-" + a,
		})
		_, _ = w.Write(body)
	}))
	t.Cleanup(e.srv.Close)
	c := e.srv.Client()
	tr := c.Transport.(*http.Transport).Clone()
	addr := e.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	c.Transport = tr
	e.client = c
	return e
}

func (e *echoOkta) seen(credential string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, a := range e.auth {
		if strings.Contains(a, credential) {
			n++
		}
	}
	return n
}

// leakyRT is a transport whose error carries the request's credential and URL,
// like a verbose proxy or a debugging round tripper.
type leakyRT struct {
	mu   sync.Mutex
	seen int
}

func (l *leakyRT) RoundTrip(r *http.Request) (*http.Response, error) {
	l.mu.Lock()
	l.seen++
	l.mu.Unlock()
	return nil, &url.Error{Op: r.Method, URL: r.URL.String() + "?token=" + r.Header.Get("Authorization"),
		Err: fmt.Errorf("dial tcp: lookup failed; headers=%v", r.Header)}
}

// ---------------------------------------------------------------------------
// Scenarios

type hygScenario struct {
	name string
	// build returns the deps, and a check that proves the credential was
	// really used (so a usage error cannot pass for a hygiene success).
	build func(t *testing.T, cmd string) (deps, func(t *testing.T, code int))
	// wantExit decides the allowed exit codes for a command.
	wantExit func(cmd string, code int) bool
}

func notToolError(cmd string, code int) bool {
	if cmd == "update" || cmd == "mac status" {
		return code == exitError // no gh executor and no Mac injected in these scenarios
	}
	return code == exitOK || code == exitProblem
}

func toolError(cmd string, code int) bool {
	if cmd == "whoami" || cmd == "doctor" {
		return true // they report failures as degraded results, not necessarily exit 2
	}
	if commandsOnTheWire()[cmd] {
		return code == exitError || code == exitProblem
	}
	return true // local commands do not touch credentials; any outcome is fine, output is still scanned
}

func sswsEnv(orgURL string) (func(string) string, func(string) (string, bool)) {
	env := map[string]string{config.EnvOrgURL: orgURL, config.EnvAPIToken: hygSSWS}
	return func(k string) string { return env[k] }, func(k string) (string, bool) { v, ok := env[k]; return v, ok }
}

func sswsScenarios() []hygScenario {
	return []hygScenario{
		{
			name: "ssws success",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				var tokens []string
				getenv, lookup := sswsEnv("https://dev-123.oktapreview.com")
				d := depsWith(getenv, nil)
				d.lookupEnv = lookup
				r := hygReader()
				d.newReader = func(c config.Config) (okta.Reader, error) {
					tokens = append(tokens, c.Token)
					return r, nil
				}
				return d, func(t *testing.T, _ int) {
					if commandsOnTheWire()[cmd] && cmd != "doctor" {
						if len(tokens) != 1 || tokens[0] != hygSSWS {
							t.Errorf("reader was not built with the canary token: %v", tokens)
						}
					}
				}
			},
			wantExit: func(cmd string, code int) bool { return notToolError(cmd, code) },
		},
		{
			name: "ssws http error reflects credential",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newEchoOkta(t)
				getenv, lookup := sswsEnv(e.srv.URL)
				d := depsWith(getenv, nil)
				d.lookupEnv = lookup
				d.newReader = func(c config.Config) (okta.Reader, error) {
					return okta.NewSDKReader(c.OrgURL, c.Token, okta.Options{HTTPClient: e.client, NoRetries: true})
				}
				return d, func(t *testing.T, _ int) {
					if commandsOnTheWire()[cmd] && e.seen(hygSSWS) == 0 {
						t.Errorf("no request carried the credential; the failure path was not exercised")
					}
				}
			},
			wantExit: toolError,
		},
		{
			name: "ssws transport error carries credential",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				rt := &leakyRT{}
				getenv, lookup := sswsEnv("https://dev-123.oktapreview.com")
				d := depsWith(getenv, nil)
				d.lookupEnv = lookup
				d.newReader = func(c config.Config) (okta.Reader, error) {
					return okta.NewSDKReader(c.OrgURL, c.Token, okta.Options{HTTPClient: &http.Client{Transport: rt}, NoRetries: true})
				}
				return d, func(t *testing.T, _ int) {
					if commandsOnTheWire()[cmd] && rt.seen == 0 {
						t.Errorf("no request reached the transport; the failure path was not exercised")
					}
				}
			},
			wantExit: toolError,
		},
		{
			name: "ssws token with illegal header characters",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newEchoOkta(t)
				env := map[string]string{config.EnvOrgURL: e.srv.URL, config.EnvAPIToken: hygSSWS + "\x01\x7f\u202e"}
				d := depsWith(func(k string) string { return env[k] }, nil)
				d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
				d.newReader = func(c config.Config) (okta.Reader, error) {
					return okta.NewSDKReader(c.OrgURL, c.Token, okta.Options{HTTPClient: e.client, NoRetries: true})
				}
				return d, func(*testing.T, int) {}
			},
			wantExit: toolError,
		},
	}
}

func sessionScenarios() []hygScenario {
	return []hygScenario{
		{
			name: "session success",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newSessionEnv(t, hygReader(), auth.AllScopes)
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && (len(e.tokens) != 1 || e.tokens[0] != synthAccess) {
						t.Errorf("session reader was not built with the saved token: %v", e.tokens)
					}
				}
			},
			wantExit: func(cmd string, code int) bool { return notToolError(cmd, code) },
		},
		{
			name: "session http error reflects credential",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				echo := newEchoOkta(t)
				e := newSessionEnv(t, hygReader(), auth.AllScopes)
				e.d.newSessionReader = func(_ auth.Profile, token string) (okta.Reader, error) {
					return okta.NewBearerSDKReader(echo.srv.URL, token, okta.Options{HTTPClient: echo.client, NoRetries: true})
				}
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && echo.seen(synthAccess) == 0 {
						t.Errorf("no request carried the session token; the failure path was not exercised")
					}
				}
			},
			wantExit: toolError,
		},
		{
			name: "session transport error carries credential",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				rt := &leakyRT{}
				e := newSessionEnv(t, hygReader(), auth.AllScopes)
				e.d.newSessionReader = func(p auth.Profile, token string) (okta.Reader, error) {
					return okta.NewBearerSDKReader(p.OrgURL, token, okta.Options{HTTPClient: &http.Client{Transport: rt}, NoRetries: true})
				}
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && rt.seen == 0 {
						t.Errorf("no request reached the transport; the failure path was not exercised")
					}
				}
			},
			wantExit: toolError,
		},
		{
			name: "session store error carries credential",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newSessionEnv(t, hygReader(), auth.AllScopes)
				e.secrets.getErr = fmt.Errorf("keychain backend failed for %s %s", synthAccess, hygRefresh)
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && len(e.tokens) != 0 {
						t.Errorf("a reader was built although the store failed: %v", e.tokens)
					}
				}
			},
			wantExit: func(cmd string, code int) bool {
				if commandScopes[cmd] != nil {
					return code == exitError
				}
				return true
			},
		},
		{
			name: "session expired",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newSessionEnv(t, hygReader(), auth.AllScopes)
				later := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
				e.d.authDeps.now = func() time.Time { return later }
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && len(e.tokens) != 0 {
						t.Errorf("a reader was built from an expired session: %v", e.tokens)
					}
				}
			},
			wantExit: func(cmd string, code int) bool {
				if commandScopes[cmd] != nil {
					return code == exitError
				}
				return true
			},
		},
		{
			name: "session missing scopes",
			build: func(t *testing.T, cmd string) (deps, func(*testing.T, int)) {
				e := newSessionEnv(t, hygReader(), nil)
				return e.d, func(t *testing.T, _ int) {
					if commandScopes[cmd] != nil && len(e.tokens) != 0 {
						t.Errorf("a reader was built without the needed scopes: %v", e.tokens)
					}
				}
			},
			wantExit: func(cmd string, code int) bool {
				if commandScopes[cmd] != nil {
					return code == exitError
				}
				return true
			},
		},
	}
}

func withFormat(args []string, format string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if out[i] == "-o" && i+1 < len(out) {
			out[i+1] = format
		}
	}
	return out
}

func TestEveryCommandNeverPrintsCredentials(t *testing.T) {
	scenarios := append(sswsScenarios(), sessionScenarios()...)
	names := make([]string, 0, len(hygieneArgs))
	for n := range hygieneArgs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, sc := range scenarios {
		for _, cmd := range names {
			for _, format := range []string{"json", "text"} {
				t.Run(sc.name+"/"+cmd+"/"+format, func(t *testing.T) {
					logsNow = func() time.Time { t0, _ := time.Parse(time.RFC3339, synthNow); return t0 }
					t.Cleanup(func() { logsNow = time.Now })
					d, check := sc.build(t, cmd)
					code, stdout, stderr := runCLI(t, d, withFormat(hygieneArgs[cmd], format)...)
					if !sc.wantExit(cmd, code) {
						t.Fatalf("exit code %d is not meaningful for this scenario\nstdout: %s\nstderr: %s", code, stdout, stderr)
					}
					check(t, code)
					assertClean(t, cmd+" "+format, map[string]string{"stdout": stdout, "stderr": stderr})
					if format == "json" {
						env := decodeEnvelope(t, stdout) // exactly one envelope, nothing else on stdout
						if raw, err := json.Marshal(env); err != nil {
							t.Fatal(err)
						} else {
							assertClean(t, cmd+" envelope", map[string]string{"envelope": string(raw)})
						}
						if code == exitError && (env.OK || env.Error == nil) {
							t.Errorf("exit %d without an error envelope: %s", code, stdout)
						}
					}
				})
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Interactive commands: init and login, with OAuth token responses that
// include a refresh token and an id token (which oktool must refuse or ignore).

func hygTokenJSON(access, extra string) string {
	return fmt.Sprintf(`{"token_type":"Bearer","expires_in":3600,"access_token":%q,"scope":%q%s}`, access, auth.Scope, extra)
}

// storedText is everything persisted by the in-memory stores, flattened.
func storedText(w *world) string {
	var b strings.Builder
	for k, v := range w.secrets.m {
		b.WriteString(k + "=" + v + "\n")
	}
	if w.profiles.p != nil {
		raw, _ := json.Marshal(w.profiles.p)
		b.Write(raw)
	}
	return b.String()
}

func TestInteractiveCommandsNeverPrintOrStoreExtraTokens(t *testing.T) {
	type tc struct {
		name     string
		cmd      string // init or login
		setup    func(w *world)
		wantOK   bool
		wantSets int // secure store writes
	}
	cases := []tc{
		{"success with id token", "init", func(w *world) {
			w.tokenJSON = func() string { return hygTokenJSON(synthAccess, fmt.Sprintf(`,"id_token":%q`, hygID)) }
		}, true, 1},
		{"refresh token is refused", "init", func(w *world) {
			w.tokenJSON = func() string {
				return hygTokenJSON(synthAccess, fmt.Sprintf(`,"refresh_token":%q,"id_token":%q`, hygRefresh, hygID))
			}
		}, false, 0},
		{"refresh token is refused on login", "login", func(w *world) {
			p, _ := auth.NewProfile(w.srv.URL, synthClient)
			w.profiles.p = &p
			w.tokenJSON = func() string {
				return hygTokenJSON(synthAccess, fmt.Sprintf(`,"refresh_token":%q`, hygRefresh))
			}
		}, false, 0},
		{"error callback carries text", "init", func(w *world) {
			w.callback = func(redirect, state string) {
				_ = w.hit(redirect + "?error=access_denied&error_description=" + hygDesc + "&state=" + url.QueryEscape(state))
			}
		}, false, 0},
		{"secure store fails with credential", "init", func(w *world) {
			w.secrets.setErr = fmt.Errorf("keychain refused %s %s", synthAccess, hygRefresh)
		}, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			c.setup(w)
			args := []string{"login"}
			if c.cmd == "init" {
				args = w.initArgs()
			}
			code, stdout, stderr := runCLI(t, w.deps(nil), args...)
			if w.opened.Load() != 1 {
				t.Fatalf("browser opened %d times; the flow did not run (code=%d err=%q)", w.opened.Load(), code, stderr)
			}
			if (code == exitOK) != c.wantOK {
				t.Fatalf("code=%d want ok=%v\nstdout: %s\nstderr: %s", code, c.wantOK, stdout, stderr)
			}
			if w.secrets.sets != c.wantSets {
				t.Errorf("secure store writes = %d, want %d", w.secrets.sets, c.wantSets)
			}
			assertClean(t, c.cmd+" "+c.name, map[string]string{"stdout": stdout, "stderr": stderr})

			// Persisted data may hold the access token (by design, in the OS
			// store) but never a refresh token, id token or error text.
			stored := storedText(w)
			for _, secret := range []string{hygRefresh, hygID, hygDesc} {
				if strings.Contains(stored, secret) {
					t.Errorf("%s persisted: %s", secret, stored)
				}
			}
			if !c.wantOK && strings.Contains(stored, synthAccess) {
				t.Errorf("a failed %s left an access token behind: %s", c.cmd, stored)
			}
		})
	}
}

// After a good login every other command still keeps the session token out of
// its output, and logout removes the stored token.
func TestSessionLifecycleKeepsTokensOutOfOutput(t *testing.T) {
	w := newWorld(t)
	w.now, _ = time.Parse(time.RFC3339, synthNow)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	w.tokenJSON = func() string { return hygTokenJSON(synthAccess, fmt.Sprintf(`,"id_token":%q`, hygID)) }

	run := func(args ...string) (int, string, string) {
		code, stdout, stderr := runCLI(t, w.deps(nil), args...)
		assertClean(t, strings.Join(args, " "), map[string]string{"stdout": stdout, "stderr": stderr})
		return code, stdout, stderr
	}
	if code, out, errs := run(w.initArgs()...); code != exitOK {
		t.Fatalf("init: %d %s %s", code, out, errs)
	}
	for _, args := range [][]string{logsArgs(), {"whoami", "-o", "json"}, {"config", "-o", "json"}, {"config", "-o", "text"}, {"doctor", "-o", "json"}, {"describe", "-o", "json"}} {
		code, out, _ := run(args...)
		if code == exitError && strings.Contains(out, "LOGIN_REQUIRED") {
			t.Fatalf("%v: the session was not used: %s", args, out)
		}
	}
	if len(w.logAuth) == 0 || w.logAuth[0][0] != "Bearer "+synthAccess {
		t.Fatalf("the logs request did not carry the session token: %v", w.logAuth)
	}
	if code, out, errs := run("logout", "-o", "json"); code != exitOK {
		t.Fatalf("logout: %d %s %s", code, out, errs)
	}
	if strings.Contains(storedText(w), synthAccess) {
		t.Errorf("logout left the token in the store: %s", storedText(w))
	}
}
