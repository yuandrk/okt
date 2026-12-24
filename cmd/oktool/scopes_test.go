package main

import (
	"context"
	"github.com/spf13/cobra"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// scopeFake merges the fixtures of every read command into one fake org.
func scopeFake() *fakeReader {
	r := appMembersReader()
	g := groupReader()
	r.grpList, r.grpMembers = g.grpList, g.grpMembers
	r.adminList = adminsReader().adminList
	c := changesWorld()
	r.users[changesUserID] = c.users[changesUserID]
	r.users["alice@example.com"] = okta.User{ID: "00u1", Login: "alice@example.com", Status: "LOCKED_OUT"}
	r.changes = c.changes
	return r
}

// commandArgs is one runnable invocation per command in commandScopes.
var commandArgs = map[string][]string{
	"why":                {"why", "alice@example.com", "Slack", "-o", "json"},
	"access check":       {"access", "check", "alice@example.com", "Slack", "-o", "json"},
	"user get":           {"user", "get", "alice@example.com", "-o", "json"},
	"users":              {"users", "--status", "LOCKED_OUT", "-o", "json"},
	"users stale":        {"users", "stale", "-o", "json"},
	"users no-mfa":       {"users", "no-mfa", "-o", "json"},
	"audit":              {"audit", "-o", "json"},
	"apps":               {"apps", "-o", "json"},
	"user factors":       {"user", "factors", "alice@example.com", "-o", "json"},
	"user devices":       {"user", "devices", "alice@example.com", "-o", "json"},
	"user fastpass":      {"user", "fastpass", changesUserID, "-o", "json"},
	"user psso":          {"user", "psso", "alice@example.com", "-o", "json"},
	"user diff":          {"user", "diff", "alice@example.com", "bob@example.com", "-o", "json"},
	"user peers":         {"user", "peers", "alice@example.com", "-o", "json"},
	"user access":        {"user", "access", "alice@example.com", "-o", "json"},
	"user search":        {"user", "search", "alice", "-o", "json"},
	"group apps":         {"group", "apps", "Admins", "-o", "json"},
	"group empty":        {"group", "empty", "-o", "json"},
	"group members":      {"group", "members", "Admins", "-o", "json"},
	"group diff":         {"group", "diff", "Admins", "Empty", "-o", "json"},
	"group source":       {"group", "source", changesUserID, "Admins", "-o", "json"},
	"app get":            {"app", "get", "Slack", "-o", "json"},
	"app link":           {"app", "link", "Slack", "-o", "json"},
	"app members":        {"app", "members", "Slack", "-o", "json"},
	"app orphaned":       {"app", "orphaned", "-o", "json"},
	"app unused":         {"app", "unused", "Slack", "-o", "json"},
	"open user":          {"open", "user", "alice@example.com", "-o", "json"},
	"open app":           {"open", "app", "Slack", "-o", "json"},
	"open group":         {"open", "group", "Admins", "-o", "json"},
	"admins":             {"admins", "-o", "json"},
	"logs failures":      {"logs", "failures", "--user", "alice@example.com", "-o", "json"},
	"logs changes":       {"logs", "changes", "--user", changesUserID, "-o", "json"},
	"logs device-access": {"logs", "device-access", "--user", changesUserID, "-o", "json"},
	"logs spray":         {"logs", "spray", "-o", "json"},
	"user timeline":      {"user", "timeline", changesUserID, "-o", "json"},
	"user troubleshoot":  {"user", "troubleshoot", changesUserID, "-o", "json"},
	"event":              {"event", "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d", "-o", "json"},
}

type sessionEnv struct {
	d         deps
	profiles  *memProfiles
	secrets   *memSecrets
	tokens    []string // token handed to every session reader built
	sswsBuilt int
}

// newSessionEnv saves a session with the given scopes for the current profile.
func newSessionEnv(t *testing.T, r okta.Reader, scopes []string) *sessionEnv {
	t.Helper()
	now, _ := time.Parse(time.RFC3339, synthNow)
	p, err := auth.NewProfile("https://dev-1.okta.com", synthClient)
	if err != nil {
		t.Fatal(err)
	}
	e := &sessionEnv{profiles: &memProfiles{p: &p}, secrets: &memSecrets{m: map[string]string{}}}
	if err := auth.SaveSession(context.Background(), e.secrets, p, auth.Session{AccessToken: synthAccess, Expiry: now.Add(time.Hour), Scopes: scopes}); err != nil {
		t.Fatal(err)
	}
	e.secrets.gets, e.secrets.sets = 0, 0
	e.d = depsWith(emptyEnv, r)
	e.d.lookupEnv = func(string) (string, bool) { return "", false }
	e.d.newReader = func(config.Config) (okta.Reader, error) { e.sswsBuilt++; return r, nil }
	e.d.authDeps = authDeps{
		profiles: e.profiles, secrets: e.secrets, now: func() time.Time { return now },
		newSessionReader: func(_ auth.Profile, token string) (okta.Reader, error) {
			e.tokens = append(e.tokens, token)
			return r, nil
		},
	}
	return e
}

func credentialCode(c string) bool {
	return c == codeInsufficientScope || c == codeMissingConfig || c == codeLoginRequired || c == codeInternal
}

func TestEveryReadCommandUsesTheBearerSessionWithoutEnv(t *testing.T) {
	if len(commandArgs) != len(commandScopes) {
		t.Fatal("commandArgs and commandScopes must cover the same commands")
	}
	for name, args := range commandArgs {
		t.Run(name, func(t *testing.T) {
			e := newSessionEnv(t, scopeFake(), auth.AllScopes)
			code, stdout, _ := runCLI(t, e.d, args...)
			env := decodeEnvelope(t, stdout)
			if env.Error != nil && credentialCode(env.Error.Code) {
				t.Fatalf("%d %s", code, stdout)
			}
			if code == exitError {
				t.Fatalf("command failed: %s", stdout)
			}
			if len(e.tokens) != 1 || e.tokens[0] != synthAccess || e.sswsBuilt != 0 {
				t.Errorf("tokens=%v sswsBuilt=%d", e.tokens, e.sswsBuilt)
			}
		})
	}
}

func TestMissingScopeFailsBeforeAnyReaderIsBuilt(t *testing.T) {
	for name, need := range commandScopes {
		for _, missing := range need {
			t.Run(name+"/"+missing, func(t *testing.T) {
				var granted []string
				for _, s := range auth.AllScopes {
					if s != missing {
						granted = append(granted, s)
					}
				}
				r := scopeFake()
				e := newSessionEnv(t, r, granted)
				code, stdout, _ := runCLI(t, e.d, commandArgs[name]...)
				env := decodeEnvelope(t, stdout)
				if code != exitError || env.Error == nil || env.Error.Code != codeInsufficientScope {
					t.Fatalf("%d %s", code, stdout)
				}
				if !strings.Contains(env.Error.Message, missing) || !strings.Contains(env.Error.Hint, "admin") || !strings.Contains(env.Error.Hint, "okt login") {
					t.Errorf("message/hint: %+v", env.Error)
				}
				if len(e.tokens) != 0 || e.sswsBuilt != 0 {
					t.Error("a reader was built; the token could have been sent")
				}
			})
		}
	}
}

func TestSessionWithOnlyTheNeededScopesIsEnough(t *testing.T) {
	for name, need := range commandScopes {
		t.Run(name, func(t *testing.T) {
			e := newSessionEnv(t, scopeFake(), need)
			code, stdout, _ := runCLI(t, e.d, commandArgs[name]...)
			if code == exitError {
				t.Fatalf("%d %s", code, stdout)
			}
		})
	}
}

func TestEnvPrecedenceIsUnchanged(t *testing.T) {
	e := newSessionEnv(t, scopeFake(), auth.Scopes)
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "ssws-token-1"}
	e.d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	e.d.getenv = func(k string) string { return env[k] }
	if code, out, _ := runCLI(t, e.d, commandArgs["user get"]...); code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	if len(e.tokens) != 0 || e.sswsBuilt != 1 || e.secrets.gets != 0 {
		t.Errorf("env must mean SSWS only: tokens=%v ssws=%d gets=%d", e.tokens, e.sswsBuilt, e.secrets.gets)
	}
	// A partial environment never falls back to the session.
	env = map[string]string{config.EnvOrgURL: "https://dev-1.okta.com"}
	code, out, _ := runCLI(t, e.d, commandArgs["user get"]...)
	if code != exitError || errCode(t, out) != codeMissingConfig || len(e.tokens) != 0 || e.secrets.gets != 0 {
		t.Errorf("%d %s", code, out)
	}
}

func TestNoCredentialsAndExpiredSession(t *testing.T) {
	e := newSessionEnv(t, scopeFake(), auth.Scopes)
	e.profiles.p = nil
	if code, out, _ := runCLI(t, e.d, commandArgs["admins"]...); code != exitError || errCode(t, out) != codeMissingConfig {
		t.Errorf("no profile: %d %s", code, out)
	}
	e = newSessionEnv(t, scopeFake(), auth.Scopes)
	later := e.d.now().Add(2 * time.Hour)
	e.d.now = func() time.Time { return later }
	if code, out, _ := runCLI(t, e.d, commandArgs["admins"]...); code != exitError || errCode(t, out) != codeLoginRequired || len(e.tokens) != 0 {
		t.Errorf("expired: %d %s", code, out)
	}
}

func TestOldLogsOnlyProfileIsLoginRequiredForEveryCommand(t *testing.T) {
	for name, args := range commandArgs {
		t.Run(name, func(t *testing.T) {
			e := newSessionEnv(t, scopeFake(), auth.Scopes)
			e.profiles.p = &auth.Profile{OrgURL: "https://dev-1.okta.com", ClientID: synthClient, Scope: auth.LegacyScope}
			// Even a stored logs-only session under the old key is never used.
			e.secrets.m[e.profiles.p.SecretKey()] = "v1.4000000000." + synthAccess
			code, out, _ := runCLI(t, e.d, args...)
			env := decodeEnvelope(t, out)
			if code != exitError || env.Error == nil || env.Error.Code != codeLoginRequired || !strings.Contains(env.Error.Hint, "okt login") {
				t.Fatalf("%d %s", code, out)
			}
			if len(e.tokens) != 0 || e.sswsBuilt != 0 {
				t.Error("old session must not be used")
			}
		})
	}
	e := newSessionEnv(t, scopeFake(), auth.Scopes)
	e.profiles.p = &auth.Profile{OrgURL: "https://dev-1.okta.com", ClientID: synthClient, Scope: auth.LegacyScope}
	_, out, _ := runCLI(t, e.d, "config", "-o", "json")
	if !strings.Contains(compact(out), `"session":"outdated"`) || !strings.Contains(out, "okt login") {
		t.Errorf("config: %s", out)
	}
}

func TestLoginUpgradesAnOldProfileWithoutInit(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	old := auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.LegacyScope}
	w.profiles.p = &old
	w.secrets.m[old.SecretKey()] = "v1.4000000000." + synthAccess
	w.tokenJSON = func() string {
		return `{"token_type":"Bearer","expires_in":3600,"access_token":"` + synthAccess + `","scope":"` + auth.Scope + `"}`
	}
	code, stdout, stderr := runCLI(t, w.deps(nil), "login")
	if code != exitOK || w.opened.Load() != 1 {
		t.Fatalf("login: %d %q %q opened=%d", code, stdout, stderr, w.opened.Load())
	}
	if w.profiles.p == nil || w.profiles.p.Scope != auth.Scope || w.profiles.p.OrgURL != old.OrgURL || w.profiles.p.ClientID != old.ClientID {
		t.Fatalf("profile not upgraded: %+v", w.profiles.p)
	}
	if _, ok := w.secrets.m[old.SecretKey()]; ok || len(w.secrets.m) != 1 {
		t.Errorf("old session must be replaced: %d entries", len(w.secrets.m))
	}
	if code, out, _ := runCLI(t, w.deps(nil), logsArgs()...); code != exitOK {
		t.Errorf("logs after upgrade: %d %s", code, out)
	}
	_, cfg, _ := runCLI(t, w.deps(nil), "config", "-o", "json")
	if !strings.Contains(compact(cfg), `"granted_scopes":["okta.logs.read","okta.users.read","okta.groups.read","okta.apps.read","okta.roles.read"]`) || strings.Contains(cfg, synthAccess) {
		t.Errorf("config: %s", cfg)
	}
}

func TestLoginRecordsTheGrantedSubsetAndGatesOnIt(t *testing.T) {
	w := newWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	w.tokenJSON = func() string {
		return `{"token_type":"Bearer","expires_in":3600,"access_token":"` + synthAccess + `","scope":"okta.logs.read okta.users.read"}`
	}
	if code, _, e := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatalf("init: %s", e)
	}
	_, cfg, _ := runCLI(t, w.deps(nil), "config", "-o", "json")
	if !strings.Contains(compact(cfg), `"granted_scopes":["okta.logs.read","okta.users.read"]`) {
		t.Errorf("config: %s", cfg)
	}
	code, out, _ := runCLI(t, w.deps(nil), "admins", "-o", "json")
	if code != exitError || errCode(t, out) != codeInsufficientScope || !strings.Contains(out, "okta.roles.read") || w.otherCalls != 0 {
		t.Errorf("%d %s other=%d", code, out, w.otherCalls)
	}
	if code, out, _ := runCLI(t, w.deps(nil), logsArgs()...); code != exitOK {
		t.Errorf("logs: %d %s", code, out)
	}
}

func TestDescribeHasPerCommandRequiredScopes(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	want := map[string]string{
		"why": "okta.apps.read,okta.users.read", "access check": "okta.apps.read,okta.users.read", "user get": "okta.users.read", "users": "okta.users.read", "users stale": "okta.users.read", "users no-mfa": "okta.users.read", "audit": "okta.users.read", "user diff": "okta.users.read", "user peers": "okta.groups.read,okta.users.read", "user access": "okta.apps.read,okta.users.read", "user search": "okta.users.read", "user factors": "okta.users.read", "user devices": "okta.users.read", "user psso": "okta.devices.read,okta.users.read", "user fastpass": "okta.logs.read,okta.users.read",
		"group apps": "okta.groups.read", "group members": "okta.groups.read", "group empty": "okta.groups.read", "group diff": "okta.groups.read", "group source": "okta.groups.read,okta.logs.read,okta.users.read", "app get": "okta.apps.read", "app link": "okta.apps.read", "app members": "okta.apps.read", "app orphaned": "okta.apps.read", "app unused": "okta.apps.read,okta.logs.read", "apps": "okta.apps.read", "open user": "okta.users.read", "open app": "okta.apps.read", "open group": "okta.groups.read", "admins": "okta.roles.read,okta.users.read",
		"logs failures": "okta.logs.read", "logs spray": "okta.logs.read", "logs changes": "okta.logs.read,okta.users.read", "logs device-access": "okta.logs.read,okta.users.read", "user timeline": "okta.logs.read,okta.users.read", "user troubleshoot": "okta.logs.read,okta.users.read", "event": "okta.logs.read",
	}
	seen := 0
	for _, c := range d.Commands {
		got := append([]string(nil), c.RequiredScopes...)
		sort.Strings(got)
		if w, ok := want[c.Command]; ok {
			seen++
			if strings.Join(got, ",") != w {
				t.Errorf("%s: required_scopes %v", c.Command, got)
			}
		} else if len(got) != 0 {
			t.Errorf("%s must not declare scopes: %v", c.Command, got)
		}
	}
	if seen != len(want) {
		t.Errorf("covered %d of %d commands", seen, len(want))
	}
	if strings.Join(d.AuthModes[1].Commands, ",") != strings.Join(d.AuthModes[0].Commands, ",") {
		t.Errorf("browser_session must serve every read command: %v", d.AuthModes[1].Commands)
	}
	found := false
	for _, e := range d.ErrorCodes {
		found = found || e.Code == codeInsufficientScope
	}
	if !found {
		t.Error("INSUFFICIENT_SCOPE missing from error_codes")
	}
}

func TestScopeMapsAreConsistent(t *testing.T) {
	known := map[string]bool{}
	for _, s := range auth.AllScopes {
		known[s] = true
	}
	for name, need := range commandScopes {
		for _, s := range need {
			if !known[s] {
				t.Errorf("%s needs %s, which login never requests", name, s)
			}
		}
	}
	// Every Reader method has a scope entry (so a new method cannot slip past
	// the guard) and the guard type implements each of them itself.
	rt := reflect.TypeOf((*okta.Reader)(nil)).Elem()
	gt := reflect.TypeOf(scopeGuard{})
	for i := 0; i < rt.NumMethod(); i++ {
		m := rt.Method(i).Name
		if len(methodScopes[m]) == 0 {
			t.Errorf("Reader.%s has no scope entry", m)
		}
		if gm, ok := gt.MethodByName(m); !ok || gm.Type.NumIn() != rt.Method(i).Type.NumIn()+1 {
			t.Errorf("scopeGuard does not wrap %s", m)
		}
	}
	// A guarded reader refuses endpoints outside the command's map.
	g := newScopeGuard(scopeFake(), "user get")
	if _, err := g.ListApps(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "outside its declared scopes") {
		t.Errorf("ListApps via user get: %v", err)
	}
	if _, err := g.ListAdmins(context.Background(), 1); err == nil {
		t.Error("ListAdmins via user get allowed")
	}
	if _, err := g.GetUser(context.Background(), "alice@example.com"); err != nil {
		t.Errorf("GetUser: %v", err)
	}
}

func TestHelpDoesNotClaimSSWSOnly(t *testing.T) {
	root := newRootCmd(&rootOptions{})
	walk(root, func(c *cobra.Command) {
		if _, ok := commandScopes[commandName(c)]; ok && strings.Contains(c.Long, "not the browser session") {
			t.Errorf("%s help still says the browser session is not supported", commandName(c))
		}
	})
}
