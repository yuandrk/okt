package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
)

// profWorld is a world whose default profile and named profiles live in a
// temp config dir (never the real one). Secrets stay in the shared fake.
func profWorld(t *testing.T) (*world, string) {
	w := newWorld(t)
	dir := filepath.Join(t.TempDir(), "oktool")
	return w, dir
}

func (w *world) profDeps(dir string, env map[string]string) deps {
	d := w.deps(env)
	d.configDir = dir
	d.profiles = auth.FileProfileStore{Path: auth.ProfilePath(dir, "")}
	return d
}

func TestUnsafeProfileDirectoryIsLocalStoreError(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("release platforms with Unix permissions")
	}
	for _, name := range []string{"default", "work"} {
		t.Run(name, func(t *testing.T) {
			w, dir := profWorld(t)
			parent := filepath.Dir(auth.ProfilePath(dir, name))
			if err := os.MkdirAll(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(auth.ProfilePath(dir, name), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(parent, 0o770); err != nil {
				t.Fatal(err)
			}
			code, out, stderr := runCLI(t, w.profDeps(dir, nil), "config", "--profile", name, "-o", "json")
			if code != exitError || errCode(t, out) != codeLocalStore || strings.Contains(out+stderr, dir) {
				t.Fatalf("unexpected unsafe-directory result: %d %s %s", code, out, stderr)
			}
			code, out, _ = runCLI(t, w.profDeps(dir, nil), "config", "--all", "-o", "json")
			var env struct {
				Result struct{ Profiles []profileEntry }
			}
			if code != exitOK || json.Unmarshal([]byte(out), &env) != nil || len(env.Result.Profiles) != 1 ||
				env.Result.Profiles[0] != (profileEntry{Name: name, Session: "invalid_profile"}) {
				t.Fatalf("unexpected profile listing: %d %s", code, out)
			}
		})
	}
}

func TestProfileNameUsage(t *testing.T) {
	w, dir := profWorld(t)
	for _, bad := range []string{"Prod", "a b", "../x", "", strings.Repeat("a", 33)} {
		code, stdout, _ := runCLI(t, w.profDeps(dir, nil), "config", "-o", "json", "--profile", bad)
		if code != exitError || errCode(t, stdout) != codeUsage || (bad != "" && strings.Contains(stdout, bad)) {
			t.Errorf("%q: %d %s", bad, code, stdout)
		}
	}
	code, stdout, _ := runCLI(t, w.profDeps(dir, map[string]string{"OKTOOL_PROFILE": "BAD NAME"}), "config", "-o", "json")
	if code != exitError || errCode(t, stdout) != codeUsage || strings.Contains(stdout, "BAD NAME") {
		t.Errorf("env: %d %s", code, stdout)
	}
}

func TestTwoProfilesKeepSeparateSessionsAndLogoutIsScoped(t *testing.T) {
	w, dir := profWorld(t)
	for _, n := range []string{"alpha", "beta"} {
		args := append(w.initArgs(), "--profile", n) // same org and client on purpose
		if code, out, errOut := runCLI(t, w.profDeps(dir, nil), args...); code != exitOK {
			t.Fatalf("%s: %d %s %s", n, code, out, errOut)
		}
	}
	for _, n := range []string{"alpha", "beta"} {
		if _, err := os.Stat(filepath.Join(dir, "profiles", n+".json")); err != nil {
			t.Errorf("%s file: %v", n, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "profile.json")); !os.IsNotExist(err) {
		t.Errorf("default profile must not be created: %v", err)
	}
	if len(w.secrets.m) != 2 {
		t.Fatalf("want 2 separate sessions, got %d", len(w.secrets.m))
	}
	code, out, _ := runCLI(t, w.profDeps(dir, nil), "logout", "--profile", "alpha")
	if code != exitOK || !strings.Contains(out, "deleted") || len(w.secrets.m) != 1 {
		t.Fatalf("logout: %d %q left=%d", code, out, len(w.secrets.m))
	}
	for k := range w.secrets.m {
		if !strings.HasSuffix(k, "|profile=beta") {
			t.Errorf("wrong session survived: %s", k)
		}
	}
	// beta still works; alpha reports LOGIN_REQUIRED with --profile in the hint.
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	if code, out, _ := runCLI(t, w.profDeps(dir, nil), append(logsArgs(), "--profile", "beta")...); code != exitOK {
		t.Errorf("beta logs: %d %s", code, out)
	}
	code, out, _ = runCLI(t, w.profDeps(dir, nil), append(logsArgs(), "--profile", "alpha")...)
	var env struct {
		Error struct{ Code, Message, Hint string }
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitError || env.Error.Code != codeLoginRequired ||
		!strings.Contains(env.Error.Hint, "`okt login --profile alpha`") {
		t.Errorf("alpha logs: %d %s", code, out)
	}
	// doctor fix lines carry the profile too.
	_, out, _ = runCLI(t, w.profDeps(dir, nil), "doctor", "--profile", "alpha")
	if !strings.Contains(out, "run `okt login --profile alpha`") || !strings.Contains(out, "profile alpha") {
		t.Errorf("doctor: %s", out)
	}
}

func TestDefaultProfileKeepsLegacyStorage(t *testing.T) {
	w, dir := profWorld(t)
	if code, out, errOut := runCLI(t, w.profDeps(dir, nil), w.initArgs()...); code != exitOK {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "profile.json")); err != nil {
		t.Fatal(err)
	}
	p := auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
	if _, ok := w.secrets.m[p.SecretKey()]; !ok || strings.Contains(p.SecretKey(), "profile=") || len(w.secrets.m) != 1 {
		t.Errorf("default session must keep the pre-profiles key: %v", w.secrets.m)
	}
	// Hints stay unchanged for the default profile.
	_, _, _ = runCLI(t, w.profDeps(dir, nil), "logout")
	_, out, _ := runCLI(t, w.profDeps(dir, nil), logsArgs()...)
	if strings.Contains(out, "--profile") {
		t.Errorf("default hint mentions --profile: %s", out)
	}
}

func TestProfileEnvAndFlagPrecedence(t *testing.T) {
	w, dir := profWorld(t)
	env := map[string]string{"OKTOOL_PROFILE": "fromenv"}
	if code, out, errOut := runCLI(t, w.profDeps(dir, env), w.initArgs()...); code != exitOK {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if code, out, _ := runCLI(t, w.profDeps(dir, env), append(w.initArgs(), "--profile", "fromflag")...); code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	for _, n := range []string{"fromenv", "fromflag"} {
		if _, err := os.Stat(filepath.Join(dir, "profiles", n+".json")); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	_, out, _ := runCLI(t, w.profDeps(dir, env), "config", "-o", "json", "--profile", "fromflag")
	if !strings.Contains(compact(out), `"profile":"fromflag"`) {
		t.Errorf("flag must win: %s", out)
	}
	_, out, _ = runCLI(t, w.profDeps(dir, env), "config", "-o", "json")
	if !strings.Contains(compact(out), `"profile":"fromenv"`) {
		t.Errorf("env: %s", out)
	}
	_, out, _ = runCLI(t, w.profDeps(dir, nil), "config", "-o", "json")
	if !strings.Contains(out, "MISSING_CONFIG") && !strings.Contains(out, `"profile":"default"`) {
		t.Errorf("no selection means default: %s", out)
	}
}

func TestExplicitProfileWithSSWSEnvIsUsageBeforeAnyCall(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"flag+org", map[string]string{"OKTA_ORG_URL": "https://dev-123.oktapreview.com"}, []string{"--profile", "prod"}},
		{"flag+token", map[string]string{"OKTA_API_TOKEN": fakeToken}, []string{"--profile", "prod"}},
		{"envprofile+both", map[string]string{"OKTA_ORG_URL": "https://dev-123.oktapreview.com", "OKTA_API_TOKEN": fakeToken, "OKTOOL_PROFILE": "prod"}, nil},
	}
	for _, c := range cases {
		for _, cmd := range [][]string{{"user", "get", "alice"}, {"config"}, {"doctor"}} {
			r := &fakeReader{}
			d := depsWith(func(k string) string { return c.env[k] }, r)
			d.lookupEnv = func(k string) (string, bool) { v, ok := c.env[k]; return v, ok }
			code, out, _ := runCLI(t, d, append(append(append([]string{}, cmd...), "-o", "json"), c.args...)...)
			var env struct {
				Error struct{ Code, Message string }
			}
			_ = json.Unmarshal([]byte(out), &env)
			if code != exitError || env.Error.Code != codeUsage || !strings.Contains(env.Error.Message, "cannot be combined with OKTA_ORG_URL/OKTA_API_TOKEN") {
				t.Errorf("%s %v: %d %s", c.name, cmd, code, out)
			}
		}
	}
}

func TestConfigAll(t *testing.T) {
	w, dir := profWorld(t)
	run := func(args ...string) (int, string) {
		code, out, _ := runCLI(t, w.profDeps(dir, nil), args...)
		return code, out
	}
	code, out := run("config", "--all", "-o", "json")
	if code != exitOK || compact(out) != `{"schema_version":"1","command":"config","ok":true,"result":{"profiles":[]},"error":null}` {
		t.Fatalf("zero: %d %s", code, out)
	}
	_, text := run("config", "--all")
	if !strings.Contains(text, "No saved profiles") {
		t.Errorf("text: %s", text)
	}
	runCLI(t, w.profDeps(dir, nil), w.initArgs()...)
	code, out = run("config", "--all", "-o", "json")
	if !strings.Contains(compact(out), `"profiles":[{"name":"default","org_url":"`+w.srv.URL+`","session":"active"}]`) {
		t.Fatalf("one: %d %s", code, out)
	}
	runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "zeta")...)
	runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "alpha")...)
	runCLI(t, w.profDeps(dir, nil), "logout", "--profile", "zeta")
	if err := os.WriteFile(filepath.Join(dir, "profiles", "broken.json"), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out = run("config", "--all", "-o", "json")
	var env struct {
		Result struct{ Profiles []profileEntry }
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK {
		t.Fatalf("%v %d %s", err, code, out)
	}
	var got []string
	for _, p := range env.Result.Profiles {
		got = append(got, p.Name+"="+p.Session)
	}
	if strings.Join(got, ",") != "default=active,alpha=active,broken=invalid_profile,zeta=missing" {
		t.Errorf("several: %v", got)
	}
	assertNoLeak(t, out)
	// --all with an explicit --profile is a usage error.
	if code, out := run("config", "--all", "--profile", "x", "-o", "json"); code != exitError || errCode(t, out) != codeUsage {
		t.Errorf("%d %s", code, out)
	}
}

func TestConfigShowsProfile(t *testing.T) {
	w, dir := profWorld(t)
	runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "prod")...)
	_, out, _ := runCLI(t, w.profDeps(dir, nil), "config", "--profile", "prod")
	if !strings.HasPrefix(out, "auth_mode=browser_session profile=prod org_url="+w.srv.URL) {
		t.Errorf("text: %s", out)
	}
}

func TestOrgLineInTextOnly(t *testing.T) {
	// SSWS.
	r := groupReader()
	code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "members", adminsID)
	if code != exitOK || !strings.HasPrefix(out, "Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)\n") {
		t.Fatalf("ssws text: %d %q", code, out)
	}
	// JSON, CSV and snapshot stdout carry no Org line.
	_, out, _ = runCLI(t, depsWith(validEnv, r), "group", "members", adminsID, "-o", "json")
	var doc map[string]any
	if json.Unmarshal([]byte(out), &doc) != nil || strings.Contains(out, "Org:") {
		t.Errorf("json: %q", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "group", "members", adminsID, "-o", "csv")
	if !strings.HasPrefix(out, "group_id,member_id,login,status\n") || strings.Contains(out, "Org:") {
		t.Errorf("csv: %q", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "group", "members", adminsID, "--snapshot")
	if strings.Contains(out, "Org:") || json.Unmarshal([]byte(out), &doc) != nil {
		t.Errorf("snapshot: %q", out)
	}
	// Local commands print no Org line.
	_, out, _ = runCLI(t, depsWith(validEnv, r), "describe")
	if strings.Contains(out, "Org:") {
		t.Errorf("describe: %q", out)
	}

	// Browser profiles: default and named.
	w, dir := profWorld(t)
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = time.Now })
	runCLI(t, w.profDeps(dir, nil), w.initArgs()...)
	runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "prod")...)
	text := []string{"logs", "failures", "--user", "alice@example.com"}
	_, out, _ = runCLI(t, w.profDeps(dir, nil), text...)
	if !strings.HasPrefix(out, "Org: "+w.srv.URL+" (profile default)\n") {
		t.Errorf("default: %q", out)
	}
	_, out, _ = runCLI(t, w.profDeps(dir, nil), append(text, "--profile", "prod")...)
	if !strings.HasPrefix(out, "Org: "+w.srv.URL+" (profile prod)\n") {
		t.Errorf("named: %q", out)
	}
	_, out, _ = runCLI(t, w.profDeps(dir, nil), append(text, "-o", "json")...)
	if !strings.HasPrefix(out, "{") {
		t.Errorf("browser json: %q", out)
	}
}

func TestDoctorRecoveryNamesTheRightFile(t *testing.T) {
	w, dir := profWorld(t)
	runCLI(t, w.profDeps(dir, nil), w.initArgs()...) // healthy default
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles", "prod.json"), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	fix := func(args ...string) string {
		_, out, _ := runCLI(t, w.profDeps(dir, nil), append([]string{"doctor", "-o", "json"}, args...)...)
		var env struct {
			Result struct{ Checks []doctorCheck }
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil || len(env.Result.Checks) == 0 {
			t.Fatalf("%v %s", err, out)
		}
		return env.Result.Checks[0].Fix
	}
	got := fix("--profile", "prod")
	if !strings.Contains(got, "profiles/prod.json") || strings.Contains(got, "the profile.json file") ||
		!strings.Contains(got, "`okt init --profile prod`") {
		t.Errorf("named: %s", got)
	}
	os.WriteFile(filepath.Join(dir, "profile.json"), []byte("{garbage"), 0o600)
	want := "delete the profile.json file in the oktool folder of your user config directory (it holds no secret), then run `okt init`; see \"Recovery\" in docs/browser-login.md"
	if got := fix(); got != want {
		t.Errorf("default changed: %s", got)
	}
}

func TestMissingNamedProfileMessage(t *testing.T) {
	w, dir := profWorld(t)
	msg := func(args ...string) (code, message, hint string) {
		_, out, _ := runCLI(t, w.profDeps(dir, nil), append(logsArgs(), args...)...)
		var env struct {
			Error struct{ Code, Message, Hint string }
		}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		return env.Error.Code, env.Error.Message, env.Error.Hint
	}
	c, m, h := msg("--profile", "prod")
	if c != codeMissingConfig || m != "no saved profile prod; run `okt init --profile prod`" ||
		strings.Contains(m+h, "OKTA_") || !strings.Contains(h, "okt config --all") {
		t.Errorf("named: %s | %s | %s", c, m, h)
	}
	c, m, _ = msg()
	if c != codeMissingConfig || !strings.Contains(m, "OKTA_ORG_URL, OKTA_API_TOKEN (or sign in once with `okt init`)") {
		t.Errorf("default: %s | %s", c, m)
	}
}
