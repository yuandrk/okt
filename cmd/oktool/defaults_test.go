package main

import (
	"github.com/yuandrk/okt/internal/auth"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

// defaultsDeps returns SSWS deps whose config dir is a temp dir holding
// config.yaml with content (no file when content is empty).
func defaultsDeps(t *testing.T, content string, r okta.Reader) (deps, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "oktool")
	if content != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := depsWith(validEnv, r)
	d.configDir = dir
	return d, dir
}

func logsFail(args ...string) []string {
	return append([]string{"logs", "failures", "--user", "alice@example.com"}, args...)
}

func TestDefaultsOutputApplied(t *testing.T) {
	withFixedClock(t)
	d, _ := defaultsDeps(t, "output: json\n", &fakeReader{})
	code, out, _ := runCLI(t, d, logsFail()...)
	if code != exitOK || !strings.HasPrefix(out, "{") {
		t.Fatalf("file json: %d %q", code, out)
	}
	// An explicit flag wins.
	code, out, _ = runCLI(t, d, logsFail("-o", "text")...)
	if code != exitOK || strings.HasPrefix(out, "{") {
		t.Fatalf("flag text: %d %q", code, out)
	}
	// No file: text.
	d, _ = defaultsDeps(t, "", &fakeReader{})
	if _, out, _ = runCLI(t, d, logsFail()...); strings.HasPrefix(out, "{") {
		t.Fatalf("no file: %q", out)
	}
}

func TestDefaultsSinceAppliedAndFlagWins(t *testing.T) {
	withFixedClock(t)
	window := func(r *fakeReader) time.Duration { return r.logQuery.Until.Sub(r.logQuery.Since) }
	for name, args := range map[string][]string{"logs failures": logsFail("-o", "json"), "user timeline": {"user", "timeline", "alice@example.com", "-o", "json"}} {
		r := timelineWorld()
		d, _ := defaultsDeps(t, "since: 3d\n", r)
		if code, out, _ := runCLI(t, d, args...); code != exitOK || window(r) != 72*time.Hour {
			t.Fatalf("%s file: %d %s %v", name, code, out, r.logQuery)
		}
		r = timelineWorld()
		d, _ = defaultsDeps(t, "since: 3d\n", r)
		if code, _, _ := runCLI(t, d, append(args, "--since", "2h")...); code != exitOK || window(r) != 2*time.Hour {
			t.Fatalf("%s flag: %v", name, r.logQuery)
		}
		r = timelineWorld()
		d, _ = defaultsDeps(t, "", r)
		if code, _, _ := runCLI(t, d, args...); code != exitOK || window(r) != 24*time.Hour {
			t.Fatalf("%s builtin: %v", name, r.logQuery)
		}
	}
	// --help still shows the built-in default.
	d, _ := defaultsDeps(t, "since: 3d\n", &fakeReader{})
	_, out, _ := runCLI(t, d, "logs", "failures", "--help")
	if !strings.Contains(out, `(default "24h")`) {
		t.Errorf("help: %s", out)
	}
}

func TestDefaultsSinceRespectsCommandMax(t *testing.T) {
	d, _ := defaultsDeps(t, "since: 8d\n", &fakeReader{})
	code, out, _ := runCLI(t, d, logsFail("-o", "json")...)
	if code != exitError || errCode(t, out) != codeInvalidConfig || strings.Contains(out, "8d") {
		t.Fatalf("%d %s", code, out)
	}
	// Commands without --since ignore the key.
	d, _ = defaultsDeps(t, "since: 7d\n", &fakeReader{})
	if code, out, _ := runCLI(t, d, "config", "-o", "json"); code != exitOK {
		t.Fatalf("config: %d %s", code, out)
	}
}

func TestDefaultsStrictErrorsNeverEchoValues(t *testing.T) {
	cases := []struct{ name, body, key, secret string }{
		{"unknown key", "colour: SECRETVAL\n", "unknown key", "SECRETVAL"},
		{"csv output", "output: csv\n", "output", "SECRETVAL"},
		{"bad output", "output: SECRETVAL\n", "output", "SECRETVAL"},
		{"bad since", "since: SECRETVAL\n", "since", "SECRETVAL"},
		{"bad profile", "profile: SECRET VAL\n", "profile", "SECRET"},
		{"wrong type", "since: 7\n", "since", "7"},
		{"list", "output: [SECRETVAL]\n", "output", "SECRETVAL"},
		{"dup", "output: json\noutput: text\n", "duplicate", "text"},
		{"not yaml", "output: [SECRETVAL\n", "YAML", "SECRETVAL"},
		{"two docs", "output: json\n---\noutput: text\n", "single", "text"},
		{"scalar root", "SECRETVAL\n", "mapping", "SECRETVAL"},
	}
	for _, c := range cases {
		d, _ := defaultsDeps(t, c.body, &fakeReader{})
		code, out, errOut := runCLI(t, d, logsFail("-o", "json")...)
		if code != exitError || errCode(t, out) != codeInvalidConfig || !strings.Contains(out, "config.yaml") || !strings.Contains(out, c.key) ||
			strings.Contains(out+errOut, c.secret) {
			t.Errorf("%s: %d %s %s", c.name, code, out, errOut)
		}
	}
}

func TestDefaultsFileSafety(t *testing.T) {
	d, dir := defaultsDeps(t, "output: json\n", &fakeReader{})
	// Oversize.
	big := "# " + strings.Repeat("x", 9<<10) + "\noutput: json\n"
	_ = os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(big), 0o600)
	if code, out, _ := runCLI(t, d, logsFail("-o", "json")...); code != exitError || errCode(t, out) != codeInvalidConfig {
		t.Errorf("oversize: %d %s", code, out)
	}
	// Symlink.
	target := filepath.Join(t.TempDir(), "real.yaml")
	_ = os.WriteFile(target, []byte("output: json\n"), 0o600)
	_ = os.Remove(filepath.Join(dir, "config.yaml"))
	if err := os.Symlink(target, filepath.Join(dir, "config.yaml")); err != nil {
		t.Skip(err)
	}
	code, out, _ := runCLI(t, d, logsFail("-o", "json")...)
	if code != exitError || errCode(t, out) != codeInvalidConfig || strings.Contains(out, target) {
		t.Errorf("symlink: %d %s", code, out)
	}
	// Empty and comment-only files are fine.
	_ = os.Remove(filepath.Join(dir, "config.yaml"))
	_ = os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("# nothing\n"), 0o600)
	withFixedClock(t)
	if code, out, _ := runCLI(t, d, logsFail("-o", "json")...); code != exitOK {
		t.Errorf("comment only: %d %s", code, out)
	}
}

func TestDefaultsProfile(t *testing.T) {
	w, dir := profWorld(t)
	// Sign in to "prod"; the default profile stays empty.
	if code, out, e := runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "prod")...); code != exitOK {
		t.Fatalf("init: %d %s %s", code, out, e)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("profile: prod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ := runCLI(t, w.profDeps(dir, nil), "config", "-o", "json")
	if !strings.Contains(compact(out), `"profile":"prod"`) {
		t.Errorf("file profile: %s", out)
	}
	// OKTOOL_PROFILE beats the file; a missing profile there proves it.
	code, out, _ := runCLI(t, w.profDeps(dir, map[string]string{"OKTOOL_PROFILE": "other"}), "config", "-o", "json")
	if code != exitError || strings.Contains(compact(out), `"profile":"prod"`) {
		t.Errorf("env over file: %d %s", code, out)
	}
	// The flag beats both.
	code, out, _ = runCLI(t, w.profDeps(dir, map[string]string{"OKTOOL_PROFILE": "other"}), "config", "--profile", "prod", "-o", "json")
	if code != exitOK || !strings.Contains(compact(out), `"profile":"prod"`) {
		t.Errorf("flag: %d %s", code, out)
	}
}

func TestDefaultsProfileDoesNotConflictWithSSWSEnv(t *testing.T) {
	r := &fakeReader{}
	d, _ := defaultsDeps(t, "profile: prod\n", r)
	for _, args := range [][]string{logsFail("-o", "json"), {"config", "-o", "json"}} {
		withFixedClock(t)
		code, out, _ := runCLI(t, d, args...)
		if code != exitOK || strings.Contains(out, codeUsage) || !strings.Contains(out, "ssws_env") && args[0] == "config" {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}

func TestDescribeIgnoresDefaultsFile(t *testing.T) {
	dNo, _ := defaultsDeps(t, "", nil)
	dYes, _ := defaultsDeps(t, "output: json\nsince: 3d\nprofile: prod\n", nil)
	dBad, _ := defaultsDeps(t, "garbage: [\n", nil)
	_, base, _ := runCLI(t, dNo, "describe", "-o", "json")
	for name, d := range map[string]deps{"valid": dYes, "broken": dBad} {
		code, out, _ := runCLI(t, d, "describe", "-o", "json")
		if code != exitOK || out != base {
			t.Errorf("%s: describe differs (code %d)", name, code)
		}
	}
	// Text describe is not switched to JSON by a defaults file either.
	_, text, _ := runCLI(t, dYes, "describe")
	if strings.HasPrefix(text, "{") {
		t.Error("describe text switched to json")
	}
}

func TestConfigShowsDefaults(t *testing.T) {
	d, dir := defaultsDeps(t, "output: json\nsince: 3d\n", &fakeReader{})
	code, out, _ := runCLI(t, d, "config")
	if code != exitOK || !strings.HasPrefix(out, "{") {
		t.Fatalf("%d %s", code, out)
	}
	c := compact(out)
	for _, want := range []string{`"defaults_file":"` + filepath.Join(dir, "config.yaml") + `"`, `"defaults":{"output":"json","since":"3d","profile":"default"}`} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %s in %s", want, c)
		}
	}
	// Text form.
	_, out, _ = runCLI(t, d, "config", "-o", "text")
	if !strings.Contains(out, "defaults_file="+filepath.Join(dir, "config.yaml")+" (present) output=json since=3d profile=default") {
		t.Errorf("text: %s", out)
	}
	// Broken file: config reports it (exit 2, INVALID_CONFIG, path named).
	d, dir = defaultsDeps(t, "output: csv\n", &fakeReader{})
	code, out, _ = runCLI(t, d, "config", "-o", "json")
	if code != exitError || errCode(t, out) != codeInvalidConfig || !strings.Contains(out, "output") || !strings.Contains(out, dir) {
		t.Errorf("broken: %d %s", code, out)
	}
}

func TestDoctorDefaultsCheck(t *testing.T) {
	find := func(d deps) (int, *doctorCheck, string) {
		code, res, raw := runDoctorJSON(t, d)
		for i := range res.Checks {
			if res.Checks[i].Name == "defaults" {
				return code, &res.Checks[i], raw
			}
		}
		return code, nil, raw
	}
	// No file: no check, doctor unchanged.
	d, _ := defaultsDeps(t, "", &probeFake{})
	if _, c, raw := find(d); c != nil {
		t.Errorf("no file must add no check: %s", raw)
	}
	d, _ = defaultsDeps(t, "since: 2d\n", &probeFake{})
	if code, c, raw := find(d); code != exitOK || c == nil || c.Status != checkOK {
		t.Errorf("valid: %d %s", code, raw)
	}
	d, _ = defaultsDeps(t, "since: SECRETVAL\n", &probeFake{})
	code, c, raw := find(d)
	if code != exitProblem || c == nil || c.Status != checkFail || !strings.Contains(c.Detail, "since") || strings.Contains(raw, "SECRETVAL") {
		t.Errorf("broken: %d %s", code, raw)
	}
}

func TestFileProfileNeverAppliesToLocalStateCommands(t *testing.T) {
	w, dir := profWorld(t)
	if code, out, e := runCLI(t, w.profDeps(dir, nil), append(w.initArgs(), "--profile", "prod")...); code != exitOK {
		t.Fatalf("init prod: %d %s %s", code, out, e)
	}
	prod := auth.ProfilePath(dir, "prod")
	before, err := os.ReadFile(prod)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("profile: prod\noutput: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Bare init writes the default profile (and stays text despite output: json).
	if code, out, e := runCLI(t, w.profDeps(dir, nil), w.initArgs()...); code != exitOK || strings.HasPrefix(out, "{") {
		t.Fatalf("init: %d %s %s", code, out, e)
	}
	if _, err := os.Stat(auth.ProfilePath(dir, "")); err != nil {
		t.Errorf("default profile not written: %v", err)
	}
	if after, _ := os.ReadFile(prod); string(after) != string(before) {
		t.Error("prod profile changed")
	}
	// Bare logout removes the default session only.
	n := len(w.secrets.m)
	if code, out, _ := runCLI(t, w.profDeps(dir, nil), "logout"); code != exitOK {
		t.Fatalf("logout: %d %s", code, out)
	}
	if len(w.secrets.m) != n-1 {
		t.Fatalf("sessions %d -> %d", n, len(w.secrets.m))
	}
	for k := range w.secrets.m {
		if !strings.HasSuffix(k, "|profile=prod") {
			t.Errorf("wrong survivor %s", k)
		}
	}
}

func TestFileProfileWithoutSignInSaysSo(t *testing.T) {
	w, dir := profWorld(t)
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("profile: prod\n"), 0o600)
	for _, args := range [][]string{logsArgs(), {"config", "-o", "json"}} {
		code, out, _ := runCLI(t, w.profDeps(dir, nil), args...)
		if code != exitError || errCode(t, out) != codeMissingConfig ||
			!strings.Contains(out, "profile prod (from config.yaml) has no saved sign-in; run `okt init --profile prod`") ||
			strings.Contains(out, "OKTA_") {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}

func TestHelpAndCompletionIgnoreBrokenDefaults(t *testing.T) {
	d, _ := defaultsDeps(t, "garbage: [\n", &fakeReader{})
	for _, args := range [][]string{{"help", "logs"}, {"completion", "bash"}} {
		if code, out, e := runCLI(t, d, args...); code != exitOK {
			t.Errorf("%v: %d %s %s", args, code, out, e)
		}
	}
}
