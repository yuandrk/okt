package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fakeGH struct {
	calls  atomic.Int32
	argv   []string
	env    []string
	hasDL  bool
	dlLeft time.Duration
	out    string
	trunc  bool
	err    error
	block  bool
}

func (f *fakeGH) exec(ctx context.Context, argv []string, env []string) ([]byte, bool, error) {
	f.calls.Add(1)
	f.argv, f.env = argv, env
	if dl, ok := ctx.Deadline(); ok {
		f.hasDL, f.dlLeft = true, time.Until(dl)
	}
	if f.block {
		<-ctx.Done()
		return nil, false, ctx.Err()
	}
	return []byte(f.out), f.trunc, f.err
}

func updateDeps(f *fakeGH, environ ...string) deps {
	d := depsWith(emptyEnv, nil)
	d.updateExec = f.exec
	d.environ = func() []string { return environ }
	return d
}

func withVersion(t *testing.T, v string) {
	t.Helper()
	old := version
	version = v
	t.Cleanup(func() { version = old })
}

func TestUpdateCommandAndEnv(t *testing.T) {
	withVersion(t, "v0.2.0")
	f := &fakeGH{out: "v0.3.0\n"}
	d := updateDeps(f,
		"HOME=/home/x", "PATH=/usr/bin", "GH_TOKEN=gh-synthetic", "HTTPS_PROXY=http://p:1", "SSL_CERT_FILE=/c.pem",
		"OKTA_API_TOKEN=okta-synthetic", "OKTA_ORG_URL=https://x.okta.com", "GH_HOST=evil.example", "GH_REPO=a/b", "GH_DEBUG=api", "AWS_SECRET_ACCESS_KEY=aws-synthetic", "malformed")
	code, stdout, stderr := runCLI(t, d, "update", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	want := []string{"gh", "api", "--hostname", "github.com", "repos/yuandrk/okt/releases/latest", "--jq", ".tag_name"}
	if !slices.Equal(f.argv, want) {
		t.Errorf("argv = %v", f.argv)
	}
	if !f.hasDL || f.dlLeft > 10*time.Second || f.dlLeft < 5*time.Second {
		t.Errorf("deadline: %v %v", f.hasDL, f.dlLeft)
	}
	joined := strings.Join(f.env, "\n")
	for _, bad := range []string{"OKTA_", "synthetic-", "okta-synthetic", "aws-synthetic", "GH_HOST", "GH_REPO", "GH_DEBUG", "malformed"} {
		if strings.Contains(joined, bad) {
			t.Errorf("env leaks %q: %v", bad, f.env)
		}
	}
	for _, good := range []string{"HOME=/home/x", "PATH=/usr/bin", "GH_TOKEN=gh-synthetic", "HTTPS_PROXY=http://p:1", "SSL_CERT_FILE=/c.pem", "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1"} {
		if !slices.Contains(f.env, good) {
			t.Errorf("env lacks %q: %v", good, f.env)
		}
	}
	env := decodeEnvelope(t, stdout)
	raw, _ := json.Marshal(env.Result)
	if string(raw) != `{"current_version":"v0.2.0","latest_version":"v0.3.0","update_available":true}` {
		t.Errorf("result = %s", raw)
	}
}

func TestUpdateVersions(t *testing.T) {
	cases := []struct {
		current, latest string
		avail           string // "true", "false", "null"
	}{
		{"v0.2.0", "v0.3.0", "true"},
		{"v1.9.0", "v1.10.0", "true"},
		{"v99999999999.0.0", "v100000000000.0.0", "true"},
		{"v1.10.0", "v1.9.0", "false"}, // no downgrade
		{"v1.2.3", "v1.2.3", "false"},
		{"v1.2.3", "v2.0.0", "true"},
		{"v2.0.0", "v1.99.99", "false"},
		{"dev", "v1.0.0", "null"},
		{"", "v1.0.0", "null"},
		{"v1.2.3-rc.1", "v1.2.3", "null"},
		{"v01.2.3", "v1.2.3", "null"},
		{"1.2.3", "v1.2.4", "null"},
		{"v1.2.3+meta", "v1.2.4", "null"},
	}
	for _, c := range cases {
		t.Run(c.current+"->"+c.latest, func(t *testing.T) {
			withVersion(t, c.current)
			code, stdout, _ := runCLI(t, updateDeps(&fakeGH{out: c.latest + "\n"}), "update", "-o", "json")
			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stdout)
			}
			raw, _ := json.Marshal(decodeEnvelope(t, stdout).Result)
			var r map[string]any
			_ = json.Unmarshal(raw, &r)
			got, _ := json.Marshal(r["update_available"])
			if string(got) != c.avail {
				t.Errorf("update_available = %s, want %s (%s)", got, c.avail, raw)
			}
			if r["latest_version"] != c.latest {
				t.Errorf("latest = %v", r["latest_version"])
			}
		})
	}
}

func TestUpdateText(t *testing.T) {
	for _, c := range []struct{ cur, latest, want string }{
		{"v1.0.0", "v1.1.0", "newer release is available"},
		{"v1.1.0", "v1.1.0", "up to date"},
		{"dev", "v1.1.0", "Cannot compare"},
	} {
		withVersion(t, c.cur)
		code, stdout, stderr := runCLI(t, updateDeps(&fakeGH{out: c.latest}), "update", "--plain")
		if code != exitOK || stderr != "" || !strings.Contains(stdout, c.want) || !strings.Contains(stdout, c.cur) {
			t.Errorf("%s: exit %d %q %q", c.cur, code, stdout, stderr)
		}
	}
}

func TestUpdateUnsafeCurrentVersionNotEchoed(t *testing.T) {
	withVersion(t, "evil\x1b[31m\nrm -rf")
	_, stdout, _ := runCLI(t, updateDeps(&fakeGH{out: "v1.0.0"}), "update", "-o", "json")
	if strings.Contains(stdout, "evil") || !strings.Contains(stdout, `"current_version": "unknown"`) {
		t.Errorf("stdout = %s", stdout)
	}
}

func TestUpdateRejectsBadAnswers(t *testing.T) {
	withVersion(t, "v1.0.0")
	secret := "SYNTHETIC-SECRET-xyz"
	bad := []string{"", "\n", "v1.2", "1.2.3", "v1.2.3-rc.1", "v01.2.3", "v1.02.3", "v1.2.3+b", " v1.2.3", "v1.2.3 ", "v1.2.3\nv1.2.4", "v1.2.3\n\n", "v1.2.x", "V1.2.3",
		"v" + strings.Repeat("9", updateMaxOutput) + ".0.0", secret, `{"message":"` + secret + `"}`, "v1.2.3\x00"}
	for _, out := range bad {
		code, stdout, stderr := runCLI(t, updateDeps(&fakeGH{out: out}), "update", "-o", "json")
		if code != exitError || !strings.Contains(stdout, `"UPDATE_CHECK_FAILED"`) || strings.Contains(stdout+stderr, secret) {
			t.Errorf("%q: exit %d %s %s", out, code, stdout, stderr)
		}
	}
	code, stdout, _ := runCLI(t, updateDeps(&fakeGH{out: "v1.2.3", trunc: true}), "update", "-o", "json")
	if code != exitError || !strings.Contains(stdout, "UPDATE_CHECK_FAILED") {
		t.Errorf("truncated: %d %s", code, stdout)
	}
}

func TestUpdateFailuresAreRedacted(t *testing.T) {
	secret := "ghp_SYNTHETICTOKEN /home/synthetic/.config/gh"
	for _, e := range []error{errors.New(secret), &os.PathError{Op: "exec", Path: "gh", Err: os.ErrNotExist}, context.DeadlineExceeded} {
		for _, format := range []string{"json", "text"} {
			code, stdout, stderr := runCLI(t, updateDeps(&fakeGH{err: e}), "update", "-o", format)
			all := stdout + stderr
			if code != exitError || !strings.Contains(all, "UPDATE_CHECK_FAILED") || strings.Contains(all, "ghp_") || strings.Contains(all, "synthetic") || strings.Contains(all, "deadline") || strings.Contains(all, "not exist") {
				t.Errorf("%v/%s: exit %d %q", e, format, code, all)
			}
		}
	}
	// Text mode: error on stderr only.
	_, stdout, stderr := runCLI(t, updateDeps(&fakeGH{err: errors.New("x")}), "update")
	if stdout != "" || !strings.Contains(stderr, "UPDATE_CHECK_FAILED") {
		t.Errorf("text: %q %q", stdout, stderr)
	}
}

func TestUpdateInternalTimeoutIsCheckFailure(t *testing.T) {
	old := updateTimeout
	updateTimeout = 20 * time.Millisecond
	t.Cleanup(func() { updateTimeout = old })
	code, stdout, _ := runCLI(t, updateDeps(&fakeGH{block: true}), "update", "-o", "json")
	if code != exitError || !strings.Contains(stdout, "UPDATE_CHECK_FAILED") {
		t.Errorf("exit %d %s", code, stdout)
	}
}

func TestUpdateCancellation(t *testing.T) {
	f := &fakeGH{block: true}
	ctx, cancel := context.WithCancel(context.Background())
	d := updateDeps(f)
	d.updateExec = func(ctx context.Context, argv, env []string) ([]byte, bool, error) {
		cancel()
		return f.exec(ctx, argv, env)
	}
	var out, errOut strings.Builder
	code := run(ctx, []string{"update", "-o", "json"}, d, &out, &errOut)
	if code != exitError || f.calls.Load() != 1 || !strings.Contains(out.String(), `"CANCELLED"`) {
		t.Errorf("exit %d %s", code, out.String())
	}
	// Already cancelled: gh is never started.
	f2 := &fakeGH{out: "v1.0.0"}
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	out.Reset()
	code = run(ctx2, []string{"update", "-o", "json"}, updateDeps(f2), &out, &errOut)
	if code != exitError || f2.calls.Load() != 0 || !strings.Contains(out.String(), `"CANCELLED"`) {
		t.Errorf("pre-cancelled: exit %d calls %d %s", code, f2.calls.Load(), out.String())
	}
}

func TestUpdateNoInjectedExecNeverRunsAnything(t *testing.T) {
	d := depsWith(emptyEnv, nil) // updateExec is nil
	code, stdout, _ := runCLI(t, d, "update", "-o", "json")
	if code != exitError || !strings.Contains(stdout, "UPDATE_CHECK_FAILED") {
		t.Errorf("exit %d %s", code, stdout)
	}
}

func TestUpdateRejectsArgsAndOtherFormats(t *testing.T) {
	f := &fakeGH{out: "v1.0.0"}
	for _, args := range [][]string{{"update", "extra"}, {"update", "--check"}, {"update", "-o", "csv"}, {"update", "-o", "tree"}, {"update", "-o", "mermaid"}} {
		code, stdout, _ := runCLI(t, updateDeps(f), args...)
		_ = stdout
		if code != exitError || strings.Contains(stdout, `"ok": true`) {
			t.Errorf("%v: %d", args, code)
		}
	}
	if f.calls.Load() != 0 {
		t.Errorf("gh called %d times for invalid invocations", f.calls.Load())
	}
}

func TestOtherCommandsNeverCallUpdate(t *testing.T) {
	f := &fakeGH{out: "v9.9.9"}
	d := updateDeps(f)
	for _, args := range [][]string{{"describe", "-o", "json"}, {"--version"}, {"--help"}, {"config", "-o", "json"}, {"whoami", "-o", "json"}, {"doctor", "-o", "json"}, {"nope"}} {
		runCLI(t, d, args...)
	}
	if f.calls.Load() != 0 {
		t.Errorf("gh called %d times by other commands", f.calls.Load())
	}
	code, stdout, _ := runCLI(t, d, "--version")
	if code != exitOK || !strings.Contains(stdout, version) {
		t.Errorf("--version: %d %q", code, stdout)
	}
}

func TestUpdateIgnoresBrokenOktaSettings(t *testing.T) {
	withVersion(t, "v1.0.0")
	env := map[string]string{"OKTA_ORG_URL": "not a url", "OKTA_API_TOKEN": "", "OKTOOL_PROFILE": "Bad Name!"}
	f := &fakeGH{out: "v1.1.0"}
	d := updateDeps(f)
	d.getenv = func(k string) string { return env[k] }
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	d.newReader = nil // an Okta reader must never be built
	code, stdout, stderr := runCLI(t, d, "update", "--profile", "Also Bad", "-o", "json")
	if code != exitOK || !strings.Contains(stdout, `"update_available": true`) {
		t.Errorf("exit %d %s %s", code, stdout, stderr)
	}
}

func TestUpdateEnvAllowlist(t *testing.T) {
	got := updateEnv([]string{"Path=C:\\x", "okta_api_token=s", "OKTA_ORG_URL=u", "FOO=1", "gh_token=t"})
	if !slices.Contains(got, "Path=C:\\x") || !slices.Contains(got, "gh_token=t") {
		t.Errorf("allowed names are matched case-insensitively: %v", got)
	}
	for _, kv := range got {
		if strings.HasPrefix(strings.ToUpper(kv), "OKTA_") || strings.HasPrefix(kv, "FOO") {
			t.Errorf("leaked %q", kv)
		}
	}
}

func TestUpdateDescribed(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK || !strings.Contains(stdout, `"command": "update"`) || !strings.Contains(stdout, `"UPDATE_CHECK_FAILED"`) {
		t.Errorf("describe lacks update: %d", code)
	}
}

// realUpdateExec against a fake "gh" script (never the real one): exact
// environment, no stdin, stderr discarded, stdout bounded.
func TestRealUpdateExecWithFakeGH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nenv | sort > \"$FAKE_OUT\"\necho \"$@\" >> \"$FAKE_OUT\"\ncat >> \"$FAKE_OUT\"\necho SECRET-STDERR >&2\nif [ -n \"$FAKE_BIG\" ]; then head -c 100000 /dev/zero | tr '\\0' 'v'; else echo v1.2.3; fi\n"
	if err := os.WriteFile(dir+"/gh", []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	outFile := dir + "/seen"
	env := []string{"PATH=" + dir + ":/usr/bin:/bin", "FAKE_OUT=" + outFile}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	got, trunc, err := realUpdateExec(context.Background(), updateGHArgv(), env)
	if err != nil || trunc || string(got) != "v1.2.3\n" {
		t.Fatalf("got %q %v %v", got, trunc, err)
	}
	seen, _ := os.ReadFile(outFile)
	if !strings.Contains(string(seen), "api --hostname github.com repos/yuandrk/okt/releases/latest --jq .tag_name") || strings.Contains(string(seen), "OKTA_") {
		t.Errorf("fake gh saw: %s", seen)
	}
	got, trunc, err = realUpdateExec(context.Background(), updateGHArgv(), append(env, "FAKE_BIG=1"))
	if err != nil || !trunc || len(got) > updateMaxOutput {
		t.Errorf("bounded: len %d trunc %v err %v", len(got), trunc, err)
	}
	if _, _, err := realUpdateExec(context.Background(), []string{"gh-does-not-exist-synthetic"}, env); err == nil {
		t.Error("missing binary must fail")
	}
}
