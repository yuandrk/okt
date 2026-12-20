package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testTag = "v9.9.9"

func installScriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// installFixture builds a release directory with a fake binary and SHA256SUMS.
func installFixture(t *testing.T, sums func(name, hash string) string) (from string) {
	t.Helper()
	return installFixtureBody(t, "#!/bin/sh\necho \"okt version "+testTag+"\"\n", sums)
}

func installFixtureBody(t *testing.T, script string, sums func(name, hash string) string) (from string) {
	t.Helper()
	from = t.TempDir()
	name := fmt.Sprintf("okt_%s_%s_%s", testTag, runtime.GOOS, runtime.GOARCH)
	body := []byte(script)
	if err := os.WriteFile(filepath.Join(from, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(body))
	if err := os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(sums(name, hash)), 0o644); err != nil {
		t.Fatal(err)
	}
	return from
}

func goodSums(name, hash string) string { return hash + "  " + name + "\n" }

func runInstall(t *testing.T, from, version, installDir string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.Command(sh, installScriptPath(t))
	cmd.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"SHELL=/bin/zsh",
		"OKT_INSTALL_FROM=" + from,
		"OKT_INSTALL_DIR=" + installDir,
	}
	if version != "" {
		cmd.Env = append(cmd.Env, "OKT_VERSION="+version)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallScriptSyntax(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	if out, err := exec.Command(sh, "-n", installScriptPath(t)).CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s", err, out)
	}
}

func TestInstallScriptInstalls(t *testing.T) {
	from := installFixture(t, goodSums)
	dir := filepath.Join(t.TempDir(), "bin")
	out, err := runInstall(t, from, testTag, dir)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	st, err := os.Stat(filepath.Join(dir, "okt"))
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("okt not installed 0755: %v %v", st, err)
	}
	for _, want := range []string{"okt version " + testTag, "okt init", "okt doctor", "No telemetry", "Installed okt " + testTag, "~/.zshrc"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Errorf("non-TTY output has ESC sequences: %q", out)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("install dir has leftovers: %v", ents)
	}
}

func TestInstallScriptNoPathHintWhenOnPath(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	from := installFixture(t, goodSums)
	dir := t.TempDir()
	cmd := exec.Command(sh, installScriptPath(t))
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + t.TempDir(), "OKT_INSTALL_FROM=" + from, "OKT_INSTALL_DIR=" + dir, "OKT_VERSION=" + testTag}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(string(out), "not on your PATH") {
		t.Errorf("unexpected PATH hint:\n%s", out)
	}
}

func TestInstallScriptRefuses(t *testing.T) {
	cases := []struct {
		name    string
		sums    func(name, hash string) string
		version string
		want    string
	}{
		{"mismatch", func(n, h string) string { return strings.Repeat("0", 64) + "  " + n + "\n" }, testTag, "checksum mismatch"},
		{"missing entry", func(n, h string) string { return h + "  other_file\n" }, testTag, "exactly once"},
		{"duplicate entry", func(n, h string) string { return h + "  " + n + "\n" + h + "  " + n + "\n" }, testTag, "exactly once"},
		{"short hash", func(n, h string) string { return h[:10] + "  " + n + "\n" }, testTag, "malformed hash"},
		{"uppercase hash", func(n, h string) string { return strings.ToUpper(h) + "  " + n + "\n" }, testTag, "malformed hash"},
		{"binary mode star", func(n, h string) string { return h + " *" + n + "\n" }, testTag, "exactly once"},
		{"extra fields", func(n, h string) string { return h + "  " + n + "  extra\n" }, testTag, "exactly once"},
		{"invalid version", goodSums, "v1.2", "invalid OKT_VERSION"},
		{"invalid version injection", goodSums, "v1.2.3; touch x", "invalid OKT_VERSION"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			from := installFixture(t, c.sums)
			dir := filepath.Join(t.TempDir(), "bin")
			out, err := runInstall(t, from, c.version, dir)
			if err == nil {
				t.Fatalf("expected failure:\n%s", out)
			}
			if !strings.Contains(out, c.want) {
				t.Errorf("output missing %q:\n%s", c.want, out)
			}
			if _, statErr := os.Stat(dir); statErr == nil {
				ents, _ := os.ReadDir(dir)
				if len(ents) != 0 {
					t.Errorf("something installed: %v", ents)
				}
			}
		})
	}
}

func TestInstallScriptLocalNeedsVersion(t *testing.T) {
	from := installFixture(t, goodSums)
	out, err := runInstall(t, from, "", filepath.Join(t.TempDir(), "bin"))
	if err == nil || !strings.Contains(out, "requires OKT_VERSION") {
		t.Fatalf("expected 'requires OKT_VERSION' failure: %v\n%s", err, out)
	}
}

// ---- stubbed-network tests ---------------------------------------------------

// toolbox is a PATH directory holding only symlinks to the tools install.sh needs
// plus stub scripts, so tests never reach a real curl, wget or gh.
type toolbox struct {
	dir string
	log string
}

var baseTools = []string{"uname", "grep", "mktemp", "rm", "cp", "mv", "chmod", "mkdir", "awk", "sed", "head", "basename", "cat", "dirname"}

// newToolbox builds the PATH dir. hash is "sha256sum", "shasum" or "any".
func newToolbox(t *testing.T, hash string) *toolbox {
	t.Helper()
	b := &toolbox{dir: t.TempDir(), log: filepath.Join(t.TempDir(), "calls.log")}
	for _, name := range baseTools {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("host lacks %s", name)
		}
		if err := os.Symlink(p, filepath.Join(b.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	realSum, _ := exec.LookPath("sha256sum")
	realShasum, _ := exec.LookPath("shasum")
	link := func(name, p string) {
		if err := os.Symlink(p, filepath.Join(b.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	switch hash {
	case "sha256sum":
		switch {
		case realSum != "":
			link("sha256sum", realSum)
		case realShasum != "":
			b.stub("sha256sum", "exec "+realShasum+" -a 256 \"$@\"\n")
		default:
			t.Skip("host has neither sha256sum nor shasum")
		}
	case "shasum":
		switch {
		case realShasum != "":
			link("shasum", realShasum)
		case realSum != "":
			b.stub("shasum", "shift 2\nexec "+realSum+" \"$@\"\n")
		default:
			t.Skip("host has neither sha256sum nor shasum")
		}
	default:
		switch {
		case realSum != "":
			link("sha256sum", realSum)
		case realShasum != "":
			link("shasum", realShasum)
		default:
			t.Skip("host has neither sha256sum nor shasum")
		}
	}
	return b
}

func (b *toolbox) stub(name, body string) {
	p := filepath.Join(b.dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		panic(err)
	}
}

func (b *toolbox) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(b.log)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func (b *toolbox) env(t *testing.T, extra ...string) []string {
	t.Helper()
	return append([]string{
		"PATH=" + b.dir,
		"HOME=" + t.TempDir(),
		"TMPDIR=" + t.TempDir(),
		"SHELL=/bin/zsh",
		"STUB_LOG=" + b.log,
	}, extra...)
}

const ghStub = `cat >/dev/null
echo "gh GH_HOST=${GH_HOST:-} $*" >> "$STUB_LOG"
case "$1 $2" in
"auth status") [ -z "${STUB_GH_AUTH_FAIL:-}" ]; exit $? ;;
"release view") echo "${STUB_LATEST:-v9.9.9}"; exit 0 ;;
"release download")
	shift 3
	pats=""; d=""
	while [ $# -gt 0 ]; do
		case "$1" in
		-p) pats="$pats $2"; shift ;;
		-D) d="$2"; shift ;;
		esac
		shift
	done
	for p in $pats; do
		[ -n "${STUB_GH_NOSUMS:-}" ] && [ "$p" = SHA256SUMS ] && continue
		cp "$STUB_RELEASE_DIR/$p" "$d/$p" || exit 1
	done
	exit 0 ;;
esac
exit 1
`

const curlStub = `cat >/dev/null
echo "curl $*" >> "$STUB_LOG"
out=""; w=""; url=""
while [ $# -gt 0 ]; do
	case "$1" in
	-o) out="$2"; shift ;;
	-w) w="$2"; shift ;;
	-*) ;;
	*) url="$1" ;;
	esac
	shift
done
[ -z "${STUB_CURL_RC:-}" ] || exit "$STUB_CURL_RC"
status=200
case "$url" in
*/releases/latest)
	status="${STUB_API_STATUS:-200}"
	if [ -n "${STUB_RAW_META:-}" ]; then printf '%s\n' "$STUB_RAW_META" > "$out"
	else echo "{\"tag_name\": \"${STUB_LATEST:-v9.9.9}\"}" > "$out"; fi ;;
*/releases/download/*)
	status="${STUB_DL_STATUS:-200}"
	[ "$status" != 200 ] || cp "$STUB_RELEASE_DIR/${url##*/}" "$out" || status=404 ;;
esac
[ -z "$w" ] || printf '%s' "$status"
exit 0
`

const wgetStub = `cat >/dev/null
echo "wget $*" >> "$STUB_LOG"
if [ "$1" = --help ]; then
	[ -n "${STUB_WGET_NOFLAG:-}" ] || echo "      --https-only             only follow secure HTTPS links"
	exit "${STUB_WGET_HELP_RC:-0}"
fi
out=""; url=""
while [ $# -gt 0 ]; do
	case "$1" in
	-O) out="$2"; shift ;;
	-*) ;;
	*) url="$1" ;;
	esac
	shift
done
case "$url" in
https://redirect.test/*) ;;
*)
	if [ -n "${STUB_REDIRECT_TO:-}" ]; then
		echo "  HTTP/1.1 302 Found" >&2
		echo "  Location: ${STUB_REDIRECT_TO}/${url##*/}" >&2
		exit 8
	fi ;;
esac
case "$url" in
*/releases/latest)
	echo "{\"tag_name\": \"${STUB_LATEST:-v9.9.9}\"}" > "$out"
	echo "  HTTP/1.1 200 OK" >&2; exit 0 ;;
esac
if cp "$STUB_RELEASE_DIR/${url##*/}" "$out" 2>/dev/null; then
	echo "  HTTP/1.1 200 OK" >&2; exit 0
fi
echo "  HTTP/1.1 404 Not Found" >&2
exit 8
`

func runIn(t *testing.T, args []string, stdin io.Reader, env []string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.Command(sh, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallScriptPipedFromStdinWithGH(t *testing.T) {
	body := "#!/bin/sh\ncat >/dev/null\necho \"okt version " + testTag + "\"\n"
	from := installFixtureBody(t, body, goodSums)
	b := newToolbox(t, "any")
	b.stub("gh", ghStub)
	dir := filepath.Join(t.TempDir(), "bin")
	script, err := os.ReadFile(installScriptPath(t))
	if err != nil {
		t.Fatal(err)
	}
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from)
	out, err := runIn(t, nil, strings.NewReader(string(script)), env)
	if err != nil {
		t.Fatalf("piped install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Installed okt "+testTag) {
		t.Errorf("unexpected output:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "okt")); err != nil {
		t.Errorf("okt missing: %v", err)
	}
}

func TestInstallScriptTruncatedPrefixesRunNothing(t *testing.T) {
	script, err := os.ReadFile(installScriptPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(script), "\nmain \"$@\"\n") {
		t.Fatal("install.sh must end with the line: main \"$@\"")
	}
	from := installFixture(t, goodSums)
	dir := filepath.Join(t.TempDir(), "bin")
	lines := strings.SplitAfter(string(script), "\n")
	lines = lines[:len(lines)-1] // drop the empty tail after the final newline
	for n := 0; n < len(lines); n++ {
		prefix := strings.Join(lines[:n], "")
		env := []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir(),
			"OKT_INSTALL_FROM=" + from, "OKT_INSTALL_DIR=" + dir, "OKT_VERSION=" + testTag}
		runIn(t, nil, strings.NewReader(prefix), env)
		if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
			t.Fatalf("prefix of %d/%d lines installed okt", n, len(lines))
		}
	}
}

func TestInstallScriptGHPinsHost(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("gh", ghStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from, "GH_HOST=evil.example")
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	asset := fmt.Sprintf("okt_%s_%s_%s", testTag, runtime.GOOS, runtime.GOARCH)
	calls := b.calls(t)
	var sawAuth, sawView, sawDownload bool
	for _, c := range calls {
		if !strings.Contains(c, "GH_HOST=github.com ") {
			t.Errorf("gh call not pinned to github.com: %q", c)
		}
		switch {
		case strings.Contains(c, " auth status"):
			sawAuth = strings.Contains(c, "--hostname github.com")
		case strings.Contains(c, " release view"):
			sawView = strings.Contains(c, "-R github.com/yuandrk/okt")
		case strings.Contains(c, " release download"):
			sawDownload = strings.Contains(c, " release download "+testTag+" -R github.com/yuandrk/okt -p "+asset+" -p SHA256SUMS -D ")
		}
	}
	if !sawAuth || !sawView || !sawDownload {
		t.Errorf("auth=%v view=%v download=%v in calls:\n%s", sawAuth, sawView, sawDownload, strings.Join(calls, "\n"))
	}
}

func TestInstallScriptGHMissingSHA256SUMS(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("gh", ghStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from, "STUB_GH_NOSUMS=1")
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err == nil || !strings.Contains(out, "SHA256SUMS was not downloaded") {
		t.Fatalf("want clear SHA256SUMS error, got %v:\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
		t.Error("okt installed without SHA256SUMS")
	}
}

func TestInstallScriptCurlLatest(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("curl", curlStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from)
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Installed okt "+testTag) {
		t.Errorf("unexpected output:\n%s", out)
	}
	calls := b.calls(t)
	if len(calls) != 3 {
		t.Fatalf("want 3 curl calls, got %v", calls)
	}
	for _, c := range calls {
		if !strings.Contains(c, "--proto =https --tlsv1.2") {
			t.Errorf("curl call lacks TLS flags: %q", c)
		}
	}
	if !strings.Contains(calls[0], "https://api.github.com/repos/yuandrk/okt/releases/latest") {
		t.Errorf("first call is not the latest lookup: %q", calls[0])
	}
}

func TestInstallScriptCurlFailures(t *testing.T) {
	cases := []struct {
		name      string
		env       []string
		want      string
		wantHint  bool
		wantInOut string
	}{
		{"api 404 is private hint", []string{"STUB_API_STATUS=404"}, "could not download", true, "404"},
		{"download 404 is private hint", []string{"OKT_VERSION=" + testTag, "STUB_DL_STATUS=404"}, "could not download", true, "404"},
		{"api 403 is generic", []string{"STUB_API_STATUS=403"}, "download failed", false, "403"},
		{"network error is generic", []string{"STUB_CURL_RC=6"}, "download failed", false, "curl exit 6"},
		{"rc tag refused", []string{"STUB_LATEST=v1.2.3-rc1"}, "not a stable", false, "not a stable"},
		{"non-version tag refused", []string{"STUB_LATEST=latest"}, "not a stable", false, "latest"},
		{"traversal tag refused", []string{"STUB_LATEST=v1.2.3/../../x"}, "not a stable", false, "not a stable"},
		{"query tag refused", []string{"STUB_LATEST=v1.2.3?x=1"}, "not a stable", false, "not a stable"},
		{"empty tag refused", []string{"STUB_RAW_META={\"tag_name\":\"\"}"}, "not a stable", false, "not a stable"},
		{"trailing text tag refused", []string{"STUB_LATEST=v1.2.3 extra"}, "not a stable", false, "not a stable"},
		{"multiple tag_name fields refused", []string{"STUB_RAW_META={\"tag_name\":\"v1.2.3\",\"x\":{\"tag_name\":\"v6.6.6\"}}\n{\"tag_name\":\"v7.7.7\"}"}, "expected 1", false, "expected 1"},
		{"duplicate on one line", []string{`STUB_RAW_META={"tag_name":"bad","tag_name":"v9.9.9"}`}, "expected 1", false, "tag_name"},
		{"multiline tag_name refused", []string{"STUB_RAW_META={\"tag_name\":\"v1.2.3\\nv9.9.9\"}"}, "not a stable", false, "not a stable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			from := installFixture(t, goodSums)
			b := newToolbox(t, "any")
			b.stub("curl", curlStub)
			dir := filepath.Join(t.TempDir(), "bin")
			env := b.env(t, append([]string{"OKT_INSTALL_DIR=" + dir, "STUB_RELEASE_DIR=" + from}, c.env...)...)
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil {
				t.Fatalf("expected failure:\n%s", out)
			}
			if !strings.Contains(out, c.want) || !strings.Contains(out, c.wantInOut) {
				t.Errorf("output missing %q / %q:\n%s", c.want, c.wantInOut, out)
			}
			if got := strings.Contains(out, "gh auth login"); got != c.wantHint {
				t.Errorf("private hint shown=%v want %v:\n%s", got, c.wantHint, out)
			}
			if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
				t.Error("okt installed on failure")
			}
			for _, call := range b.calls(t) {
				if strings.Contains(call, "/releases/download/") && !strings.Contains(strings.Join(c.env, " "), "OKT_VERSION=") {
					t.Errorf("asset requested after bad metadata: %q", call)
				}
			}
		})
	}
}

func TestInstallScriptRejectsMultilineVersion(t *testing.T) {
	from := installFixture(t, goodSums)
	out, err := runInstall(t, from, testTag+"\nv1.0.0", filepath.Join(t.TempDir(), "bin"))
	if err == nil || !strings.Contains(out, "invalid OKT_VERSION") {
		t.Fatalf("want invalid OKT_VERSION, got %v:\n%s", err, out)
	}
}

func TestInstallScriptWgetMissingHTTPSOnlyFailsClosed(t *testing.T) {
	for _, version := range []string{"", testTag} {
		for _, helpRC := range []string{"0", "1"} {
			t.Run("version="+version+"/help rc="+helpRC, func(t *testing.T) {
				from := installFixture(t, goodSums)
				b := newToolbox(t, "any")
				b.stub("wget", wgetStub)
				dir := filepath.Join(t.TempDir(), "bin")
				env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from, "STUB_WGET_HELP_RC="+helpRC)
				if helpRC == "0" {
					env = append(env, "STUB_WGET_NOFLAG=1")
				}
				if version != "" {
					env = append(env, "OKT_VERSION="+version)
				}
				out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
				if err == nil {
					t.Fatalf("expected failure:\n%s", out)
				}
				for _, c := range b.calls(t) {
					if c != "wget --help" {
						t.Errorf("network-capable wget call before failing closed: %q", c)
					}
				}
				if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
					t.Error("okt installed")
				}
			})
		}
	}
}

func TestInstallScriptWgetLatestHTTPS(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("wget", wgetStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from)
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	assertWgetFlags(t, b.calls(t), 3)
}

func assertWgetFlags(t *testing.T, calls []string, wantRequests int) {
	t.Helper()
	n := 0
	for _, c := range calls {
		if c == "wget --help" {
			continue
		}
		n++
		if !strings.Contains(c, " --https-only ") || !strings.Contains(c, " --max-redirect=0 ") {
			t.Errorf("wget request lacks --https-only/--max-redirect=0: %q", c)
		}
	}
	if wantRequests > 0 && n != wantRequests {
		t.Errorf("want %d wget requests, got %d: %v", wantRequests, n, calls)
	}
}

func TestInstallScriptWgetFollowsHTTPSRedirect(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("wget", wgetStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from, "STUB_REDIRECT_TO=https://redirect.test/dl")
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	assertWgetFlags(t, b.calls(t), 4)
}

func TestInstallScriptWgetRefusesBadRedirect(t *testing.T) {
	for name, loc := range map[string]string{
		"http":       "http://redirect.test/dl",
		"relative":   "/dl",
		"scheme":     "ftp://redirect.test/dl",
		"quote":      "https://redirect.test/d'l",
		"empty-host": "https://",
		"whitespace": "https://redirect.test/dl extra",
	} {
		t.Run(name, func(t *testing.T) {
			from := installFixture(t, goodSums)
			b := newToolbox(t, "any")
			b.stub("wget", wgetStub)
			dir := filepath.Join(t.TempDir(), "bin")
			env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from, "STUB_REDIRECT_TO="+loc)
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil {
				t.Fatalf("expected failure:\n%s", out)
			}
			if strings.Contains(out, loc) && loc != "https://" {
				t.Errorf("redirect target echoed in error:\n%s", out)
			}
			assertWgetFlags(t, b.calls(t), 1)
			if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
				t.Error("okt installed")
			}
		})
	}
}

func TestInstallScriptWget(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("wget", wgetStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from)
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	assertWgetFlags(t, b.calls(t), 2)
}

func TestInstallScriptHashTools(t *testing.T) {
	for _, tool := range []string{"sha256sum", "shasum"} {
		t.Run(tool, func(t *testing.T) {
			from := installFixture(t, goodSums)
			b := newToolbox(t, tool)
			dir := filepath.Join(t.TempDir(), "bin")
			env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "OKT_INSTALL_FROM="+from)
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			// and a mismatch must still be caught with this tool
			bad := installFixture(t, func(n, h string) string { return strings.Repeat("0", 64) + "  " + n + "\n" })
			env = b.env(t, "OKT_INSTALL_DIR="+filepath.Join(t.TempDir(), "bin"), "OKT_VERSION="+testTag, "OKT_INSTALL_FROM="+bad)
			out, err = runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil || !strings.Contains(out, "checksum mismatch") {
				t.Errorf("mismatch not caught: %v\n%s", err, out)
			}
		})
	}
}

func TestInstallScriptDestIsDirectory(t *testing.T) {
	from := installFixture(t, goodSums)
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(filepath.Join(dir, "okt"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := runInstall(t, from, testTag, dir)
	if err == nil || !strings.Contains(out, "is a directory") {
		t.Fatalf("want 'is a directory' failure, got %v:\n%s", err, out)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "okt" || !ents[0].IsDir() {
		t.Errorf("install dir changed: %v", ents)
	}
	inner, _ := os.ReadDir(filepath.Join(dir, "okt"))
	if len(inner) != 0 {
		t.Errorf("directory not left empty: %v", inner)
	}
}

// ---- OKT_MANIFEST_SHA256 (out-of-band manifest pin) ---------------------------

func sumHex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func manifestPin(t *testing.T, from string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(from, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	return sumHex(b)
}

// tamper replaces the binary with one that records execution, and rewrites
// SHA256SUMS to match it: a fully consistent attacker-controlled release.
func tamper(t *testing.T, from, marker string) {
	t.Helper()
	name := fmt.Sprintf("okt_%s_%s_%s", testTag, runtime.GOOS, runtime.GOARCH)
	body := []byte("#!/bin/sh\ntouch " + marker + "\necho \"okt version " + testTag + "\"\n")
	if err := os.WriteFile(filepath.Join(from, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(sumHex(body)+"  "+name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func pinnedLocalEnv(t *testing.T, from, dir string, extra ...string) []string {
	t.Helper()
	return append([]string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "SHELL=/bin/zsh",
		"OKT_INSTALL_FROM=" + from, "OKT_INSTALL_DIR=" + dir}, extra...)
}

func TestInstallScriptManifestPinMatches(t *testing.T) {
	from := installFixture(t, goodSums)
	dir := filepath.Join(t.TempDir(), "bin")
	env := pinnedLocalEnv(t, from, dir, "OKT_VERSION="+testTag, "OKT_MANIFEST_SHA256="+manifestPin(t, from))
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err != nil || !strings.Contains(out, "Installed okt "+testTag) {
		t.Fatalf("pinned install failed: %v\n%s", err, out)
	}
}

func TestInstallScriptManifestPinMalformed(t *testing.T) {
	from := installFixture(t, goodSums)
	good := manifestPin(t, from)
	cases := map[string]string{
		"empty":     "",
		"short":     good[:63],
		"long":      good + "0",
		"uppercase": strings.ToUpper(good),
		"non-hex":   strings.Repeat("g", 64),
		"newline":   good + "\n",
		"multiline": good + "\n" + good,
		"space":     " " + good,
		"prefix":    "sha256:" + good,
	}
	for name, pin := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bin")
			env := pinnedLocalEnv(t, from, dir, "OKT_VERSION="+testTag, "OKT_MANIFEST_SHA256="+pin)
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil || !strings.Contains(out, "invalid OKT_MANIFEST_SHA256") {
				t.Fatalf("want invalid pin failure, got %v:\n%s", err, out)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Error("install dir created despite invalid pin")
			}
		})
	}
}

func TestInstallScriptManifestPinNeedsVersion(t *testing.T) {
	from := installFixture(t, goodSums)
	b := newToolbox(t, "any")
	b.stub("curl", curlStub)
	dir := filepath.Join(t.TempDir(), "bin")
	env := b.env(t, "OKT_INSTALL_DIR="+dir, "STUB_RELEASE_DIR="+from, "OKT_MANIFEST_SHA256="+manifestPin(t, from))
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err == nil || !strings.Contains(out, "requires OKT_VERSION") {
		t.Fatalf("want requires OKT_VERSION, got %v:\n%s", err, out)
	}
	if calls := b.calls(t); len(calls) != 0 {
		t.Errorf("network used before pin validation: %v", calls)
	}
}

func TestInstallScriptManifestPinMismatchRefuses(t *testing.T) {
	modes := []struct {
		name  string
		setup func(b *toolbox)
	}{
		{"local", nil},
		{"gh", func(b *toolbox) { b.stub("gh", ghStub) }},
		{"curl", func(b *toolbox) { b.stub("curl", curlStub) }},
	}
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			from := installFixture(t, goodSums)
			pin := manifestPin(t, from) // the trusted digest of the genuine manifest
			marker := filepath.Join(t.TempDir(), "executed")
			tamper(t, from, marker) // replaced binary + matching tampered manifest
			dir := filepath.Join(t.TempDir(), "bin")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			prior := []byte("#!/bin/sh\necho prior\n")
			if err := os.WriteFile(filepath.Join(dir, "okt"), prior, 0o755); err != nil {
				t.Fatal(err)
			}
			var env []string
			if m.setup == nil {
				env = pinnedLocalEnv(t, from, dir, "OKT_VERSION="+testTag, "OKT_MANIFEST_SHA256="+pin)
			} else {
				b := newToolbox(t, "any")
				m.setup(b)
				env = b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from, "OKT_MANIFEST_SHA256="+pin)
			}
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil || !strings.Contains(out, "does not match OKT_MANIFEST_SHA256") {
				t.Fatalf("want pin mismatch failure, got %v:\n%s", err, out)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("tampered binary was executed")
			}
			got, _ := os.ReadFile(filepath.Join(dir, "okt"))
			if string(got) != string(prior) {
				t.Errorf("prior install changed: %q", got)
			}
			ents, _ := os.ReadDir(dir)
			if len(ents) != 1 {
				t.Errorf("leftovers in install dir: %v", ents)
			}
		})
	}
}

// A matching pin never replaces the mandatory binary checksum.
func TestInstallScriptManifestPinStillChecksBinary(t *testing.T) {
	from := installFixture(t, func(n, h string) string { return strings.Repeat("0", 64) + "  " + n + "\n" })
	dir := filepath.Join(t.TempDir(), "bin")
	env := pinnedLocalEnv(t, from, dir, "OKT_VERSION="+testTag, "OKT_MANIFEST_SHA256="+manifestPin(t, from))
	out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
	if err == nil || !strings.Contains(out, "checksum mismatch") {
		t.Fatalf("want checksum mismatch, got %v:\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
		t.Error("installed despite binary mismatch")
	}
}

func TestInstallScriptManifestPinGHAndCurl(t *testing.T) {
	for _, mode := range []string{"gh", "curl"} {
		t.Run(mode, func(t *testing.T) {
			from := installFixture(t, goodSums)
			b := newToolbox(t, "any")
			b.stub(mode, map[string]string{"gh": ghStub, "curl": curlStub}[mode])
			dir := filepath.Join(t.TempDir(), "bin")
			env := b.env(t, "OKT_INSTALL_DIR="+dir, "OKT_VERSION="+testTag, "STUB_RELEASE_DIR="+from, "OKT_MANIFEST_SHA256="+manifestPin(t, from))
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err != nil || !strings.Contains(out, "Installed okt "+testTag) {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
		})
	}
}

// A wrong pin must be reported before SHA256SUMS is parsed: malformed or empty
// manifests yield the pin error, not a parse error.
func TestInstallScriptManifestPinChecksBeforeParsing(t *testing.T) {
	cases := map[string]string{
		"empty":     "",
		"garbage":   "not a manifest\n",
		"malformed": "zz  something\n",
		"no entry":  strings.Repeat("a", 64) + "  other_file\n",
	}
	for name, manifest := range cases {
		t.Run(name, func(t *testing.T) {
			from := installFixture(t, goodSums)
			pin := manifestPin(t, from) // digest of the genuine manifest
			marker := filepath.Join(t.TempDir(), "executed")
			tamper(t, from, marker)
			if err := os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(manifest), 0o644); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(t.TempDir(), "bin")
			env := pinnedLocalEnv(t, from, dir, "OKT_VERSION="+testTag, "OKT_MANIFEST_SHA256="+pin)
			out, err := runIn(t, []string{installScriptPath(t)}, nil, env)
			if err == nil || !strings.Contains(out, "does not match OKT_MANIFEST_SHA256") {
				t.Fatalf("want pin mismatch error, got %v:\n%s", err, out)
			}
			for _, bad := range []string{"exactly once", "malformed hash"} {
				if strings.Contains(out, bad) {
					t.Errorf("manifest parsed before pin check (%q):\n%s", bad, out)
				}
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("binary executed")
			}
			if _, err := os.Stat(filepath.Join(dir, "okt")); err == nil {
				t.Error("okt installed")
			}
		})
	}
}
