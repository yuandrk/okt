package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// `okt update` only CHECKS for a newer release. It never downloads, installs
// or writes anything, and nothing else in oktool ever calls it. The repository
// is private, so the latest tag is read through the user's own GitHub CLI.

const (
	updateHost    = "github.com"
	updateRepoAPI = "repos/yuandrk/okt/releases/latest"
	// updateMaxOutput bounds what is read from gh's stdout. A real answer is
	// a tag such as v12.34.56 plus a newline.
	updateMaxOutput = 128
)

// updateTimeout is the whole budget for the gh call. A variable only so that
// tests can shorten it.
var updateTimeout = 10 * time.Second

// updateCheckError is the one failure `update` reports for gh being missing,
// not signed in, failing, timing out or answering with something unexpected.
// It never carries gh's output or the underlying error.
type updateCheckError struct{}

func (updateCheckError) Error() string {
	return "could not check for a newer release: the GitHub CLI (gh) is missing, not signed in to github.com, failed, or returned an unexpected answer"
}

// updateExec runs argv[0] with the exact environment env: no shell, no stdin,
// stderr discarded, stdout bounded. It reports whether stdout exceeded the
// bound (the returned bytes are then truncated and must not be trusted).
type updateExec func(ctx context.Context, argv []string, env []string) (stdout []byte, truncated bool, err error)

// updateGHArgv is the fixed command. github.com is pinned with --hostname so a
// GH_HOST in the environment cannot redirect the request.
func updateGHArgv() []string {
	return []string{"gh", "api", "--hostname", updateHost, updateRepoAPI, "--jq", ".tag_name"}
}

// updateEnvAllow are the only variables gh receives (compared upper-case, so
// Windows spelling does not matter). Values are copied, never inspected.
// OKTA_* and every other unlisted variable stay out.
var updateEnvAllow = map[string]bool{
	"HOME": true, "PATH": true, "USER": true, "LOGNAME": true, "TMPDIR": true, "TEMP": true, "TMP": true,
	"XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true, "XDG_STATE_HOME": true, "XDG_CACHE_HOME": true,
	"APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true, "SYSTEMROOT": true, "SYSTEMDRIVE": true, "PATHEXT": true, "COMSPEC": true, "WINDIR": true,
	// GitHub CLI credentials for github.com and its config location.
	"GH_TOKEN": true, "GITHUB_TOKEN": true, "GH_CONFIG_DIR": true,
	// Proxy and certificate settings, so corporate networks keep working.
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "ALL_PROXY": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "CURL_CA_BUNDLE": true, "REQUESTS_CA_BUNDLE": true,
	// Keyring access on Linux.
	"DBUS_SESSION_BUS_ADDRESS": true,
}

// updateEnv builds gh's environment from environ: the allowlisted variables,
// then fixed settings that keep gh non-interactive and quiet.
func updateEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		if updateEnvAllow[strings.ToUpper(name)] {
			out = append(out, kv)
		}
	}
	return append(out,
		"GH_PROMPT_DISABLED=1",
		"GH_NO_UPDATE_NOTIFIER=1",
		"GH_NO_EXTENSION_UPDATE_NOTIFIER=1",
		"GH_SPINNER_DISABLED=1",
		"NO_COLOR=1",
	)
}

// boundedBuffer keeps at most max bytes and remembers that it dropped some.
type boundedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

// Write always reports the full input as consumed, so the child never blocks
// or fails on a closed pipe.
func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := max(b.max-b.buf.Len(), 0); len(p) > room {
		b.truncated = true
		p = p[:room]
	}
	b.buf.Write(p)
	return n, nil
}

// realUpdateExec is the production updateExec.
func realUpdateExec(ctx context.Context, argv []string, env []string) ([]byte, bool, error) {
	if len(argv) == 0 {
		return nil, false, errors.New("empty command")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // no shell
	cmd.Env = env
	cmd.Stdin = nil // /dev/null
	cmd.Stderr = nil
	out := &boundedBuffer{max: updateMaxOutput}
	cmd.Stdout = out
	cmd.WaitDelay = 2 * time.Second // do not hang on a grandchild holding the pipe
	if err := cmd.Run(); err != nil {
		return nil, false, err
	}
	return out.buf.Bytes(), out.truncated, nil
}

var stableVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var safeVersionText = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

type semver [3]string

// parseStable parses canonical vMAJOR.MINOR.PATCH only (no prerelease, build
// metadata, leading zeros or whitespace).
func parseStable(s string) (semver, bool) {
	m := stableVersion.FindStringSubmatch(s)
	if m == nil {
		return semver{}, false
	}
	return semver{m[1], m[2], m[3]}, true
}

func (a semver) greater(b semver) bool {
	// Canonical decimal components have no leading zeros. Compare without
	// imposing a machine integer limit on release tags.
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return len(a[i]) > len(b[i])
		}
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// updateResult is the JSON `result` of `update`. Part of the contract.
type updateResult struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	// UpdateAvailable is null when the running build is not a stable
	// vMAJOR.MINOR.PATCH release (a dev or local build), so no comparison is made.
	UpdateAvailable *bool `json:"update_available"`
}

func newUpdateCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Check for a newer okt release (check only; installs nothing)",
		Long: `Ask GitHub for the latest okt release and compare it with this build.
This command never downloads release assets or installs anything.
The check runs only when requested.

The repository is private, so the check runs your own GitHub CLI:
  gh api --hostname github.com repos/yuandrk/okt/releases/latest --jq .tag_name
with a 10 second limit. gh must be installed and signed in to github.com. It
receives only the environment it needs (no OKTA_* variables). Okta settings and
sign-in are not used, so a broken Okta configuration does not matter here.

update_available is true or false for a stable build (vMAJOR.MINOR.PATCH), and
null for a dev or local build, which cannot be compared. Exit 0 when the check
worked (whether or not an update exists); exit 2 with UPDATE_CHECK_FAILED when
it did not.`,
		Example: `  okt update
  okt update -o json`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := opts.runUpdate(cmd.Context())
			if err != nil {
				return err
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUpdate(w, res) })
		},
	}
}

func (o *rootOptions) runUpdate(ctx context.Context) (updateResult, error) {
	if err := ctx.Err(); err != nil {
		return updateResult{}, err
	}
	if o.updateExec == nil {
		return updateResult{}, updateCheckError{}
	}
	var env []string
	if o.environ != nil {
		env = o.environ()
	}
	cctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()
	out, truncated, err := o.updateExec(cctx, updateGHArgv(), updateEnv(env))
	if cerr := ctx.Err(); cerr != nil {
		return updateResult{}, cerr // the caller cancelled: not a failed check
	}
	if err != nil || cctx.Err() != nil || truncated || len(out) > updateMaxOutput {
		return updateResult{}, updateCheckError{}
	}
	latest := strings.TrimSuffix(strings.TrimSuffix(string(out), "\n"), "\r")
	latestV, ok := parseStable(latest)
	if !ok {
		return updateResult{}, updateCheckError{}
	}
	res := updateResult{CurrentVersion: safeCurrentVersion(version), LatestVersion: latest}
	if cur, ok := parseStable(res.CurrentVersion); ok {
		avail := latestV.greater(cur)
		res.UpdateAvailable = &avail
	}
	return res, nil
}

// safeCurrentVersion never echoes an unusual build string.
func safeCurrentVersion(v string) string {
	if safeVersionText.MatchString(v) {
		return v
	}
	return "unknown"
}

func printUpdate(w io.Writer, r updateResult) error {
	fmt.Fprintf(w, "Current version: %s\nLatest release:  %s\n", r.CurrentVersion, r.LatestVersion)
	switch {
	case r.UpdateAvailable == nil:
		fmt.Fprintln(w, "Cannot compare: this is not a stable release build (dev or local), so update_available is unknown.")
	case *r.UpdateAvailable:
		fmt.Fprintln(w, "A newer release is available. okt update only checks; it installs nothing.")
	default:
		fmt.Fprintln(w, "You are up to date.")
	}
	return nil
}
