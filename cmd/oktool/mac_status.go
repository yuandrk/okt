package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// `okt mac status` reads this Mac only: it builds no Okta reader, needs no
// credentials and changes nothing. It runs four fixed macOS tools and looks
// for managed preference files by name.

const (
	macVerifyApp       = "/Applications/Okta Verify.app"
	macManagedPrefsDir = "/Library/Managed Preferences"
	macMaxOutput       = 1 << 20
	macUserStateNormal = "POUserStateNormal"

	psStateNotReported  = "not_reported"
	psStateNotDevice    = "device_not_registered"
	psStateNotUser      = "user_not_registered"
	psStateAttention    = "needs_attention"
	psStateRegistered   = "registered"
	psStateUnreadable   = "unreadable"
	macMethodPassword   = "PASSWORD"
	macMethodSecEnclave = "SECURE_ENCLAVE"
)

// macTimeout bounds each local tool.
const macTimeout = 10 * time.Second

// macManagedDomains are the preference domains Okta documents for MDM.
var macManagedDomains = []string{"com.okta.mobile", "com.okta.mobile.auth-service-extension", "com.okta.deviceaccess.servicedaemon"}

// macDeps is the local machine, injected so tests never touch the real one.
// The zero value behaves like a system that is not macOS.
type macDeps struct {
	goos string
	// exec runs argv without a shell. A non-zero exit is reported in exit
	// with a nil err; err means the tool could not be run at all.
	exec func(ctx context.Context, argv []string) (stdout []byte, exit int, err error)
	// glob reports whether a path pattern matches anything.
	glob func(pattern string) bool
}

func realMacDeps(getenv func(string) string) macDeps {
	return macDeps{goos: runtime.GOOS, exec: macExec(getenv), glob: func(p string) bool {
		m, err := filepath.Glob(p)
		return err == nil && len(m) > 0
	}}
}

// macExec gives the tools a minimal environment: no OKTA_* variable reaches
// them. stderr is discarded and stdout is bounded.
func macExec(getenv func(string) string) func(context.Context, []string) ([]byte, int, error) {
	return func(ctx context.Context, argv []string) ([]byte, int, error) {
		ctx, cancel := context.WithTimeout(ctx, macTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // no shell
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		for _, k := range []string{"HOME", "USER", "LOGNAME", "TMPDIR"} {
			if v := getenv(k); v != "" {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
		out := &boundedBuffer{max: macMaxOutput}
		cmd.Stdout = out
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case ctx.Err() != nil:
			return nil, 0, ctx.Err()
		case errors.As(err, &ee):
			return out.buf.Bytes(), ee.ExitCode(), nil
		case err != nil:
			return nil, 0, err
		case out.truncated:
			return nil, 0, errors.New("output too large")
		}
		return out.buf.Bytes(), 0, nil
	}
}

type macVerify struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Running   *bool  `json:"running,omitempty"` // absent: could not be checked
}

// macPlatformSSO holds only allowlisted fields of `app-sso platform -s`. Its
// output also has certificates, key data and account names: never add those.
type macPlatformSSO struct {
	State                string `json:"state"`
	RegistrationComplete *bool  `json:"registration_completed,omitempty"`
	Method               string `json:"method,omitempty"` // PASSWORD | SECURE_ENCLAVE
	LoginType            string `json:"login_type,omitempty"`
	UserState            string `json:"user_state,omitempty"`
	Extension            string `json:"extension,omitempty"`
	LoginPolicy          string `json:"login_policy,omitempty"`
	UnlockPolicy         string `json:"unlock_policy,omitempty"`
	FileVaultPolicy      string `json:"filevault_policy,omitempty"`
	TokenExpiration      string `json:"token_expiration,omitempty"`
}

type macManagedPref struct {
	Domain  string `json:"domain"`
	Present bool   `json:"present"`
}

type macProblem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Next   string `json:"next"`
}

// macStatusResult is the JSON `result` of `mac status`. Part of the contract.
type macStatusResult struct {
	MacOSVersion string           `json:"macos_version,omitempty"`
	OktaVerify   macVerify        `json:"okta_verify"`
	PlatformSSO  macPlatformSSO   `json:"platform_sso"`
	ManagedPrefs []macManagedPref `json:"managed_preferences"`
	Problems     []macProblem     `json:"problems"`
}

func newMacCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "mac",
		Short:       "Inspect Okta Verify and Platform SSO on this Mac (no Okta requests)",
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newMacStatusCmd(opts))
	return cmd
}

func newMacStatusCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show Platform SSO registration and Okta Verify state on this Mac",
		Long: `Answer "is Platform SSO registered on this Mac, in which mode, and is Okta
Verify there?". Everything is read locally: no Okta request, no sign-in, no
sudo, no change. macOS only; run it as the affected user.

platform_sso.state:
  not_reported           macOS reports no Platform SSO configuration: no MDM
                         profile applies, or registration never started
  device_not_registered  a configuration exists, device registration does not
  user_not_registered    the device is registered, this user is not
  needs_attention        this user is registered, but its state is not normal
  registered             device and user are registered
  unreadable             app-sso is missing or its output was not understood

method is PASSWORD (Desktop Password Sync) or SECURE_ENCLAVE (passwordless).
managed_preferences says which Okta preference files MDM placed on this Mac.
Certificates, keys and account names from app-sso are never printed.

Exit 1 when problems[] is not empty. not_reported alone is not a problem: only
you know whether this Mac should have Platform SSO.`,
		Example: `  okt mac status
  okt mac status -o json`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.mac.goos != "darwin" {
				return usageError{errors.New("okt mac status works only on macOS: run it on the Mac you are troubleshooting")}
			}
			res := readMacStatus(cmd.Context(), opts.mac)
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if err := opts.print(cmd, res, func(w io.Writer) error { return printMacStatusText(w, res) }); err != nil {
				return err
			}
			if len(res.Problems) > 0 {
				return errProblemFound
			}
			return nil
		},
	}
}

func readMacStatus(ctx context.Context, m macDeps) macStatusResult {
	res := macStatusResult{ManagedPrefs: []macManagedPref{}, Problems: []macProblem{}}
	if out, exit, err := m.exec(ctx, []string{"/usr/bin/sw_vers", "-productVersion"}); err == nil && exit == 0 {
		res.MacOSVersion = macToken(string(out))
	}
	plist := macVerifyApp + "/Contents/Info.plist"
	if res.OktaVerify.Installed = m.glob(plist); res.OktaVerify.Installed {
		if out, exit, err := m.exec(ctx, []string{"/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", plist}); err == nil && exit == 0 {
			res.OktaVerify.Version = macToken(string(out))
		}
		// pgrep: 0 is a match, 1 is none, anything else is a failure.
		if _, exit, err := m.exec(ctx, []string{"/usr/bin/pgrep", "-x", "Okta Verify"}); err == nil && exit <= 1 {
			running := exit == 0
			res.OktaVerify.Running = &running
		}
	}
	for _, d := range macManagedDomains {
		// MDM writes computer-level files in the folder and user-level ones
		// in a subfolder per user.
		present := m.glob(macManagedPrefsDir+"/"+d+".plist") || m.glob(macManagedPrefsDir+"/*/"+d+".plist")
		res.ManagedPrefs = append(res.ManagedPrefs, macManagedPref{Domain: d, Present: present})
	}
	res.PlatformSSO = macPlatformSSO{State: psStateUnreadable}
	if out, exit, err := m.exec(ctx, []string{"/usr/bin/app-sso", "platform", "-s"}); err == nil && exit == 0 {
		res.PlatformSSO = parsePlatformSSO(string(out))
	}
	res.Problems = macProblems(res)
	return res
}

func macProblems(r macStatusResult) []macProblem {
	out := []macProblem{}
	add := func(code, detail, next string) { out = append(out, macProblem{code, detail, next}) }
	const logsHint = "See why in Okta: okt logs device-access --user <user>"
	ps := r.PlatformSSO
	switch ps.State {
	case psStateUnreadable:
		add("PLATFORM_SSO_UNREADABLE", "app-sso is missing or its output was not understood", "Run `app-sso platform -s` and read it directly")
	case psStateNotDevice:
		add("DEVICE_NOT_REGISTERED", "a Platform SSO configuration exists, but device registration is not complete", "Finish the registration prompt from macOS. "+logsHint)
	case psStateNotUser:
		add("USER_NOT_REGISTERED", "the device is registered, but this macOS user is not", "Finish the registration prompt from macOS as this user. "+logsHint)
	case psStateAttention:
		add("USER_STATE_NOT_NORMAL", "macOS reports the user state "+ps.UserState, "Register this user again if macOS asks for it. "+logsHint)
	}
	if !r.OktaVerify.Installed && strings.HasPrefix(ps.Extension, "com.okta.") {
		add("OKTA_VERIFY_MISSING", "Platform SSO uses the Okta extension, but Okta Verify is not in /Applications", "Install Okta Verify through MDM")
	}
	return out
}

var macTokenRE = regexp.MustCompile(`^[A-Za-z0-9 ._:,()+-]{1,200}$`)

// macToken accepts one short plain value and drops anything else.
func macToken(s string) string {
	if s = strings.TrimSpace(s); macTokenRE.MatchString(s) {
		return s
	}
	return ""
}

// macSection returns the JSON object after a "Header:" line of app-sso. found
// is false when the header is missing or its body is neither (null) nor JSON.
func macSection(out, header string) (obj map[string]any, found bool) {
	_, body, ok := strings.Cut("\n"+out, "\n"+header+":")
	if !ok {
		return nil, false
	}
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "(null)") {
		return nil, true
	}
	if json.NewDecoder(strings.NewReader(body)).Decode(&obj) != nil || obj == nil {
		return nil, false
	}
	return obj, true
}

// macTokenExpirationRE matches the date in the SSO Tokens section.
var macTokenExpirationRE = regexp.MustCompile(`(?m)^\s*Expiration:\s*(\d{4}-\d\d-\d\d[T ][0-9:]{8} ?(?:Z|[+-]\d{4}))`)

func parsePlatformSSO(out string) macPlatformSSO {
	out = strings.ReplaceAll(out, "\r\n", "\n")
	dev, okDev := macSection(out, "Device Configuration")
	usr, okUsr := macSection(out, "User Configuration")
	if !okDev || !okUsr {
		return macPlatformSSO{State: psStateUnreadable}
	}
	if dev == nil && usr == nil {
		return macPlatformSSO{State: psStateNotReported}
	}
	str := func(m map[string]any, k string) string {
		s, _ := m[k].(string)
		return macToken(s)
	}
	p := macPlatformSSO{
		LoginType: str(usr, "loginType"), UserState: str(usr, "state"), Extension: str(dev, "extensionIdentifier"),
		LoginPolicy: str(dev, "loginPolicy"), UnlockPolicy: str(dev, "unlockPolicy"), FileVaultPolicy: str(dev, "fileVaultPolicy"),
	}
	if p.LoginType == "" {
		p.LoginType = str(dev, "loginType")
	}
	switch {
	case strings.Contains(p.LoginType, "SecureEnclave"):
		p.Method = macMethodSecEnclave
	case strings.Contains(p.LoginType, "Password"):
		p.Method = macMethodPassword
	}
	if m := macTokenExpirationRE.FindStringSubmatch(out); m != nil {
		p.TokenExpiration = m[1]
	}
	done, isBool := dev["registrationCompleted"].(bool)
	if isBool {
		p.RegistrationComplete = &done
	}
	switch {
	case dev != nil && !isBool:
		p.State = psStateUnreadable // the key moved: do not guess
	case !done:
		p.State = psStateNotDevice
	case usr == nil:
		p.State = psStateNotUser
	case p.UserState == "":
		p.State = psStateUnreadable
	case p.UserState != macUserStateNormal && !strings.HasPrefix(p.UserState, macUserStateNormal+" "):
		p.State = psStateAttention
	default:
		p.State = psStateRegistered
	}
	return p
}

func printMacStatusText(w io.Writer, r macStatusResult) error {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	row := func(k, v string) { fmt.Fprintf(tw, "%s\t%s\n", k, v) }
	opt := func(k, v string) {
		if v != "" {
			row(k, v)
		}
	}
	row("macOS", dash(r.MacOSVersion))
	verify := "not installed"
	if r.OktaVerify.Installed {
		verify = strings.TrimSpace("installed "+r.OktaVerify.Version) + ", running: " + managedText(r.OktaVerify.Running)
	}
	row("Okta Verify", verify)
	ps := r.PlatformSSO
	row("Platform SSO", ps.State)
	opt("  method", ps.Method)
	opt("  user state", ps.UserState)
	opt("  extension", ps.Extension)
	opt("  login policy", ps.LoginPolicy)
	opt("  unlock policy", ps.UnlockPolicy)
	opt("  FileVault policy", ps.FileVaultPolicy)
	opt("  token expiration", ps.TokenExpiration)
	for i, p := range r.ManagedPrefs {
		label := ""
		if i == 0 {
			label = "MDM preferences"
		}
		present := "absent"
		if p.Present {
			present = "present"
		}
		row(label, p.Domain+": "+present)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if ps.State == psStateNotReported {
		fmt.Fprintln(&b, "\nmacOS reports no Platform SSO configuration. If this Mac should have it, check in MDM that the profile applies.")
	}
	for _, p := range r.Problems {
		fmt.Fprintf(&b, "\n%s: %s.\n  %s\n", p.Code, p.Detail, p.Next)
	}
	_, err := w.Write(b.Bytes())
	return err
}
