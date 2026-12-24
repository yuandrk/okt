package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const macNullOutput = "Time: 2026-01-01 00:00:00 +0000\n\nDevice Configuration:\n (null)\n\nLogin Configuration:\n (null)\n\nUser Configuration:\n (null)\n\n"

// macOutput follows the published shape of app-sso: a header, then JSON. The
// secret-looking fields must never reach the output.
func macOutput(device, user string) string {
	return "Time: 2026-01-01 00:00:00 +0000\n\nDevice Configuration:\n " + device +
		"\n\nLogin Configuration:\n {\n  \"clientID\" : \"SECRET-client\"\n}\n\nUser Configuration:\n " + user +
		"\n\nSSO Tokens:\nReceived:\n2026-01-01T00:00:00Z\nExpiration:2026-01-15T00:00:00Z (Not Expired)\n"
}

const (
	macDeviceOK = `{
  "_deviceSigningKeyData" : "SECRET-key",
  "deviceSigningCertificate" : "SECRET-cert",
  "nonPlatformSSOAccounts" : [ "SECRET-admin" ],
  "extensionIdentifier" : "com.okta.mobile.auth-service-extension",
  "loginPolicy" : "None (0)",
  "loginType" : "POLoginTypeUserSecureEnclaveKey (2)",
  "registrationCompleted" : true
}`
	macUserOK = `{
  "loginType" : "POLoginTypeUserSecureEnclaveKey (2)",
  "state" : "POUserStateNormal (0)",
  "userLoginConfiguration" : { "loginUserName" : "SECRET-login" }
}`
)

type fakeMac struct {
	appSSO    string
	appSSOErr error
	noVerify  bool
	running   int // pgrep exit code
	managed   string
	ran       [][]string
}

func (f *fakeMac) deps() macDeps {
	return macDeps{goos: "darwin",
		exec: func(_ context.Context, argv []string) ([]byte, int, error) {
			f.ran = append(f.ran, argv)
			switch argv[0] {
			case "/usr/bin/sw_vers":
				return []byte("26.2\n"), 0, nil
			case "/usr/bin/plutil":
				return []byte("9.56.0\n"), 0, nil
			case "/usr/bin/pgrep":
				return nil, f.running, nil
			case "/usr/bin/app-sso":
				return []byte(f.appSSO), 0, f.appSSOErr
			}
			return nil, 0, errors.New("unexpected tool")
		},
		glob: func(p string) bool {
			if strings.HasPrefix(p, macVerifyApp) {
				return !f.noVerify
			}
			return f.managed != "" && p == f.managed
		}}
}

func runMac(t *testing.T, f *fakeMac, args ...string) (int, macStatusResult, string) {
	t.Helper()
	d := depsWith(emptyEnv, nil) // no credentials at all
	d.mac = f.deps()
	code, out, stderr := runCLI(t, d, append([]string{"mac", "status"}, args...)...)
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}
	if strings.Contains(out, "SECRET") {
		t.Errorf("output leaks a private app-sso field:\n%s", out)
	}
	var env struct {
		Result macStatusResult `json:"result"`
	}
	if slices.Contains(args, "json") {
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	return code, env.Result, out
}

func TestMacStatusStates(t *testing.T) {
	notDone := strings.Replace(macDeviceOK, ": true", ": false", 1)
	for name, c := range map[string]struct {
		out     string
		state   string
		problem string
		code    int
	}{
		"nothing reported":     {macNullOutput, psStateNotReported, "", exitOK},
		"registered":           {macOutput(macDeviceOK, macUserOK), psStateRegistered, "", exitOK},
		"registered, no enum":  {macOutput(macDeviceOK, strings.Replace(macUserOK, " (0)", "", 1)), psStateRegistered, "", exitOK},
		"device incomplete":    {macOutput(notDone, "(null)"), psStateNotDevice, "DEVICE_NOT_REGISTERED", exitProblem},
		"user missing":         {macOutput(macDeviceOK, "(null)"), psStateNotUser, "USER_NOT_REGISTERED", exitProblem},
		"user not normal":      {macOutput(macDeviceOK, strings.Replace(macUserOK, "POUserStateNormal (0)", "POUserStateNeedsRegistration (1)", 1)), psStateAttention, "USER_STATE_NOT_NORMAL", exitProblem},
		"normal prefix only":   {macOutput(macDeviceOK, strings.Replace(macUserOK, "Normal (0)", "Normalish (9)", 1)), psStateAttention, "USER_STATE_NOT_NORMAL", exitProblem},
		"registration key off": {macOutput(`{ "loginType" : "x" }`, macUserOK), psStateUnreadable, "PLATFORM_SSO_UNREADABLE", exitProblem},
		"user state key off":   {macOutput(macDeviceOK, `{ "a" : 1 }`), psStateUnreadable, "PLATFORM_SSO_UNREADABLE", exitProblem},
		"broken JSON":          {macOutput(`{ "registrationCompleted" : `, macUserOK), psStateUnreadable, "PLATFORM_SSO_UNREADABLE", exitProblem},
		"empty output":         {"", psStateUnreadable, "PLATFORM_SSO_UNREADABLE", exitProblem},
	} {
		t.Run(name, func(t *testing.T) {
			code, r, _ := runMac(t, &fakeMac{appSSO: c.out}, "-o", "json")
			if code != c.code || r.PlatformSSO.State != c.state {
				t.Errorf("exit %d state %q, want %d %q", code, r.PlatformSSO.State, c.code, c.state)
			}
			if got := len(r.Problems); (c.problem == "") != (got == 0) || got > 0 && r.Problems[0].Code != c.problem {
				t.Errorf("problems = %+v, want %q", r.Problems, c.problem)
			}
			runMac(t, &fakeMac{appSSO: c.out}) // text mode must not leak either
		})
	}
	if code, r, _ := runMac(t, &fakeMac{appSSOErr: errors.New("no such tool")}, "-o", "json"); code != exitProblem || r.PlatformSSO.State != psStateUnreadable {
		t.Errorf("missing app-sso: %d %+v", code, r.PlatformSSO)
	}
}

func TestMacStatusFields(t *testing.T) {
	f := &fakeMac{appSSO: macOutput(macDeviceOK, macUserOK), managed: macManagedPrefsDir + "/*/com.okta.mobile.plist"}
	_, r, _ := runMac(t, f, "-o", "json")
	p := r.PlatformSSO
	if r.MacOSVersion != "26.2" || !r.OktaVerify.Installed || r.OktaVerify.Version != "9.56.0" || r.OktaVerify.Running == nil || !*r.OktaVerify.Running {
		t.Errorf("machine: %+v", r)
	}
	if p.Method != macMethodSecEnclave || p.LoginPolicy != "None (0)" || p.TokenExpiration != "2026-01-15T00:00:00Z" || p.RegistrationComplete == nil || !*p.RegistrationComplete {
		t.Errorf("platform_sso: %+v", p)
	}
	if len(r.ManagedPrefs) != 3 || !r.ManagedPrefs[0].Present || r.ManagedPrefs[1].Present {
		t.Errorf("managed: %+v", r.ManagedPrefs)
	}
	for _, argv := range f.ran {
		if !strings.HasPrefix(argv[0], "/usr/bin/") {
			t.Errorf("tool without an absolute path: %v", argv)
		}
	}
	pw := strings.ReplaceAll(macOutput(macDeviceOK, macUserOK), "POLoginTypeUserSecureEnclaveKey (2)", "POLoginTypePassword (1)")
	if _, r, _ := runMac(t, &fakeMac{appSSO: pw}, "-o", "json"); r.PlatformSSO.Method != macMethodPassword {
		t.Errorf("password method: %+v", r.PlatformSSO)
	}
}

func TestMacStatusOktaVerify(t *testing.T) {
	code, r, _ := runMac(t, &fakeMac{appSSO: macOutput(macDeviceOK, macUserOK), noVerify: true}, "-o", "json")
	if code != exitProblem || len(r.Problems) != 1 || r.Problems[0].Code != "OKTA_VERIFY_MISSING" {
		t.Errorf("missing app: %d %+v", code, r.Problems)
	}
	// Without the Okta extension a missing app is only a fact.
	if code, r, _ := runMac(t, &fakeMac{appSSO: macNullOutput, noVerify: true}, "-o", "json"); code != exitOK || r.OktaVerify.Installed {
		t.Errorf("no PSSO, no app: %d %+v", code, r)
	}
	if _, r, _ := runMac(t, &fakeMac{appSSO: macNullOutput, running: 1}, "-o", "json"); r.OktaVerify.Running == nil || *r.OktaVerify.Running {
		t.Errorf("not running: %+v", r.OktaVerify)
	}
	if _, r, _ := runMac(t, &fakeMac{appSSO: macNullOutput, running: 3}, "-o", "json"); r.OktaVerify.Running != nil {
		t.Errorf("pgrep failure must be unknown: %+v", r.OktaVerify)
	}
}

func TestMacStatusOnlyOnMacOS(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(emptyEnv, nil), "mac", "status", "-o", "json")
	if code != exitError || errCode(t, out) != codeUsage || !strings.Contains(out, "only on macOS") {
		t.Errorf("%d %s", code, out)
	}
}

// The real runner must not hand Okta credentials to the tools it starts.
func TestMacExecEnvironment(t *testing.T) {
	run := macExec(func(k string) string { return "value-of-" + k })
	out, exit, err := run(context.Background(), []string{"/usr/bin/env"})
	if err != nil || exit != 0 || !strings.Contains(string(out), "HOME=value-of-HOME") || strings.Contains(string(out), "OKTA") {
		t.Errorf("%v %d %s", err, exit, out)
	}
	if _, exit, err := run(context.Background(), []string{"/bin/sh", "-c", "exit 3"}); err != nil || exit != 3 {
		t.Errorf("exit %d, %v", exit, err)
	}
	if _, _, err := run(context.Background(), []string{"/nonexistent-tool"}); err == nil {
		t.Error("a missing tool must be an error")
	}
}
