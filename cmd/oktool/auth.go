package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// Annotations that describe side effects other than Okta mutations.
const (
	annotationLocalState  = "oktool/writes-local-state"
	annotationInteractive = "oktool/interactive"
)

var errNotInteractive = errors.New("browser sign-in requires an interactive terminal and text output outside CI")

// authDeps are the injected outside-world pieces of the browser sign-in. All
// fields may be nil in tests that never reach them.
type authDeps struct {
	profiles         auth.ProfileStore
	secrets          auth.SecretStore
	interactive      func() bool // stdin, stdout and stderr are terminals
	stdin            io.Reader
	browser          func(ctx context.Context, authURL string) error
	httpClient       *http.Client
	listen           func() (net.Listener, error)
	now              func() time.Time
	newSessionReader func(p auth.Profile, accessToken string) (okta.Reader, error)
	// configDir is <UserConfigDir>/oktool. When set, a named profile gets its
	// own file store under it and `config --all` lists it. Empty in tests
	// that inject a fake profiles store.
	configDir string
}

func (o *rootOptions) clock() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

// realAuthDeps wires the production implementations. Nothing here touches the
// keychain, the browser or the network until a command actually needs it.
func realAuthDeps() authDeps {
	var profiles auth.ProfileStore = unavailableProfiles{}
	cfgDir := ""
	if dir, err := os.UserConfigDir(); err == nil {
		cfgDir = filepath.Join(dir, "oktool")
		profiles = auth.FileProfileStore{Path: auth.ProfilePath(cfgDir, "")}
	}
	return authDeps{
		configDir: cfgDir,
		profiles:  profiles,
		secrets:   auth.NewOSStore(),
		interactive: func() bool {
			return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
		},
		stdin:   os.Stdin,
		browser: auth.OpenBrowser,
		newSessionReader: func(p auth.Profile, token string) (okta.Reader, error) {
			return okta.NewBearerSDKReader(p.OrgURL, token, okta.Options{UserAgent: "oktool/" + version})
		},
	}
}

// unavailableProfiles is used when no user config directory can be found.
type unavailableProfiles struct{}

func (unavailableProfiles) Load() (auth.Profile, error) { return auth.Profile{}, auth.ErrProfileWrite }
func (unavailableProfiles) Save(auth.Profile) error     { return auth.ErrProfileWrite }
func (unavailableProfiles) Preflight() error            { return auth.ErrProfileWrite }

// ---- resolving credentials ---------------------------------------------

// envConfigPresent reports whether either CI variable is set at all (even empty). When it
// is, the environment is the only source: a partial or invalid pair is an
// error and is never completed from a saved session.
func (o *rootOptions) envConfigPresent() bool {
	return o.envSet(config.EnvOrgURL) || o.envSet(config.EnvAPIToken)
}

func (o *rootOptions) envSet(name string) bool {
	if o.lookupEnv != nil {
		_, ok := o.lookupEnv(name)
		return ok
	}
	return o.getenv(name) != ""
}

// commandReader returns the Okta reader for a read command. Environment
// variables win (SSWS, never mixed with a session). Otherwise the saved browser
// session is used, but only when it was granted every scope the command needs
// (INSUFFICIENT_SCOPE otherwise, before any Okta request), and the reader can
// reach only the endpoints in the command's scope map.
func (o *rootOptions) commandReader(cmd *cobra.Command) (okta.Reader, error) {
	if o.envConfigPresent() {
		cfg, err := config.Load(o.getenv)
		if err != nil {
			o.app.auth("ssws", nil, err)
			return nil, err
		}
		r, err := o.newReader(cfg)
		if err != nil {
			o.app.auth("ssws", nil, err)
			return nil, err
		}
		o.app.auth("ssws", nil, nil)
		o.printOrg(cmd, cfg.OrgURL, "("+config.EnvOrgURL+")")
		return o.debugWrap(r), nil
	}
	name := commandName(cmd)
	if _, ok := commandScopes[name]; !ok {
		return nil, fmt.Errorf("%w: no scope map for %q", errScopeNotDeclared, name)
	}
	p, sess, err := o.savedSession(cmd.Context())
	if errors.Is(err, auth.ErrNoProfile) {
		var out error = fmt.Errorf("%w: %s, %s (or sign in once with `okt init`)", config.ErrMissingEnv, config.EnvOrgURL, config.EnvAPIToken)
		if (o.profileExplicit || o.profileFromFile) && o.profile != auth.DefaultProfileName {
			out = noNamedProfileError{}
		}
		o.app.auth("none", nil, out)
		return nil, out
	}
	if err != nil {
		o.app.auth("oauth", nil, err)
		return nil, err
	}
	needed := neededScopes(cmd)
	var report *scopeReport
	if o.app != nil {
		report = scopeReportFor(cmd, sess.Scopes)
	}
	if missing := missingScopes(name, sess, needed[len(commandScopes[name]):]...); len(missing) > 0 {
		var err error = insufficientScopeError{command: name, missing: missing}
		o.app.auth("oauth", report, err)
		if containsString(missing, scopePolicies) {
			err = hintedError{err, policiesLoginHint}
			if p.WithPolicies() {
				err = hintedError{err, policiesGrantHint}
			}
		} else if containsString(missing, scopeDevices) {
			err = hintedError{err, devicesLoginHint}
			if p.OptedIn(scopeDevices) {
				err = hintedError{err, devicesGrantHint}
			}
		}
		return nil, err
	}
	if o.newSessionReader == nil {
		err := errors.New("browser sessions are not configured")
		o.app.auth("oauth", report, err)
		return nil, err
	}
	r, err := o.newSessionReader(p, sess.AccessToken)
	if err != nil {
		o.app.auth("oauth", report, err)
		return nil, err
	}
	o.app.auth("oauth", report, nil)
	o.printOrg(cmd, p.OrgURL, "(profile "+o.profile+")")
	return o.debugWrap(newScopeGuard(r, name, needed[len(commandScopes[name]):]...)), nil
}

// printOrg prints the org every Okta-calling command talks to, as the first
// stdout line of text output. JSON, CSV and snapshot stdout stay untouched.
func (o *rootOptions) printOrg(cmd *cobra.Command, orgURL, via string) {
	o.orgURL = orgURL
	if o.output != outputText && o.output != outputTree {
		return
	}
	if f := cmd.Flags().Lookup("snapshot"); f != nil && f.Value.String() == "true" {
		return
	}
	w := cmd.OutOrStdout()
	if cmd.Annotations[annotationOrgStderr] == "true" {
		w = cmd.ErrOrStderr() // stdout stays clean for `| pbcopy` and $(...)
	}
	st := o.style()
	if cmd.Annotations[annotationOrgStderr] == "true" {
		st = o.styleErr()
	}
	fmt.Fprintln(w, st.dim("Org: "+orgURL+" "+via))
}

// savedSession loads the profile and its session without any network, browser
// or write.
func (o *rootOptions) savedSession(ctx context.Context) (auth.Profile, auth.Session, error) {
	return o.sessionFor(ctx, o.profiles, o.storeName())
}

// storeName is the Profile.Name of the selected profile ("" for default).
func (o *rootOptions) storeName() string {
	if o.profile == auth.DefaultProfileName {
		return ""
	}
	return o.profile
}

// loadProfile loads the selected profile and stamps its name.
func (o *rootOptions) loadProfile() (auth.Profile, error) {
	p, err := o.profiles.Load()
	if err == nil {
		p.Name = o.storeName()
	}
	return p, err
}

// sessionFor loads profile and session from store; name is Profile.Name.
func (o *rootOptions) sessionFor(ctx context.Context, store auth.ProfileStore, name string) (auth.Profile, auth.Session, error) {
	if store == nil || o.secrets == nil {
		return auth.Profile{}, auth.Session{}, auth.ErrNoProfile
	}
	p, err := store.Load()
	if err == nil {
		p.Name = name
	}
	if err != nil {
		return auth.Profile{}, auth.Session{}, err
	}
	if p.Outdated() {
		// Saved for the old, narrower scope set: never reused. `okt login`
		// upgrades it in place (no re-init).
		return p, auth.Session{}, auth.ErrOutdatedProfile
	}
	s, err := auth.LoadSession(ctx, o.secrets, p, o.clock())
	return p, s, err
}

// ---- commands -------------------------------------------------------------

var localInteractive = map[string]string{
	annotationReadOnly:    "true", // no Okta Management API mutation
	annotationLocalState:  "true",
	annotationInteractive: "true",
}

// addScopeUsage documents --add-scope on init and login.
const addScopeUsage = "first-time opt-in to one extra read-only scope: okta.policies.read (needed solely by `okt access check --policies`) or okta.devices.read (needed solely by `okt user psso`); never requested without it. Later `okt login` keeps it without the flag; `okt init` without the flag resets to the default scopes"

// parseAddScope accepts "" or one opt-in scope. Anything else is a usage error.
func parseAddScope(v string) (string, error) {
	if v == "" || containsString(auth.OptionalScopes, v) {
		return v, nil
	}
	return "", usageError{errors.New("unsupported --add-scope value: only " + strings.Join(auth.OptionalScopes, " or ") + " can be added, one at a time")}
}

func newInitCmd(opts *rootOptions) *cobra.Command {
	var org, clientID, addScope string
	cmd := &cobra.Command{
		Use:   "init [--org https://dev-123.okta.com] [--client-id <id>]",
		Short: "Set up and sign in once in a browser; human terminal only",
		Long: `Save a sign-in profile and open your browser once to sign in to Okta. Prompts
for the org URL and the client ID of an existing PUBLIC native Okta app (an
admin must have registered it: see docs/browser-login.md); --org and
--client-id skip the prompts. Nothing is saved unless the sign-in succeeds.

Only the non-secret profile (org, client ID, scope) is written to the user
config directory. The short-lived access token (read-only scopes okta.logs.read,
okta.users.read, okta.groups.read, okta.apps.read, okta.roles.read; no refresh token) goes to the OS secure store only (macOS Keychain or Linux Secret
Service); there is no plaintext fallback.

--add-scope opts in to one extra read-only scope: okta.policies.read, used only
by "okt access check --policies" (policy simulation), or okta.devices.read, used
only by "okt user psso". Add the second one later with "okt login"; without it the scope set and the
saved profile are exactly as before. Re-running init without the flag saves
the default scope set again.

Requires a terminal and text output. It never runs from CI, pipes or
--output json. It changes nothing in Okta.`,
		Args:        noLogsArgs,
		Annotations: localInteractive,
		RunE: func(cmd *cobra.Command, args []string) error {
			extra, err := parseAddScope(addScope)
			if err != nil {
				return err
			}
			if err := opts.requireInteractive(); err != nil {
				return err
			}
			in := bufio.NewReader(opts.stdin)
			if org == "" {
				if org, err = prompt(cmd.Context(), cmd, in, "Okta org URL (e.g. https://dev-123.okta.com): "); err != nil {
					return err
				}
			}
			if clientID == "" {
				if clientID, err = prompt(cmd.Context(), cmd, in, "Client ID of the native Okta app: "); err != nil {
					return err
				}
			}
			p, err := auth.NewProfile(strings.TrimSpace(org), strings.TrimSpace(clientID))
			if err != nil {
				return err
			}
			p.Name = opts.storeName()
			p.Scope = p.ScopeSet(extra)
			var prev *auth.Profile
			switch old, err := opts.loadProfile(); {
			case err == nil:
				prev = &old
			case errors.Is(err, auth.ErrNoProfile):
			default:
				// A damaged profile is never silently overwritten: see
				// "Recovery" in docs/browser-login.md.
				return err
			}
			return opts.signIn(cmd, p, prev, true)
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt init --help`")}
	})
	cmd.Flags().StringVar(&org, "org", "", "bare https Okta org URL (prompted if omitted)")
	cmd.Flags().StringVar(&clientID, "client-id", "", "client ID of the public native Okta app (prompted if omitted)")
	cmd.Flags().StringVar(&addScope, "add-scope", "", addScopeUsage)
	return cmd
}

func newLoginCmd(opts *rootOptions) *cobra.Command {
	var addScope string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in again with the saved profile (opens a browser); human terminal only",
		Long: `Renew the browser session for the profile saved by "okt init". It also
upgrades a profile saved by an older release (logs-only scope) to the current
scope set, without re-running init.

--add-scope opts this profile in to one extra read-only scope:
okta.policies.read, used only by "okt access check --policies", or
okta.devices.read, used only by "okt user psso". The profile keeps it on later
logins, next to one it already has. Without the flag a profile never gains it. Requires a terminal and
text output; never runs from CI, pipes or --output json.`,
		Args:        noLogsArgs,
		Annotations: localInteractive,
		RunE: func(cmd *cobra.Command, args []string) error {
			extra, err := parseAddScope(addScope)
			if err != nil {
				return err
			}
			if err := opts.requireInteractive(); err != nil {
				return err
			}
			if opts.profiles == nil {
				return auth.ErrNoProfile
			}
			p, err := opts.loadProfile()
			if errors.Is(err, auth.ErrNoProfile) {
				return fmt.Errorf("%w: run `okt init` first", auth.ErrNoProfile)
			}
			if err != nil {
				return err
			}
			// A legacy-scope profile is upgraded in place: same org and client,
			// new scope set, no re-init. The old session entry is removed.
			// An optional scope is only ever added by the explicit flag, and
			// kept once a profile has it.
			prev := p
			p.Scope = prev.ScopeSet(extra)
			return opts.signIn(cmd, p, &prev, prev.Outdated() || p.Scope != prev.Scope)
		},
	}
	cmd.Flags().StringVar(&addScope, "add-scope", "", addScopeUsage)
	return cmd
}

func newLogoutCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out locally: delete the saved browser session (profile is kept)",
		Long: `Remove the access token from the OS secure store. The profile stays, so
"okt login" works again. Idempotent: it succeeds when there was nothing to
remove. Local only: nothing is revoked in Okta (the token simply expires).`,
		Args:        noLogsArgs,
		Annotations: map[string]string{annotationReadOnly: "true", annotationLocalState: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			existed := false
			if opts.profiles != nil && opts.secrets != nil {
				p, err := opts.loadProfile()
				switch {
				case errors.Is(err, auth.ErrNoProfile):
				case err != nil:
					return err
				default:
					if existed, err = auth.DeleteSession(cmd.Context(), opts.secrets, p); err != nil {
						return err
					}
				}
			}
			res := struct {
				SignedOut      bool `json:"signed_out"`
				SessionExisted bool `json:"session_existed"`
			}{true, existed}
			return opts.print(cmd, res, func(w io.Writer) error {
				msg := "Signed out locally (no saved session was found). Nothing was revoked in Okta."
				if existed {
					msg = "Signed out locally: the saved session was deleted. Nothing was revoked in Okta."
				}
				_, err := fmt.Fprintln(w, msg)
				return err
			})
		},
	}
}

func (o *rootOptions) requireInteractive() error {
	if o.output != outputText || o.interactive == nil || !o.interactive() || o.profiles == nil || o.secrets == nil {
		return errNotInteractive
	}
	if o.ciMarker() {
		return errNotInteractive // explicit CI marker wins even under a PTY
	}
	return nil
}

// ciMarker reports an explicit CI marker (CI set to anything but ""/0/false).
func (o *rootOptions) ciMarker() bool {
	v, ok := o.lookupCI()
	v = strings.TrimSpace(v)
	return ok && !strings.EqualFold(v, "false") && v != "0" && v != ""
}

func (o *rootOptions) lookupCI() (string, bool) {
	if o.lookupEnv != nil {
		return o.lookupEnv("CI")
	}
	v := o.getenv("CI")
	return v, v != ""
}

// prompt reads one line, but returns as soon as ctx is cancelled (Ctrl+C):
// a blocked read must not keep the process alive. The reader goroutine is
// abandoned; the process exits right after.
func prompt(ctx context.Context, cmd *cobra.Command, in *bufio.Reader, label string) (string, error) {
	fmt.Fprint(cmd.ErrOrStderr(), label)
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() { l, err := in.ReadString('\n'); ch <- res{l, err} }()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		if r.err != nil && strings.TrimSpace(r.line) == "" {
			return "", usageError{errors.New("no input: pass --org and --client-id")}
		}
		return strings.TrimSpace(r.line), nil
	}
}

// signIn runs the browser flow and, only on success, stores the session and
// (for init) the profile. A failure leaves any previous profile and session
// as they were.
func (o *rootOptions) signIn(cmd *cobra.Command, p auth.Profile, prev *auth.Profile, saveProfile bool) error {
	ctx := cmd.Context()
	// Fail early, before the browser, if the config dir or the secure store
	// is unusable.
	if err := o.profiles.Preflight(); err != nil {
		return err
	}
	if _, err := o.secrets.Get(ctx, p.SecretKey()); err != nil && !errors.Is(err, auth.ErrSecretNotFound) {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return auth.ErrSecureStore
	}
	errw := cmd.ErrOrStderr()
	if o.envConfigPresent() {
		fmt.Fprintln(errw, "Note: OKTA_ORG_URL/OKTA_API_TOKEN are set; commands keep using them while they are set.")
	}
	fmt.Fprintf(errw, "Opening your browser to sign in to %s (scopes %s). Waiting up to %s; Ctrl+C cancels.\n",
		p.OrgURL, p.Scope, auth.DefaultLoginTimeout)

	sess, err := auth.Login(cmd.Context(), auth.LoginParams{
		Profile:    p,
		Browser:    o.browser,
		HTTPClient: o.httpClient,
		Listen:     o.listen,
		Now:        o.clock,
	})
	if err != nil {
		return err
	}
	if err := auth.SaveSession(ctx, o.secrets, p, sess); err != nil {
		return err
	}
	sameKey := prev != nil && prev.SecretKey() == p.SecretKey()
	if saveProfile && !sameKey { // an identical profile is never rewritten
		if err := o.profiles.Save(p); err != nil {
			_, _ = auth.DeleteSession(context.WithoutCancel(ctx), o.secrets, p) // new key: no orphan for an unsaved profile
			return fmt.Errorf("%w", auth.ErrProfileWrite)
		}
		if prev != nil {
			_, _ = auth.DeleteSession(context.WithoutCancel(ctx), o.secrets, *prev)
		}
	}
	if p.WithPolicies() && !sess.HasScope(auth.ScopePolicies) {
		fmt.Fprintln(errw, "Note: okta.policies.read was not granted (ask the Okta admin to grant it to the okt app); `okt access check --policies` will not work until it is.")
	}
	if p.OptedIn(auth.ScopeDevices) && !sess.HasScope(auth.ScopeDevices) {
		fmt.Fprintln(errw, "Note: okta.devices.read was not granted (ask the Okta admin to grant it to the okt app); `okt user psso` will not work until it is.")
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Signed in to %s. Session valid until %s (read-only scopes: %s).\n",
		p.OrgURL, sess.Expiry.Local().Format(time.RFC3339), strings.Join(sess.Scopes, ", "))
	return err
}

// ---- profile selection -----------------------------------------------------

const envProfile = "OKTOOL_PROFILE"

var errBadProfileName = usageError{errors.New("invalid profile name: want 1-32 characters of a-z, 0-9, '_' or '-', starting with a letter or digit")}

func (o *rootOptions) envValue(name string) string {
	if o.lookupEnv != nil {
		v, _ := o.lookupEnv(name)
		return v
	}
	if o.getenv == nil {
		return ""
	}
	return o.getenv(name)
}

// usesCredentials reports commands that pick a credential (SSWS env or a saved
// session): read commands, config and doctor.
func usesCredentials(cmd *cobra.Command) bool {
	name := commandName(cmd)
	if _, ok := commandScopes[name]; ok {
		return true
	}
	return name == "config" || name == "doctor" || name == "whoami"
}

// resolveProfile picks the profile: --profile wins over OKTOOL_PROFILE, no
// selection means "default". It runs before any command and never echoes the
// rejected value. It also points opts.profiles at the selected profile's file.
func (o *rootOptions) resolveProfile(cmd *cobra.Command) error {
	o.profile, o.profileExplicit, o.profileFromFile = auth.DefaultProfileName, false, false
	o.profileSource = profileSrcDefault
	name := ""
	switch f := cmd.Flags().Lookup("profile"); {
	case f != nil && f.Changed:
		name, o.profileExplicit = o.profileFlag, true
		o.profileSource = profileSrcFlag
	case o.envValue(envProfile) != "":
		name, o.profileExplicit = o.envValue(envProfile), true
		o.profileSource = profileSrcEnv
	case o.defaults.Profile != "" && o.defaultsErr == nil && cmd.Annotations[annotationLocalState] != "true" && !(usesCredentials(cmd) && o.envConfigPresent()):
		// From config.yaml: not an explicit selection, so SSWS env still wins
		// silently and no conflict is raised. init, login and logout write or
		// delete local state: they never take the file's profile.
		o.profile, o.profileFromFile = o.defaults.Profile, true
		o.profileSource = profileSrcFile
	}
	if o.profileExplicit {
		if !auth.ValidProfileName(name) {
			return errBadProfileName
		}
		o.profile = name
	}
	if all, _ := cmd.Flags().GetBool("all"); all && commandName(cmd) == "config" {
		if f := cmd.Flags().Lookup("profile"); f != nil && f.Changed {
			return usageError{errors.New("config --all lists every profile: do not combine it with --profile")}
		}
		return nil
	}
	if o.profileExplicit && usesCredentials(cmd) && o.envConfigPresent() {
		return usageError{errors.New("--profile/OKTOOL_PROFILE cannot be combined with OKTA_ORG_URL/OKTA_API_TOKEN")}
	}
	if o.profile != auth.DefaultProfileName && o.configDir != "" {
		o.profiles = auth.FileProfileStore{Path: auth.ProfilePath(o.configDir, o.profile)}
	}
	return nil
}

// withProfile adds --profile <name> to the `okt init|login` commands in s
// when a non-default profile is selected.
func (o *rootOptions) withProfile(s string) string {
	if o.profile == "" || o.profile == auth.DefaultProfileName {
		return s
	}
	for _, c := range []string{"login", "init"} {
		s = strings.ReplaceAll(s, "`okt "+c+"`", "`okt "+c+" --profile "+o.profile+"`")
	}
	return s
}

// noNamedProfileError: an explicitly selected profile has no saved sign-in.
// It stays MISSING_CONFIG but never suggests the SSWS variables, which cannot
// be combined with a selected profile. run() fills in the profile name.
type noNamedProfileError struct{}

func (noNamedProfileError) Error() string        { return "no saved profile; run `okt init`" }
func (noNamedProfileError) Is(target error) bool { return target == config.ErrMissingEnv }

const noNamedProfileHint = "Run `okt init` once in a terminal for this profile; `okt config --all` lists saved profiles."

// recoveryFix tells where the damaged profile file is, for the selected profile.
func (o *rootOptions) recoveryFix() string {
	file, init := "profile.json", "`okt init`"
	if o.profile != auth.DefaultProfileName {
		file, init = "profiles/"+o.profile+".json", "`okt init --profile "+o.profile+"`"
	}
	return "delete the " + file + " file in the oktool folder of your user config directory (it holds no secret), then run " + init + "; see \"Recovery\" in docs/browser-login.md"
}
