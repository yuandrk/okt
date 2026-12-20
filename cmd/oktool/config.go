package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
)

// configResult is the JSON `result` of `config`. org_url and token_set are the
// original fields; the rest is additive and describes the browser-session mode.
type configResult struct {
	AuthMode  string   `json:"auth_mode"`         // ssws_env | browser_session
	Profile   string   `json:"profile,omitempty"` // browser_session: the selected profile name
	OrgURL    string   `json:"org_url"`
	TokenSet  bool     `json:"token_set"`                // SSWS token in the environment
	Scope     string   `json:"scope,omitempty"`          // requested scope set (non-secret)
	Granted   []string `json:"granted_scopes,omitempty"` // scopes the saved session was granted
	AppliesTo []string `json:"applies_to,omitempty"`     // commands that use this credential
	Session   string   `json:"session,omitempty"`        // active | expired | missing | store_unavailable
	ExpiresAt string   `json:"expires_at,omitempty"`
	Note      string   `json:"note,omitempty"`
	// Additive: the local defaults file (config.yaml) and the effective defaults.
	DefaultsFile string        `json:"defaults_file,omitempty"`
	Defaults     *defaultsInfo `json:"defaults,omitempty"`
}

// newConfigCmd checks that credentials are set up, without calling Okta.
func newConfigCmd(opts *rootOptions) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Show which credentials okt would use (secrets are never shown)",
		Long: `Show the active auth mode without calling Okta.

ssws_env: OKTA_ORG_URL and OKTA_API_TOKEN are set (CI and scripts). They take
precedence and serve every command. If either is set, both must be valid: a
saved browser session is never mixed in.
browser_session: neither variable is set and "okt init" saved a profile.
Its short-lived token (read-only scopes okta.logs.read, okta.users.read,
okta.groups.read, okta.apps.read, okta.roles.read) serves every read command; a
command whose scope the session was not granted fails with INSUFFICIENT_SCOPE.

The mode names the credential that would be chosen; it is not a readiness
check (the session may be expired: see session=).`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.defaultsErr != nil {
				return fmt.Errorf("%w (file: %s)", opts.defaultsErr, defaultsPath(opts.configDir))
			}
			if all {
				return opts.configAll(cmd)
			}
			if opts.envConfigPresent() {
				cfg, err := config.Load(opts.getenv)
				if err != nil {
					return err
				}
				res := configResult{AuthMode: "ssws_env", OrgURL: cfg.OrgURL, TokenSet: cfg.Token != ""}
				opts.fillDefaults(&res)
				return opts.print(cmd, res, func(w io.Writer) error {
					if _, err := fmt.Fprintf(w, "%s auth_mode=ssws_env\n", cfg); err != nil {
						return err
					}
					return opts.printDefaultsLine(w, res)
				})
			}
			p, sess, err := opts.savedSession(cmd.Context())
			if errors.Is(err, auth.ErrNoProfile) && opts.profileFromFile && opts.profile != auth.DefaultProfileName {
				return noNamedProfileError{}
			}
			if errors.Is(err, auth.ErrNoProfile) {
				_, err = config.Load(opts.getenv) // the usual MISSING_CONFIG error
				return err
			}
			res := configResult{AuthMode: "browser_session", Profile: opts.profile, OrgURL: p.OrgURL, Scope: p.Scope, AppliesTo: browserCommands(),
				Note: "This session serves every read command, each within its own required scopes (see describe)."}
			state, serr := sessionState(err)
			if serr != nil {
				return serr // damaged profile
			}
			res.Session = state
			opts.fillDefaults(&res)
			if err == nil {
				res.ExpiresAt, res.Granted = sess.Expiry.UTC().Format(time.RFC3339), sess.Scopes
			}
			if state == "outdated" {
				res.Note = opts.withProfile("Saved by an older release with a narrower scope set; run `okt login` to upgrade it (no re-init).")
			}
			return opts.print(cmd, res, func(w io.Writer) error {
				fmt.Fprintf(w, "auth_mode=browser_session profile=%s org_url=%s scope=%s session=%s", res.Profile, res.OrgURL, res.Scope, res.Session)
				if res.ExpiresAt != "" {
					fmt.Fprintf(w, " expires_at=%s", res.ExpiresAt)
				}
				if len(res.Granted) > 0 {
					fmt.Fprintf(w, " granted=%s", strings.Join(res.Granted, ","))
				}
				if _, err := fmt.Fprintln(w, "\n"+res.Note); err != nil {
					return err
				}
				return opts.printDefaultsLine(w, res)
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "list every saved profile (name, org_url, session state); local, no network; not with --profile")
	return cmd
}

// sessionState maps a savedSession error to the session= value. A nil state
// with a non-nil error means the profile itself is unusable.
func sessionState(err error) (string, error) {
	switch {
	case err == nil:
		return "active", nil
	case errors.Is(err, auth.ErrSessionExpired):
		return "expired", nil
	case errors.Is(err, auth.ErrOutdatedProfile):
		return "outdated", nil
	case errors.Is(err, auth.ErrNoSession):
		return "missing", nil
	case errors.Is(err, auth.ErrSecureStore):
		return "store_unavailable", nil
	}
	return "", err
}

type profileEntry struct {
	Name    string `json:"name"`
	OrgURL  string `json:"org_url,omitempty"`
	Session string `json:"session"` // active | expired | missing | outdated | store_unavailable | invalid_profile
}

// configAll lists the saved profiles without network. A damaged profile file
// is reported as session=invalid_profile and never stops the listing.
func (o *rootOptions) configAll(cmd *cobra.Command) error {
	if o.configDir == "" {
		return auth.ErrProfileWrite
	}
	names := append([]string{auth.DefaultProfileName}, auth.ProfileNames(o.configDir)...)
	entries := []profileEntry{}
	for _, n := range names {
		store := auth.FileProfileStore{Path: auth.ProfilePath(o.configDir, n)}
		stored := n
		if n == auth.DefaultProfileName {
			stored = ""
		}
		p, _, err := o.sessionFor(cmd.Context(), store, stored)
		if errors.Is(err, auth.ErrNoProfile) {
			continue
		}
		if ctxErr := cmd.Context().Err(); ctxErr != nil {
			return ctxErr
		}
		e := profileEntry{Name: n, OrgURL: p.OrgURL}
		state, serr := sessionState(err)
		if serr != nil {
			e = profileEntry{Name: n}
			state = "invalid_profile"
		}
		e.Session = state
		entries = append(entries, e)
	}
	res := struct {
		Profiles []profileEntry `json:"profiles"`
	}{entries}
	return o.print(cmd, res, func(w io.Writer) error {
		if len(entries) == 0 {
			_, err := fmt.Fprintln(w, "No saved profiles. Run `okt init` (add --profile <name> for another org).")
			return err
		}
		for _, e := range entries {
			org := e.OrgURL
			if org == "" {
				org = "-"
			}
			fmt.Fprintf(w, "profile=%s org_url=%s session=%s\n", e.Name, org, e.Session)
		}
		return nil
	})
}

// browserCommands lists the commands a browser session can serve: every
// command with a scope map.
func browserCommands() []string {
	out := make([]string, 0, len(commandScopes))
	for name := range commandScopes {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// fillDefaults adds the defaults file path and the effective defaults.
func (o *rootOptions) fillDefaults(res *configResult) {
	if o.configDir == "" {
		return
	}
	res.DefaultsFile = defaultsPath(o.configDir)
	d := o.effectiveDefaults()
	res.Defaults = &d
}

func (o *rootOptions) printDefaultsLine(w io.Writer, res configResult) error {
	if res.Defaults == nil {
		return nil
	}
	state := "absent"
	if o.defaultsPresent {
		state = "present"
	}
	_, err := fmt.Fprintf(w, "defaults_file=%s (%s) output=%s since=%s profile=%s\n", res.DefaultsFile, state, res.Defaults.Output, res.Defaults.Since, res.Defaults.Profile)
	return err
}
