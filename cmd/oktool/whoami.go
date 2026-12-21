package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// whoamiIdentity is the signed-in user as Okta reports it for /users/me.
type whoamiIdentity struct {
	ID          string `json:"id"`
	Login       string `json:"login"`
	DisplayName string `json:"display_name,omitempty"`
	Status      string `json:"status"`
}

// whoamiResult is the JSON `result` of `whoami`. Part of the contract.
type whoamiResult struct {
	AuthMode  string          `json:"auth_mode"`         // ssws_env | browser_session
	Profile   string          `json:"profile,omitempty"` // browser_session only
	OrgURL    string          `json:"org_url"`
	Session   string          `json:"session,omitempty"` // browser_session: active | expired | missing | outdated | store_unavailable
	ExpiresAt string          `json:"expires_at,omitempty"`
	Scopes    []string        `json:"scopes"`
	Identity  *whoamiIdentity `json:"identity"` // null when unknown
	// IdentityUnknownReason is an error code (INSUFFICIENT_SCOPE,
	// LOGIN_REQUIRED, FORBIDDEN, ...) when identity is null.
	IdentityUnknownReason string `json:"identity_unknown_reason,omitempty"`
	Fix                   string `json:"fix,omitempty"`

	expiry time.Time // exact expiry for the renewal warning; never serialized
}

func newWhoamiCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the profile, org, user, scopes and session expiry in use",
		Long: `One short answer to "who am I signed in as?". The local part (auth mode,
profile, org URL, session state and expiry, granted scopes) needs no network.
The identity is one best-effort request, GET /api/v1/users/me, made with the
saved session (or the SSWS token's owner). It needs okta.users.read; Okta does
not document which scope authorizes /users/me for an OAuth token, so a 401,
403 or 404 is reported as identity unknown with a reason code, never as a
failure.

Exit 0 whenever the local part could be read, even if the session expired or the
identity is unknown (whoami reports; "okt doctor" diagnoses). Exit 2 when
nothing is configured. An expired or missing session makes no network call.
It never refreshes, saves or deletes the session, never opens a browser and
never prints a token.`,
		Example: `  okt whoami
  okt whoami -o json --profile prod`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := opts.runWhoami(cmd.Context())
			if err != nil {
				return err
			}
			if perr := opts.print(cmd, res, func(w io.Writer) error { return printWhoami(w, res, opts.clock()) }); perr != nil {
				return perr
			}
			opts.warnSessionExpiry(cmd.ErrOrStderr(), res.expiry)
			return nil
		},
	}
}

func (o *rootOptions) runWhoami(ctx context.Context) (whoamiResult, error) {
	if err := ctx.Err(); err != nil {
		return whoamiResult{}, err
	}
	dbg := appDebugFrom(ctx)
	if o.envConfigPresent() {
		cfg, err := config.Load(o.getenv)
		if err != nil {
			dbg.auth("ssws", nil, err)
			return whoamiResult{}, err
		}
		dbg.auth("ssws", nil, nil)
		res := whoamiResult{AuthMode: "ssws_env", OrgURL: cfg.OrgURL, Scopes: []string{}}
		r, err := o.newReader(cfg)
		if err != nil {
			return res, err
		}
		return o.whoamiIdentity(ctx, res, r)
	}
	p, sess, serr := o.savedSession(ctx)
	if serr != nil && (ctx.Err() != nil || errors.Is(serr, context.Canceled) || errors.Is(serr, context.DeadlineExceeded)) {
		return whoamiResult{}, serr
	}
	if errors.Is(serr, auth.ErrNoProfile) {
		if o.profileExplicit && o.profile != auth.DefaultProfileName {
			dbg.auth("none", nil, noNamedProfileError{})
			return whoamiResult{}, noNamedProfileError{}
		}
		_, err := config.Load(o.getenv) // the usual MISSING_CONFIG error, like `config`
		dbg.auth("none", nil, err)
		return whoamiResult{}, err
	}
	state, err := sessionState(serr)
	if err != nil {
		dbg.auth("oauth", nil, err)
		return whoamiResult{}, err // damaged profile or unreadable store
	}
	res := whoamiResult{AuthMode: "browser_session", Profile: o.profile, OrgURL: p.OrgURL, Session: state, Scopes: []string{}}
	if serr != nil {
		dbg.auth("oauth", nil, serr) // local part only: no session, no scopes, no request
		dbg.emit("step=whoami_identity", "result=skipped", "reason=no_session")
		res.IdentityUnknownReason = classify(serr).Code
		if state == "store_unavailable" {
			res.Fix = "unlock or start the OS keyring, or set OKTA_ORG_URL and OKTA_API_TOKEN"
		} else {
			res.Fix = o.withProfile(fixLogin)
		}
		return res, nil
	}
	res.ExpiresAt = sess.Expiry.UTC().Format(time.RFC3339)
	res.expiry = sess.Expiry
	if sess.Scopes != nil {
		res.Scopes = sess.Scopes
	}
	// Only the identity read needs a scope (okta.users.read); the local part
	// (mode, profile, org, session, scopes) needs none.
	if dbg != nil {
		dbg.auth("oauth", &scopeReport{required: []string{scopeUsers}, granted: knownOnly(sess.Scopes), missing: whoamiMissing(sess)}, nil)
	}
	if !sess.HasScope(scopeUsers) {
		dbg.emit("step=whoami_identity", "result=skipped", "reason=insufficient_scope")
		res.IdentityUnknownReason = codeInsufficientScope
		res.Fix = "ask the Okta admin to grant " + scopeUsers + " to the okt app, then run " + o.withProfile("`okt login`")
		return res, nil
	}
	if o.newSessionReader == nil {
		return res, errors.New("browser sessions are not configured")
	}
	r, err := o.newSessionReader(p, sess.AccessToken)
	if err != nil {
		return res, err
	}
	// The token can reach only the users endpoints (okta.users.read).
	return o.whoamiIdentity(ctx, res, scopeGuard{Reader: r, allowed: map[string]bool{scopeUsers: true}})
}

// whoamiIdentity does the one best-effort /users/me request.
func (o *rootOptions) whoamiIdentity(ctx context.Context, res whoamiResult, r okta.Reader) (whoamiResult, error) {
	dbg := appDebugFrom(ctx)
	u, err := r.GetUser(ctx, "me")
	if cerr := ctx.Err(); cerr != nil {
		return res, cerr
	}
	switch {
	case err == nil:
		dbg.emit("step=whoami_identity", "result=ok")
		res.Identity = &whoamiIdentity{ID: u.ID, Login: u.Login, DisplayName: u.DisplayName, Status: u.Status}
	case errors.Is(err, errScopeNotDeclared):
		return res, err
	default:
		// Only an answer from Okta (HTTP status) means "identity unknown".
		// Transport, decode and internal errors are tool errors (exit 2).
		var ae *okta.APIError
		if !errors.As(err, &ae) || ae.StatusCode == 0 {
			dbg.emit("step=whoami_identity", "result=fail", dbgKV("category", errCategory(err)))
			return res, err
		}
		res.IdentityUnknownReason = classify(err).Code
		dbg.emit("step=whoami_identity", "result=unknown", dbgKV("category", res.IdentityUnknownReason))
	}
	return res, nil
}

func printWhoami(w io.Writer, res whoamiResult, now time.Time) error {
	who := "identity unknown"
	if id := res.Identity; id != nil {
		who = groupText(id.Login) + " (" + groupText(id.ID) + ")"
		if id.DisplayName != "" {
			who += ", " + groupText(id.DisplayName)
		}
		if id.Status != "" && id.Status != "ACTIVE" {
			who += ", status " + groupText(id.Status)
		}
	}
	cred := "SSWS token (OKTA_API_TOKEN)"
	if res.AuthMode == "browser_session" {
		cred = "profile " + groupText(res.Profile) + ", browser session " + groupText(res.Session)
		if t, err := time.Parse(time.RFC3339, res.ExpiresAt); err == nil {
			if d := t.Sub(now); d > 0 {
				cred += " expires in " + humanDuration(d)
			} else {
				cred = "profile " + groupText(res.Profile) + ", browser session expired"
			}
		}
	}
	fmt.Fprintf(w, "%s on %s, %s\n", who, groupText(res.OrgURL), cred)
	if res.AuthMode == "browser_session" {
		scopes := "none"
		if len(res.Scopes) > 0 {
			scopes = groupText(strings.Join(res.Scopes, " "))
		}
		fmt.Fprintf(w, "scopes: %s\n", scopes)
	}
	if res.Identity == nil {
		fmt.Fprintf(w, "identity unknown: %s\n", groupText(res.IdentityUnknownReason))
	}
	if res.Fix != "" {
		fmt.Fprintf(w, "fix: %s\n", groupText(res.Fix))
	}
	return nil
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	case d >= time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return "<1m"
}

// whoamiMissing is okta.users.read when the session lacks it (nil otherwise).
func whoamiMissing(sess auth.Session) []string {
	if sess.HasScope(scopeUsers) {
		return nil
	}
	return []string{scopeUsers}
}
