package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

// Stable error codes. Agents branch on these, so never rename one; add new
// ones instead. `okt describe` lists them all.
const (
	codeUsage         = "USAGE"
	codeMissingConfig = "MISSING_CONFIG"
	codeInvalidConfig = "INVALID_CONFIG"
	codeNotFound      = "NOT_FOUND"
	codeAmbiguous     = "AMBIGUOUS"
	codeUnauthorized  = "UNAUTHORIZED"
	codeForbidden     = "FORBIDDEN"
	codeRateLimited   = "RATE_LIMITED"
	codeOktaAPI       = "OKTA_API_ERROR"
	codeLogPageLimit  = "LOG_PAGE_LIMIT"
	codeGroupTooLarge = "GROUP_TOO_LARGE"
	codeAppTooLarge   = "APP_TOO_LARGE"
	codeCancelled     = "CANCELLED"
	codeRequestBudget = "REQUEST_BUDGET_EXCEEDED"
	codeWaitBudget    = "WAIT_BUDGET_EXCEEDED"
	codePolicyQuery   = "POLICY_SIMULATION_QUERY"
	codeUpdateCheck   = "UPDATE_CHECK_FAILED"

	codeInsufficientScope   = "INSUFFICIENT_SCOPE"
	codeLoginRequired       = "LOGIN_REQUIRED"
	codeInteractiveRequired = "INTERACTIVE_REQUIRED"
	codeLoginFailed         = "LOGIN_FAILED"
	codeLocalStore          = "LOCAL_STORE_ERROR"
	codeInternal            = "INTERNAL"
)

type errorSpec struct {
	Code    string `json:"code"`
	Meaning string `json:"meaning"`
	Hint    string `json:"hint"`
}

// errorSpecs is the single source of truth for codes, used by classify and
// by `okt describe`.
var errorSpecs = []errorSpec{
	{codeUsage, "Bad command, arguments or flags.", "Run `okt describe -o json` to see valid commands and flags."},
	{codeMissingConfig, "No credentials: OKTA_ORG_URL / OKTA_API_TOKEN are not both set and there is no saved browser sign-in.", "CI and scripts: set both OKTA_ORG_URL and OKTA_API_TOKEN. On a workstation: run `okt init` once in a terminal."},
	{codeInvalidConfig, "OKTA_ORG_URL, the org or client ID given to init, or the saved sign-in profile is invalid, or the local defaults file config.yaml is invalid.", "Use a bare https org URL such as https://dev-123.okta.com (no path, no /admin); re-run `okt init` for a damaged profile; fix or delete config.yaml (see docs/configuration.md)."},
	{codeNotFound, "The user, app or assignment does not exist.", "Check the ID or login; logins are exact, not fuzzy."},
	{codeAmbiguous, "The name matched several objects, or an app label had only prefix matches (even one) and no exact match.", "Pick one from error.details.candidates and retry with its ID."},
	{codeUnauthorized, "Okta rejected the token (HTTP 401).", "SSWS token (CI): it is missing, revoked or expired; create a new one. Browser session (no env vars): run `okt login`."},
	{codeForbidden, "The token lacks permission (HTTP 403).", "SSWS API token (CI): it is not OAuth scope-limited and has the effective permissions of its owner. Use a dedicated non-personal read-only service identity (never Super Admin) and, if this command's data is needed, ask only for the minimum read access for that area (users, groups, apps, admin role assignments; the System Log for logs failures, logs changes and event). No single role is guaranteed to cover every command. Browser session: the okta.*.read scopes are only a ceiling; the signed-in admin also needs the matching admin permissions in Okta."},
	{codeRateLimited, "Okta rate limit hit (HTTP 429).", "Wait until reset if known; otherwise use bounded backoff before retrying."},
	{codeOktaAPI, "Okta returned an unexpected error or could not be reached.", "Retry later; check network and org URL."},
	{codeLogPageLimit, "The System Log query used its whole budget of 10 pages on short or empty pages before finishing; no results are returned.", "Narrow --since (or retry later) and run again; this is not an outage."},
	{codeGroupTooLarge, "The group exceeds the 10000-member snapshot cap; no snapshot written.", "Snapshot a smaller group or ask to raise the cap; this is not an outage."},
	{codeAppTooLarge, "The app has more than 2000 assigned users, so `app unused` cannot decide who is unused; nothing is returned.", "Use `app members` to page through assignments, or narrow the question; this is not an outage."},
	{codePolicyQuery, "`access check --policies` could not build a valid simulation request (for example an app or user ID was malformed). No simulation request was sent.", "Use plain `okt access check` for the verdict; the policy simulation is not available for this user. Do not retry."},
	{codeRequestBudget, "The local request budget stopped the next Management API attempt. The result is incomplete, not a finding.", "Narrow the query or review --max-requests before rerunning. This is not an Okta rate limit."},
	{codeWaitBudget, "The next retry delay would exceed the local wait budget. The result is incomplete, not a finding.", "Review --max-wait before rerunning. It limits scheduled retry delays, not elapsed time."},
	{codeUpdateCheck, "`okt update` could not read the latest release from GitHub: the GitHub CLI (gh) is missing, not signed in to github.com, failed or timed out (10s), or returned something that is not a vMAJOR.MINOR.PATCH tag. Nothing was changed or installed.", "Install gh and run `gh auth login --hostname github.com` with access to the repository, then retry. Okta settings are not involved."},
	{codeCancelled, "Interrupted or timed out.", "Check why the operation stopped before retrying."},
	{codeInsufficientScope, "The saved browser session was not granted a scope this command needs (error.message names it). Nothing was sent to Okta.", "Tell the human: ask the Okta admin to grant the named scope to the okt app, then run `okt login`. Do not retry; CI can set OKTA_ORG_URL and OKTA_API_TOKEN instead."},
	{codeLoginRequired, "No usable saved browser session (never signed in, expired, removed, or saved by an older release with a narrower scope set) and no CI credentials in the environment.", "Run `okt login` in an interactive terminal (first time: `okt init`); it also upgrades an older saved sign-in without re-init. Scripts and CI should set OKTA_ORG_URL and OKTA_API_TOKEN instead."},
	{codeInteractiveRequired, "init and login open a browser and need a human at a terminal with text output; this run is non-interactive or uses --output json.", "Run the command yourself in a terminal without --output json."},
	{codeLoginFailed, "Browser sign-in did not complete (denied, cancelled, timed out, callback port busy, no browser, or the token response was rejected).", "Retry `okt login`. Check that the Okta app is a native public app with redirect http://127.0.0.1:8765/callback, the five okta.*.read scopes granted (logs, users, groups, apps, roles), and you are assigned to it. See docs/browser-login.md."},
	{codeLocalStore, "The OS secure store (Keychain / Secret Service) or the local profile file is unavailable or refused the operation. oktool never falls back to plaintext.", "Check that you own the profile directory and only you can write to it. Unlock or start the keyring (Linux needs secret-tool, package libsecret-tools) and retry; on headless hosts use OKTA_ORG_URL and OKTA_API_TOKEN."},
	{codeInternal, "Bug in oktool.", "Report it with the command you ran (never the token)."},
}

func hintFor(code string) string {
	for _, s := range errorSpecs {
		if s.Code == code {
			return s.Hint
		}
	}
	return ""
}

// usageError marks mistakes in how oktool was called.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// hintedError carries its own hint, used instead of the static hint of the
// error's code. The code is still the one classify derives from the cause.
type hintedError struct {
	err  error
	hint string
}

func (e hintedError) Error() string { return e.err.Error() }
func (e hintedError) Unwrap() error { return e.err }

// ambiguousError carries the candidates so an agent can choose and retry.
type ambiguousError struct {
	what       string
	query      string
	candidates any
}

func (e ambiguousError) Error() string {
	return fmt.Sprintf("%s %q is ambiguous: several matches, or only prefix matches and no exact match; select one by ID", e.what, e.query)
}

// classify maps any error to a stable code.
func classify(err error) output.Error {
	var code string
	var details any
	var ue usageError
	var ae ambiguousError
	var se insufficientScopeError
	switch {
	case errors.As(err, &ue):
		code = codeUsage
	case errors.As(err, new(updateCheckError)):
		code = codeUpdateCheck
	case errors.As(err, &ae):
		code = codeAmbiguous
		details = map[string]any{"candidates": ae.candidates}
	case errors.Is(err, errNotInteractive):
		code = codeInteractiveRequired
	case errors.As(err, &se):
		code = codeInsufficientScope
	case errors.Is(err, auth.ErrNoProfile), errors.Is(err, auth.ErrNoSession), errors.Is(err, auth.ErrSessionExpired), errors.Is(err, auth.ErrOutdatedProfile):
		code = codeLoginRequired
	case errors.Is(err, auth.ErrInvalidProfile), errors.As(err, new(defaultsError)):
		code = codeInvalidConfig
	case errors.Is(err, auth.ErrSecureStore), errors.Is(err, auth.ErrProfileWrite):
		code = codeLocalStore
	case errors.Is(err, auth.ErrLoginDenied), errors.Is(err, auth.ErrLoginFailed), errors.Is(err, auth.ErrLoginTimeout),
		errors.Is(err, auth.ErrBrowser), errors.Is(err, auth.ErrCallbackBusy):
		code = codeLoginFailed
	case errors.Is(err, config.ErrMissingEnv):
		code = codeMissingConfig
	case errors.Is(err, config.ErrInvalidURL):
		code = codeInvalidConfig
	case errors.Is(err, okta.ErrNotFound):
		code = codeNotFound
	case errors.Is(err, okta.ErrUnauthorized):
		code = codeUnauthorized
	case errors.Is(err, okta.ErrForbidden):
		code = codeForbidden
	case errors.Is(err, okta.ErrRequestBudgetExceeded):
		code = codeRequestBudget
	case errors.Is(err, okta.ErrWaitBudgetExceeded):
		code = codeWaitBudget
	case errors.Is(err, okta.ErrRateLimited):
		code = codeRateLimited
	case errors.Is(err, okta.ErrLogPageBudget):
		code = codeLogPageLimit
	case errors.Is(err, okta.ErrAppTooLarge):
		code = codeAppTooLarge
	case errors.Is(err, okta.ErrGroupTooLarge):
		code = codeGroupTooLarge
	case errors.Is(err, okta.ErrPolicySimulationQuery):
		code = codePolicyQuery
	case errors.Is(err, okta.ErrAPI):
		code = codeOktaAPI
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		code = codeCancelled
	default:
		code = codeInternal
	}
	hint := hintFor(code)
	var he hintedError
	if errors.As(err, &he) {
		hint = he.hint
	}
	return output.Error{Code: code, Message: err.Error(), Hint: hint, Details: details}
}
