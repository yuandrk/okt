package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// Check statuses.
const (
	checkOK      = "ok"
	checkFail    = "fail"
	checkSkipped = "skipped"
)

// sswsScopesDetail is the skipped "scopes" detail for an SSWS token: it has no
// OAuth scopes, so the CLI cannot narrow it.
const sswsScopesDetail = "not OAuth scope-limited: an SSWS token has its owner's effective permissions, so use a dedicated read-only service identity"

const probeTimeout = 15 * time.Second

type doctorCheck struct {
	Name      string `json:"name"`
	Status    string `json:"status"` // ok | fail | skipped
	Detail    string `json:"detail,omitempty"`
	Fix       string `json:"fix,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"` // session check only

	// expiry is the exact session expiry for the renewal warning; never serialized.
	expiry time.Time

	// cat is the --debug token of the outcome: a stable error code for a
	// failed check, a fixed reason for a skipped one. Never serialized and
	// never built from tenant text.
	cat string
}

type doctorResult struct {
	OK       bool          `json:"ok"`
	AuthMode string        `json:"auth_mode"` // ssws_env | browser_session | none
	Checks   []doctorCheck `json:"checks"`
}

// probeAreas is the fixed probe order and each area's scope. A probe is one
// read request, so doctor sends at most len(probeAreas) requests.
var probeAreas = []struct{ area, scope string }{
	{okta.AreaUsers, scopeUsers},
	{okta.AreaGroups, scopeGroups},
	{okta.AreaApps, scopeApps},
	{okta.AreaLogs, scopeLogs},
	{okta.AreaRoles, scopeRoles},
}

// probeGuard keeps the invariant "a token can only reach endpoints whose scope
// it was granted" for doctor. doctor has no fixed required scope (it must run
// with a partial session to report what is missing), so instead of a
// per-command scope map each probe is checked against the scopes the session
// actually holds: a probe whose scope is not granted is refused before any
// request, and the check for that area is skipped anyway.
type probeGuard struct {
	p       okta.Prober
	granted map[string]bool
}

func (g probeGuard) ProbeRead(ctx context.Context, area string) error {
	for _, a := range probeAreas {
		if a.area == area && g.granted[a.scope] {
			return g.p.ProbeRead(ctx, area)
		}
	}
	return fmt.Errorf("%w: probe %s", errScopeNotDeclared, area)
}

func newDoctorCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check credentials, scopes and API reads; list fixes",
		Long: `Read-only readiness check. Checks, in order: config (which credential would be
used), session and scopes (browser sign-in only), then one minimal read request
per area (users, groups, apps, logs, roles) to prove the credential and the
admin role can really read it. Each check is ok, fail or skipped; a failed
check carries a "fix" for the human. It never refreshes, saves or deletes the
session, never opens a browser, and never prints data or tokens.

Exit 0: every check ok or skipped. Exit 1: some check failed (the report is the
result). Exit 2: okt itself failed.`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := opts.runDoctor(cmd.Context())
			if err != nil {
				return err
			}
			if perr := opts.print(cmd, res, func(w io.Writer) error { return printDoctor(w, res, opts.style()) }); perr != nil {
				return perr
			}
			for _, c := range res.Checks {
				if c.Name == "session" && c.Status == checkOK {
					opts.warnSessionExpiry(cmd.ErrOrStderr(), c.expiry)
				}
			}
			if !res.OK {
				return errProblemFound
			}
			return nil
		},
	}
}

func okCheck(name, detail string) doctorCheck {
	return doctorCheck{Name: name, Status: checkOK, Detail: detail}
}
func failCheck(name, detail, fix string) doctorCheck {
	return doctorCheck{Name: name, Status: checkFail, Detail: detail, Fix: fix}
}
func skipCheck(name, detail string) doctorCheck {
	return doctorCheck{Name: name, Status: checkSkipped, Detail: detail, cat: skipReason(detail)}
}

// withCat records the stable error code of a failed check for --debug.
func (c doctorCheck) withCat(code string) doctorCheck { c.cat = code; return c }

// skipReason maps the fixed skip texts to debug tokens; anything else is "other".
func skipReason(detail string) string {
	switch detail {
	case "config failed":
		return "config_failed"
	case "no active session":
		return "no_session"
	case "not used with an SSWS token":
		return "not_applicable"
	case sswsScopesDetail:
		return "ssws_not_scope_limited"
	case "scope not granted":
		return "scope_not_granted"
	case "credential rejected":
		return "credential_rejected"
	}
	return "other"
}

// doctorStep reports one check as it is added: name, status and a stable
// category or reason. Details, fixes, org URLs and profile names are never
// printed. Safe on a nil receiver (--debug off).
func (a *appDebug) doctorStep(c doctorCheck) {
	if a == nil {
		return
	}
	parts := []string{"step=" + dbgVal("doctor_"+strings.ReplaceAll(c.Name, ":", "_")), dbgKV("result", c.Status)}
	switch c.Status {
	case checkFail:
		cat := c.cat
		if cat == "" && strings.HasPrefix(c.Name, "access:") {
			cat = c.Detail // access checks carry an error code as their detail
		}
		category := "UNKNOWN"
		for _, spec := range errorSpecs {
			if spec.Code == cat {
				category = spec.Code
				break
			}
		}
		parts = append(parts, "category="+category)
	case checkSkipped:
		parts = append(parts, dbgKV("reason", c.cat))
	}
	a.emit(parts...)
}

// doctorScopes is the OAuth report of doctor: there is no fixed required
// scope (each probe needs only its own area's scope), so "required" lists the
// probe scopes and "missing" the ones the session lacks.
func doctorScopes(granted []string) *scopeReport {
	rep := &scopeReport{granted: knownOnly(granted)}
	for _, a := range probeAreas {
		rep.required = append(rep.required, a.scope)
	}
	sort.Strings(rep.required)
	for _, s := range rep.required {
		if !containsString(granted, s) {
			rep.missing = append(rep.missing, s)
		}
	}
	return rep
}

const (
	fixInit  = "run `okt init` (workstation) or set OKTA_ORG_URL and OKTA_API_TOKEN (CI)"
	fixLogin = "run `okt login` in a terminal"
)

// runDoctor runs the checks and adds --profile to the fix lines when a named
// profile is selected.
func (o *rootOptions) runDoctor(ctx context.Context) (doctorResult, error) {
	res, err := o.runDoctorChecks(ctx)
	for i := range res.Checks {
		res.Checks[i].Fix = o.withProfile(res.Checks[i].Fix)
	}
	return res, err
}

func (o *rootOptions) runDoctorChecks(ctx context.Context) (doctorResult, error) {
	if err := ctx.Err(); err != nil {
		return doctorResult{}, err // interrupted before starting: CANCELLED
	}
	res := doctorResult{AuthMode: "none"}
	dbg := appDebugFrom(ctx)
	add := func(c doctorCheck) {
		res.Checks = append(res.Checks, c)
		dbg.doctorStep(c)
	}
	finish := func() (doctorResult, error) {
		res.OK = true
		for _, c := range res.Checks {
			if c.Status == checkFail {
				res.OK = false
			}
		}
		return res, nil
	}
	skipRest := func(why string, names ...string) {
		for _, n := range names {
			add(skipCheck(n, why))
		}
	}
	accessNames := make([]string, 0, len(probeAreas))
	for _, a := range probeAreas {
		accessNames = append(accessNames, "access:"+a.area)
	}

	// 0. defaults: only when a config.yaml exists (or is broken), so the check
	// list is unchanged for everyone without one.
	switch {
	case o.defaultsErr != nil:
		add(failCheck("defaults", o.defaultsErr.Error(), "fix or delete "+defaultsPath(o.configDir)+"; see docs/configuration.md").withCat(codeInvalidConfig))
	case o.defaultsPresent:
		add(okCheck("defaults", defaultsFileName+" is valid"))
	}

	// 1. config: same decision as `okt config`.
	if o.envConfigPresent() {
		res.AuthMode = "ssws_env"
		cfg, err := config.Load(o.getenv)
		if err != nil {
			dbg.auth("ssws", nil, err)
			add(failCheck("config", classify(err).Code, "set both OKTA_ORG_URL (bare https org URL such as https://dev-123.okta.com) and OKTA_API_TOKEN, or unset both to use `okt init`").withCat(classify(err).Code))
			skipRest("config failed", append([]string{"session", "scopes"}, accessNames...)...)
			return finish()
		}
		dbg.auth("ssws", nil, nil)
		add(okCheck("config", "ssws_env, org "+cfg.OrgURL))
		add(skipCheck("session", "not used with an SSWS token"))
		add(skipCheck("scopes", sswsScopesDetail))
		r, err := o.reader()
		if err != nil {
			return res, err
		}
		prober, ok := r.(okta.Prober)
		if !ok {
			return res, errors.New("internal: reader cannot probe")
		}
		return probeAll(ctx, res, prober, false, nil)
	}

	p, sess, serr := o.savedSession(ctx)
	if serr != nil && (ctx.Err() != nil || errors.Is(serr, context.Canceled) || errors.Is(serr, context.DeadlineExceeded)) {
		return res, serr // interrupted while loading: a tool failure (CANCELLED), not a finding
	}
	switch {
	case errors.Is(serr, auth.ErrNoProfile):
		dbg.auth("none", nil, config.ErrMissingEnv)
		if o.profile != auth.DefaultProfileName {
			from := ""
			if o.profileFromFile {
				from = " (from " + defaultsFileName + ")"
			}
			add(failCheck("config", "no saved sign-in for profile "+o.profile+from, "run `okt init` (see `okt config --all` for saved profiles)").withCat(codeMissingConfig))
		} else {
			add(failCheck("config", "no credentials: OKTA_ORG_URL/OKTA_API_TOKEN are not set and there is no saved sign-in", fixInit).withCat(codeMissingConfig))
		}
		skipRest("config failed", append([]string{"session", "scopes"}, accessNames...)...)
		return finish()
	case serr == nil, errors.Is(serr, auth.ErrSessionExpired), errors.Is(serr, auth.ErrOutdatedProfile),
		errors.Is(serr, auth.ErrNoSession), errors.Is(serr, auth.ErrSecureStore):
		res.AuthMode = "browser_session"
		if serr != nil {
			dbg.auth("oauth", nil, serr) // session unusable: no scopes are known
		}
		detail := "browser_session, org " + p.OrgURL
		if o.profile != auth.DefaultProfileName {
			detail += ", profile " + o.profile
		}
		add(okCheck("config", detail))
	case errors.Is(serr, auth.ErrInvalidProfile):
		dbg.auth("none", nil, serr)
		add(failCheck("config", "the saved sign-in profile is damaged or unreadable (INVALID_CONFIG)",
			o.recoveryFix()).withCat(classify(serr).Code))
		skipRest("config failed", append([]string{"session", "scopes"}, accessNames...)...)
		return finish()
	default: // no user config directory, permission or I/O errors
		dbg.auth("none", nil, serr)
		add(failCheck("config", "profile store unavailable",
			"the user config directory cannot be read: check HOME and its permissions, or set OKTA_ORG_URL and OKTA_API_TOKEN").withCat(classify(serr).Code))
		skipRest("config failed", append([]string{"session", "scopes"}, accessNames...)...)
		return finish()
	}

	// 2. session
	switch {
	case serr == nil:
		c := okCheck("session", "active")
		c.ExpiresAt = sess.Expiry.UTC().Format(time.RFC3339)
		c.expiry = sess.Expiry
		add(c)
	case errors.Is(serr, auth.ErrSessionExpired):
		add(failCheck("session", "expired", fixLogin).withCat(classify(serr).Code))
	case errors.Is(serr, auth.ErrOutdatedProfile):
		add(failCheck("session", "outdated: saved by an older release with a narrower scope set", fixLogin+" (it upgrades the sign-in without re-init)").withCat(classify(serr).Code))
	case errors.Is(serr, auth.ErrNoSession):
		add(failCheck("session", "missing: profile saved but no session", fixLogin).withCat(classify(serr).Code))
	default:
		add(failCheck("session", "store_unavailable: the OS secure store is unavailable", "unlock or start the OS keyring (Linux needs secret-tool, package libsecret-tools), or set OKTA_ORG_URL and OKTA_API_TOKEN").withCat(classify(serr).Code))
	}
	if serr != nil {
		skipRest("no active session", append([]string{"scopes"}, accessNames...)...)
		return finish()
	}

	// 3. scopes
	granted := map[string]bool{}
	for _, s := range sess.Scopes {
		granted[s] = true
	}
	var missing []string
	for _, a := range probeAreas {
		if !granted[a.scope] {
			missing = append(missing, a.scope)
		}
	}
	if dbg != nil {
		dbg.auth("oauth", doctorScopes(sess.Scopes), nil)
	}
	// The optional policies scope is informational only: it never fails the
	// check and never adds a probe.
	optional := "optional " + scopePolicies + " granted"
	if !granted[scopePolicies] {
		optional = "optional " + scopePolicies + " not granted (--policies unavailable)"
	}
	if granted[scopeDevices] {
		optional += "; optional " + scopeDevices + " granted"
	} else {
		optional += "; optional " + scopeDevices + " not granted (user psso unavailable)"
	}
	if len(missing) == 0 {
		add(okCheck("scopes", "all "+fmt.Sprint(len(probeAreas))+" baseline read scopes granted; "+optional))
	} else {
		add(failCheck("scopes", "missing "+strings.Join(missing, ", ")+"; blocks: "+blockedCommands(missing)+"; "+optional,
			"ask the Okta admin to grant "+strings.Join(missing, ", ")+" to the okt app, then run `okt login`").withCat(codeInsufficientScope))
	}

	// 4. access, only through the per-area scope guard.
	if o.newSessionReader == nil {
		return res, errors.New("browser sessions are not configured")
	}
	r, err := o.newSessionReader(p, sess.AccessToken)
	if err != nil {
		return res, err
	}
	prober, ok := r.(okta.Prober)
	if !ok {
		return res, errors.New("internal: reader cannot probe")
	}
	return probeAll(ctx, res, probeGuard{p: prober, granted: granted}, true, granted)
}

// blockedCommands lists the commands that need any of the missing scopes.
func blockedCommands(missing []string) string {
	var cmds []string
	for name, scopes := range commandScopes {
		for _, sc := range scopes {
			if containsString(missing, sc) {
				cmds = append(cmds, name)
				break
			}
		}
	}
	sort.Strings(cmds)
	return strings.Join(cmds, ", ")
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// probeAll runs the access checks sequentially: at most one request per area.
func probeAll(ctx context.Context, res doctorResult, p okta.Prober, browser bool, granted map[string]bool) (doctorResult, error) {
	rejected := false
	dbg := appDebugFrom(ctx)
	add := func(c doctorCheck) {
		res.Checks = append(res.Checks, c)
		dbg.doctorStep(c)
	}
	for _, a := range probeAreas {
		name := "access:" + a.area
		switch {
		case browser && !granted[a.scope]:
			add(skipCheck(name, "scope not granted"))
			continue
		case rejected:
			add(skipCheck(name, "credential rejected"))
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		err := p.ProbeRead(pctx, a.area)
		cancel()
		if cerr := ctx.Err(); cerr != nil {
			return res, cerr // interrupted: a tool failure, not a finding
		}
		switch {
		case err == nil:
			add(okCheck(name, "read ok"))
		case errors.Is(err, errScopeNotDeclared), errors.Is(err, okta.ErrRequestBudgetExceeded), errors.Is(err, okta.ErrWaitBudgetExceeded):
			// A local stop is not a failed check: the remaining areas were never tried.
			return res, err
		case errors.Is(err, okta.ErrForbidden):
			add(failCheck(name, codeForbidden,
				fmt.Sprintf("Okta refused the %s read (HTTP 403), possibly because the credential's role or permissions do not include it; if your commands need %s, ask only for the minimum read access for it, otherwise leave it", a.area, a.area)))
		case errors.Is(err, okta.ErrUnauthorized):
			fix := "check OKTA_API_TOKEN (missing, revoked or expired?)"
			if browser {
				fix = fixLogin
			}
			add(failCheck(name, codeUnauthorized, fix))
			rejected = true
		default:
			add(failCheck(name, classify(err).Code, "check the network and the org URL, then retry later"))
		}
	}
	res.OK = true
	for _, c := range res.Checks {
		if c.Status == checkFail {
			res.OK = false
		}
	}
	return res, nil
}

// doctorRow maps a check status to the shared PASS / FAIL / SKIP vocabulary.
func doctorRow(status string) string {
	switch status {
	case checkOK:
		return rowPass
	case checkFail:
		return rowFail
	}
	return rowSkip
}

// printDoctor renders the readiness report with the same layout as `access
// check`. Details and fixes can carry org URLs and profile names, so they go
// through groupText; SGR wraps only sanitized text.
func printDoctor(w io.Writer, res doctorResult, st styler) error {
	overall := rowPass
	if !res.OK {
		overall = rowFail
	}
	head := st.newTable(w)
	head.row(st.headCell("AUTH MODE"), st.plainCell(groupText(res.AuthMode)))
	head.row(st.headCell("RESULT"), cell{text: overall, codes: resultRowCodes(overall)})
	if err := head.flush(); err != nil {
		return err
	}
	fmt.Fprintln(w)

	t := st.newTable(w)
	t.row(st.headCell("CHECK"), st.headCell("STATUS"), st.headCell("DETAILS"))
	for _, c := range res.Checks {
		status := doctorRow(c.Status)
		detail := groupText(c.Detail)
		if c.ExpiresAt != "" {
			detail += ", expires " + groupText(c.ExpiresAt)
		}
		t.row(st.plainCell(groupText(c.Name)), cell{text: status, codes: rowCode(status)}, st.plainCell(strings.TrimSpace(detail)))
	}
	if err := t.flush(); err != nil {
		return err
	}

	ft := st.newTable(w)
	hasFixes := false
	for _, c := range res.Checks {
		if c.Status == checkFail && c.Fix != "" {
			hasFixes = true
			ft.row(st.plainCell("  "+groupText(c.Name)), st.plainCell(groupText(c.Fix)))
		}
	}
	if hasFixes {
		st.heading(w, "FIXES")
		return ft.flush()
	}
	return nil
}
