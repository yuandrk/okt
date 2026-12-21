package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/why"
)

// Verdicts. NO_BLOCKERS_FOUND is deliberately not "ALLOWED": sign-on
// policies, network zones and device rules are not checked (yet).
// INCONCLUSIVE: no confirmed blocker, but some data was missing or unknown.
const (
	verdictBlocked      = "BLOCKED"
	verdictInconclusive = "INCONCLUSIVE"
	verdictNoBlocker    = "NO_BLOCKERS_FOUND"
)

// whyResult is the JSON `result` of `why`. Part of the contract.
type whyResult struct {
	Verdict    string         `json:"verdict"`
	User       okta.User      `json:"user"`
	App        okta.App       `json:"app"`
	ViaGroups  []okta.Group   `json:"via_groups"` // groups that grant the app
	Assessment why.Assessment `json:"assessment"`
	// Policies is present only with --policies: opt-in evidence, never part
	// of the verdict. Absent (omitted from JSON) otherwise.
	Policies *whyPolicies `json:"policy_simulation,omitempty"`
}

// whyPolicies is the --policies evidence. Okta's evaluated/matched policies
// are NOT an access decision and say nothing certain about a real sign-in.
type whyPolicies struct {
	Kind        string                  `json:"kind"` // always "evidence_only"
	Supplied    simulationContext       `json:"supplied_context"`
	NotSupplied []string                `json:"not_supplied"`
	Limitations []string                `json:"limitations"`
	Evaluations []okta.PolicyEvaluation `json:"evaluations"`
}

// simulationContext is exactly what was sent to Okta. GroupIDs is always the
// empty list: Okta rejects group IDs together with a user, so none are sent.
// The field stays for JSON compatibility.
type simulationContext struct {
	UserID   string   `json:"user_id"`
	AppID    string   `json:"app_id"`
	GroupIDs []string `json:"group_ids"`
}

var simulationNotSupplied = []string{"group_ids", "ip_address", "network_zones", "device", "risk"}

var simulationLimitations = []string{
	"Only the user and app above were supplied (no group IDs: Okta does not accept them together with a user); IP address, network zones, device and risk are unknown to okt, so rules that depend on them may be reported as unmatched or undefined.",
	"A policy or rule that Okta evaluated or matched is not proof that access is granted, and unmatched is not proof that it is denied; this is evidence, not a prediction of a real sign-in.",
	"The verdict, reason codes and exit code come from user, app, assignment and MFA facts only; the simulation never changes them.",
}

// newAccessCmd is the help-only parent of `access check`.
func newAccessCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "access",
		Short:       "Diagnose Okta access",
		Long:        `Use "okt access check <user> <app>" to check for access blockers on one app.`,
		Args:        shortcutArgs("access"),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.output == outputJSON {
				return usageError{fmt.Errorf("missing subcommand: use okt access check <user> <app>")}
			}
			return cmd.Help()
		},
	}
	cmd.AddCommand(newAccessCheckCmd(opts))
	return cmd
}

// newAccessCheckCmd is the canonical `okt access check <user> <app>`.
func newAccessCheckCmd(opts *rootOptions) *cobra.Command {
	return newAccessCheckLikeCmd(opts, "check", false)
}

// newWhyCmd is the hidden legacy `okt why <user> <app>`: the same handler as
// `access check`; only the command name in JSON and the scope key differ.
func newWhyCmd(opts *rootOptions) *cobra.Command {
	return newAccessCheckLikeCmd(opts, "why", true)
}

// newAccessCheckLikeCmd builds one handler for both names so they cannot drift.
func newAccessCheckLikeCmd(opts *rootOptions, name string, hidden bool) *cobra.Command {
	var policies bool
	cmd := &cobra.Command{
		Use:    name + " <user> <app>",
		Hidden: hidden,
		Short:  "Check for blockers to a user's access to an app",
		Long: `Check for access blockers. This is not a sign-in test.

<user> is an Okta user ID, login or login shortname.
<app> is an app ID (0oa...) or the app's label (case-insensitive exact match).

Checks user status, app status, assignment (direct or via which group) and
enrolled MFA factors. Verdict BLOCKED (confirmed blocker), INCONCLUSIVE
(missing or unknown data) or NO_BLOCKERS_FOUND. Exit code 1 for BLOCKED and
INCONCLUSIVE: a script must not treat "don't know" as "OK".

--policies (opt-in, text or json only) adds Okta's policy simulation as
evidence: one read-only POST /api/v1/policies/simulate with the user as
context (group IDs, IP, network zones, device and risk are not supplied; Okta
rejects group IDs together with a user). It needs the scope okta.policies.read
(browser sessions: opt in once with "okt login --add-scope okta.policies.read")
and an org where Okta offers policy simulation. Matched or evaluated is NOT
"access granted". The simulation does not change the verdict or modify Okta.
If it fails, the command exits 2 without a partial verdict, even when the
verdict would have been BLOCKED.`,
		Example: `  okt access check alice@example.com Slack
  okt access check alice@example.com 0oa1abcd2EFGH3ij4k5 -o json
  okt access check alice@example.com Slack --policies`,
		Args:        usageArgs(cobra.ExactArgs(2)),
		Annotations: readOnlyViews,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Reject blank refs before any Okta call (a blank app query could list
			// every app). Non-empty refs are used as given, never trimmed.
			for i, name := range []string{"user", "app"} {
				if strings.TrimSpace(args[i]) == "" {
					return usageError{fmt.Errorf("%s must not be empty or blank", name)}
				}
			}
			if policies && (opts.output == outputMermaid || opts.output == outputTree) {
				return usageError{errors.New("--policies supports only text and json output, not mermaid or tree")}
			}
			r, err := opts.commandReader(cmd) // --policies: scope preflight, before any Okta call
			if err != nil {
				return err
			}
			var sim okta.PolicySimulator
			if policies {
				var ok bool
				if sim, ok = r.(okta.PolicySimulator); !ok {
					return errors.New("internal: reader cannot simulate policies")
				}
			}
			res, err := explain(cmd.Context(), r, args[0], args[1])
			if err != nil {
				return err
			}
			if policies {
				// Any failure returns before output: no partial result.
				res.Policies, err = simulatePolicies(withStep(cmd.Context(), "policy_simulation"), sim, res)
				appDebugFrom(cmd.Context()).step("policy_simulation", err)
				if err != nil {
					return err
				}
			}
			var perr error
			switch opts.output {
			case outputMermaid:
				perr = writeWhyMermaid(cmd.OutOrStdout(), res)
			case outputTree:
				perr = writeWhyTree(cmd.OutOrStdout(), res, opts.style())
			default:
				perr = opts.print(cmd, res, func(w io.Writer) error { return printWhyText(w, res, opts.style()) })
			}
			if perr != nil {
				return perr
			}
			if res.Verdict != verdictNoBlocker {
				return errProblemFound
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&policies, "policies", false, "add Okta policy simulation as evidence (opt-in; needs okta.policies.read and an org that offers it; text or json only; never changes the verdict)")
	return cmd
}

// simulatePolicies runs the one read-only simulation with the effective
// context: the resolved user and the app. No group IDs are sent.
func simulatePolicies(ctx context.Context, sim okta.PolicySimulator, res whyResult) (*whyPolicies, error) {
	out, err := sim.GetPolicySimulation(ctx, okta.PolicySimulationQuery{AppID: res.App.ID, UserID: res.User.ID})
	if err != nil {
		return nil, simulationError(err)
	}
	return &whyPolicies{
		Kind:        "evidence_only",
		Supplied:    simulationContext{UserID: res.User.ID, AppID: res.App.ID, GroupIDs: []string{}},
		NotSupplied: simulationNotSupplied,
		Limitations: simulationLimitations,
		Evaluations: out.Evaluations,
	}, nil
}

const simulationUnavailableHint = "Okta did not accept the simulation request. Possible causes: the org does not offer policy simulation (for example Okta Classic), the token lacks okta.policies.read or admin permission, or the app cannot be simulated. This error alone does not show which engine the org uses; run plain `okt access check` for the verdict."

// simulationError explains a rejected simulation without asserting why: a
// generic 400/403/404/405/501 never proves the org is Classic.
func simulationError(err error) error {
	var ae *okta.APIError
	if errors.As(err, &ae) {
		switch ae.StatusCode {
		case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			return hintedError{err, simulationUnavailableHint}
		}
	}
	return err
}

// explain gathers facts from Okta and hands them to the pure why.Evaluate.
// All I/O lives here; all judgement lives in internal/why.
func explain(ctx context.Context, r okta.Reader, userRef, appRef string) (whyResult, error) {
	dbg := appDebugFrom(ctx)
	user, err := r.GetUser(withStep(ctx, "resolve_user"), userRef)
	if err != nil {
		return whyResult{}, err
	}
	app, err := resolveApp(withStep(ctx, "resolve_app"), r, appRef)
	dbg.step("resolve_app", err)
	if err != nil {
		return whyResult{}, err
	}

	direct, groupAssigned := false, false
	a0, aerr := r.GetAppAssignment(withStep(ctx, "assignment"), app.ID, user.ID)
	dbg.whyAssignment(aerr, a0.Scope)
	switch a, err := a0, aerr; {
	case errors.Is(err, okta.ErrNotFound):
		// not assigned at all: fine, Evaluate will say NOT_ASSIGNED
	case err != nil:
		return whyResult{}, err
	default:
		direct = a.Scope == okta.ScopeUser
		groupAssigned = a.Scope == okta.ScopeGroup
	}

	userGroups, err := r.ListUserGroups(withStep(ctx, "user_groups"), user.ID)
	if err != nil {
		return whyResult{}, err
	}
	appGroups, err := r.ListAppGroups(withStep(ctx, "app_groups"), app.ID)
	if err != nil {
		return whyResult{}, err
	}
	factors, err := r.ListFactors(withStep(ctx, "factors"), user.ID)
	if err != nil {
		return whyResult{}, err
	}

	facts := why.Facts{
		UserStatus:     user.Status,
		AppStatus:      app.Status,
		AppName:        app.Name,
		DirectAssigned: direct,
		GroupAssigned:  groupAssigned,
		UserGroupIDs:   groupIDs(userGroups),
		AppGroupIDs:    groupIDs(appGroups),
	}
	for _, f := range factors {
		facts.FactorStatuses = append(facts.FactorStatuses, f.Status)
	}
	a := why.Evaluate(facts)

	res := whyResult{Verdict: verdictNoBlocker, User: user, App: app, ViaGroups: []okta.Group{}, Assessment: a}
	switch {
	case a.Blocked:
		res.Verdict = verdictBlocked
	case a.Inconclusive:
		res.Verdict = verdictInconclusive
	}
	dbg.whyEvaluate(res.Verdict, a)
	// Attach names to the granting group IDs (names come from the user's groups).
	names := make(map[string]string, len(userGroups))
	for _, g := range userGroups {
		names[g.ID] = g.Name
	}
	for _, id := range a.Assignment.GroupIDs {
		res.ViaGroups = append(res.ViaGroups, okta.Group{ID: id, Name: names[id]})
	}
	return res, nil
}

// resolveApp accepts an app ID or a label. Labels must match exactly
// (ignoring case); several matches are an AMBIGUOUS error with candidates.
func resolveApp(ctx context.Context, r okta.Reader, ref string) (okta.App, error) {
	a, err := resolveAppRef(ctx, r, ref)
	return a, withNotFoundHint(err, appNotFoundHint)
}

const appNotFoundHint = "No app with this ID or label. Labels match exactly (case-insensitive); find it with `okt apps --search <text>`."

// withNotFoundHint gives a NOT_FOUND error a hint specific to what was looked up.
func withNotFoundHint(err error, hint string) error {
	if errors.Is(err, okta.ErrNotFound) {
		return hintedError{err, hint}
	}
	return err
}

func resolveAppRef(ctx context.Context, r okta.Reader, ref string) (okta.App, error) {
	if looksLikeAppID(ref) {
		return r.GetApp(ctx, ref)
	}
	found, err := r.ListApps(ctx, ref)
	if err != nil {
		return okta.App{}, err
	}
	var exact []okta.App
	for _, a := range found {
		if strings.EqualFold(a.Label, ref) {
			exact = append(exact, a)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
		if len(found) > 0 {
			// Prefix matches exist: show them so the caller can pick.
			return okta.App{}, ambiguousError{what: "app", query: ref, candidates: found}
		}
		return okta.App{}, fmt.Errorf("app %q: %w", ref, okta.ErrNotFound)
	default:
		return okta.App{}, ambiguousError{what: "app", query: ref, candidates: exact}
	}
}

// looksLikeAppID: Okta app IDs are 20 chars starting with "0oa".
func looksLikeAppID(s string) bool {
	return len(s) == 20 && strings.HasPrefix(s, "0oa") && !strings.ContainsAny(s, " \t")
}

func groupIDs(gs []okta.Group) []string {
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = g.ID
	}
	return ids
}

// printPolicies renders the --policies evidence. Every Okta-supplied string
// goes through groupText.
func printPolicies(w io.Writer, p *whyPolicies, st styler) {
	fmt.Fprintf(w, "\nPolicy simulation (evidence only, not an access decision):\n")
	fmt.Fprintf(w, "  Supplied context: user %s, app %s (no group IDs sent)\n", groupText(p.Supplied.UserID), groupText(p.Supplied.AppID))
	fmt.Fprintf(w, "  Not supplied:     %s\n", strings.Join(p.NotSupplied, ", "))
	for _, e := range p.Evaluations {
		types := make([]string, len(e.PolicyTypes))
		for i, t := range e.PolicyTypes {
			types[i] = groupText(t)
		}
		label := strings.Join(types, ", ")
		if label == "" {
			label = "(policy type not reported)"
		}
		if e.Status != "" {
			label += ": Okta status " + groupText(e.Status)
		}
		fmt.Fprintf(w, "  %s\n", label)
		// IDs alone cannot establish that the rules and conditions agree.
		if reflect.DeepEqual(e.Matched, e.Evaluated) {
			printPolicyList(w, "matched and evaluated", e.Matched)
		} else {
			printPolicyList(w, "matched", e.Matched)
			printPolicyList(w, "evaluated", e.Evaluated)
		}
		printPolicyList(w, "undefined (could not be evaluated)", e.Undefined)
	}
	fmt.Fprintln(w, "  Limitations:")
	for _, l := range p.Limitations {
		fmt.Fprintf(w, "    - %s\n", st.dim(l))
	}
}

func orUnknownName(s string) string {
	if s == "" {
		return "(no name reported)"
	}
	return s
}

// idSuffix is " (id)", or a note when Okta reported no ID (never invented).
func idSuffix(id string) string {
	if id == "" {
		return " (no ID reported)"
	}
	return " (" + groupText(id) + ")"
}

func orUnknown(s string) string {
	if s == "" {
		return "(not reported)"
	}
	return s
}

func printPolicyList(w io.Writer, kind string, ps []okta.PolicyEvidence) {
	for _, p := range ps {
		fmt.Fprintf(w, "    %s policy: %s%s, status %s\n", kind, groupText(orUnknownName(p.Name)), idSuffix(p.ID), groupText(orUnknown(p.Status)))
		printConditions(w, "      ", p.Conditions)
		for _, ru := range p.Rules {
			fmt.Fprintf(w, "      rule: %s%s, status %s\n", groupText(orUnknownName(ru.Name)), idSuffix(ru.ID), groupText(orUnknown(ru.Status)))
			printConditions(w, "        ", ru.Conditions)
		}
	}
}

func printConditions(w io.Writer, indent string, cs []okta.PolicyConditionInfo) {
	for _, c := range cs {
		fmt.Fprintf(w, "%scondition %s: %s\n", indent, groupText(orUnknown(c.Type)), groupText(orUnknown(c.Status)))
	}
}

func describeAssignment(r whyResult) string {
	var parts []string
	if r.Assessment.Assignment.Direct {
		parts = append(parts, "direct")
	}
	for _, g := range r.ViaGroups {
		name := g.Name
		if name == "" {
			name = g.ID
		}
		parts = append(parts, "via group "+groupText(name))
	}
	if r.Assessment.Assignment.GroupAttributionUnresolved {
		parts = append(parts, "via a group (confirmed by Okta; source group not identified)")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
