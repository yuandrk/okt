package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultTroubleshootLimit = 10
	troubleshootEvidence     = "Limited evidence: current account data, reported factors and recent failure or denial events. These do not prove a root cause, effective access or the absence of MFA."
)

// troubleshootFactorCount is one (type, status) group of the factor summary.
type troubleshootFactorCount struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Count  int    `json:"count"`
}

// troubleshootFactors summarizes the Factors API result: no IDs, devices or profile data.
type troubleshootFactors struct {
	Observed  int                       `json:"observed"`
	Active    int                       `json:"active"`
	Counts    []troubleshootFactorCount `json:"counts"`
	Truncated bool                      `json:"truncated"`
}

// troubleshootLatest is the newest observed sign-in failure or denial: no IP, actor, device or raw event.
type troubleshootLatest struct {
	Time      string `json:"time"`
	EventType string `json:"event_type"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// troubleshootSignIns summarizes the System Log read. Counts are of events read, bounded by --limit.
type troubleshootSignIns struct {
	Failures  int                 `json:"failures"`
	Denials   int                 `json:"denials"`
	Latest    *troubleshootLatest `json:"latest"`
	Truncated bool                `json:"truncated"`
}

// userTroubleshootResult is the JSON `result` of `user troubleshoot`. Part of the contract.
type userTroubleshootResult struct {
	UserID          string              `json:"user_id"`
	Login           string              `json:"login"`
	Status          string              `json:"status"`
	LastLogin       string              `json:"last_login,omitempty"`
	PasswordChanged string              `json:"password_changed,omitempty"`
	Since           string              `json:"since"`
	Until           string              `json:"until"`
	Factors         troubleshootFactors `json:"factors"`
	SignIns         troubleshootSignIns `json:"sign_ins"`
	Truncated       bool                `json:"truncated"`
	NextChecks      []string            `json:"next_checks"`
	Evidence        string              `json:"evidence"`
}

func newUserTroubleshootCmd(opts *rootOptions) *cobra.Command {
	var since string
	var limit int
	cmd := &cobra.Command{
		Use:   "troubleshoot <id|login> [--since 24h] [--limit 10]",
		Short: "Check account status, factors and recent sign-in problems for one user",
		Long: `Collect the first facts for a "user cannot sign in" ticket in one command.

<user> is an Okta user ID or login and must exist (an unknown user is
NOT_FOUND, before any log is read). The report has the user's ID, login,
lifecycle status, last login and password-changed time when Okta reports them;
a summary of the factors the Factors API reports (counts by type and status,
no IDs, devices or profile data); the number of failed sign-ins
(user.session.start FAILURE) and sign-on policy denials (policy.evaluate_sign_on
DENY) read from the System Log for the user's ID or current login in the window
[now-since, now], with the newest one (time, type, outcome, reason, hint; no IP,
actor or device); per-source and overall truncation; and next checks derived
only from these observations.

Failures and denials share one --limit. The factor summary covers at most
200 factors. Counts for a truncated source are lower bounds. The report
does not prove effective access, a root cause or the absence of MFA.
Events recorded only under an older login may be missed.

--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--limit is 1..100 (default 10). A completed run exits 0 whatever it observed;
any error exits 2 with no partial report.`,
		Example: `  okt user troubleshoot alice@example.com
  okt user troubleshoot 00u1abcd2EFGH3ij4k5L --since 7d --limit 100 -o json`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]
			base, err := buildSessionFailuresQuery(ref, since, limit, logsNow())
			if err != nil {
				return err
			}
			r, u, err := resolveUserForRead(cmd, opts, ref)
			if err != nil {
				return err
			}
			if !okta.IsOktaUserID(u.ID) || (okta.IsOktaUserID(ref) && u.ID != ref) {
				return fmt.Errorf("get user: %w: unexpected user ID in response", okta.ErrAPI)
			}
			fd, err := r.ListFactorDetails(cmd.Context(), u.ID)
			if err != nil {
				return err
			}
			fq := base
			fq.Actor = u.ID
			fq.Outcome = okta.OutcomeAll
			if okta.ValidateActor(u.Login) == nil {
				fq.ActorLogin = u.Login
			}
			fl, err := r.ListSessionStartFailures(cmd.Context(), fq)
			if err != nil {
				return err
			}
			out := buildTroubleshoot(u, fd, fl)
			out.Since = okta.FormatLogTime(base.Since)
			out.Until = okta.FormatLogTime(base.Until)
			return opts.print(cmd, out, func(w io.Writer) error { return printUserTroubleshootText(w, out, opts.style()) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt user troubleshoot --help`")}
	})
	cmd.Flags().StringVar(&since, "since", "24h", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	cmd.Flags().IntVar(&limit, "limit", defaultTroubleshootLimit, fmt.Sprintf("maximum recent failures and denials to summarize together, 1..%d", okta.MaxLogLimit))
	return cmd
}

// buildTroubleshoot is pure: it summarizes already collected facts.
func buildTroubleshoot(u okta.User, fd okta.FactorDetails, fl okta.SessionFailures) userTroubleshootResult {
	res := userTroubleshootResult{
		UserID: u.ID, Login: u.Login, Status: u.Status,
		LastLogin: u.Dates.LastLogin, PasswordChanged: u.Dates.PasswordChanged,
		Evidence: troubleshootEvidence,
	}
	type key struct{ typ, status string }
	counts := map[key]int{}
	for _, f := range fd.Factors {
		typ, st := f.Type, f.Status
		if typ == "" {
			typ = "unknown"
		}
		if st == "" {
			st = "unknown"
		}
		counts[key{typ, st}]++
		if strings.EqualFold(st, "ACTIVE") {
			res.Factors.Active++
		}
	}
	res.Factors.Observed = len(fd.Factors)
	res.Factors.Truncated = fd.Truncated
	res.Factors.Counts = []troubleshootFactorCount{}
	for k, n := range counts {
		res.Factors.Counts = append(res.Factors.Counts, troubleshootFactorCount{Type: k.typ, Status: k.status, Count: n})
	}
	sort.Slice(res.Factors.Counts, func(i, j int) bool {
		a, b := res.Factors.Counts[i], res.Factors.Counts[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Status < b.Status
	})

	var newest time.Time
	for _, e := range fl.Events {
		switch {
		case e.EventType == "user.session.start" && e.Outcome == okta.ResultFailure:
			res.SignIns.Failures++
		case e.EventType == "policy.evaluate_sign_on" && e.Outcome == okta.ResultDeny:
			res.SignIns.Denials++
		default:
			continue
		}
		if t := parseLogTime(e.Published); res.SignIns.Latest == nil || t.After(newest) {
			newest = t
			res.SignIns.Latest = &troubleshootLatest{Time: e.Published, EventType: e.EventType, Outcome: e.Outcome, Reason: e.Reason, Hint: e.Hint}
		}
	}
	res.SignIns.Truncated = fl.Truncated
	res.Truncated = fd.Truncated || fl.Truncated
	res.NextChecks = troubleshootChecks(res)
	return res
}

func troubleshootChecks(r userTroubleshootResult) []string {
	checks := []string{}
	switch strings.ToUpper(r.Status) {
	case "ACTIVE":
	case "":
		checks = append(checks, "Account status was not reported. Verify the lifecycle state in Okta.")
	case "LOCKED_OUT":
		checks = append(checks, "Review recent lockout events and follow the account recovery procedure.")
	case "SUSPENDED":
		checks = append(checks, "Check when the account was suspended and whether the suspension is expected.")
	case "PASSWORD_EXPIRED":
		checks = append(checks, "Check the password policy and whether the user can complete the password change.")
	default:
		checks = append(checks, "Check whether the current account lifecycle state is expected.")
	}
	if r.Factors.Active == 0 {
		checks = append(checks, "No ACTIVE factors observed; this does not show that MFA is absent. Review enrollment with `okt user factors <user>` and check authenticator requirements separately.")
	}
	if r.SignIns.Failures > 0 || r.SignIns.Denials > 0 {
		checks = append(checks, "Compare event times and reasons with the incident: `okt logs failures --user <user> --details`. Details may contain personal data.")
	} else if r.Factors.Active > 0 {
		checks = append(checks, "For an app-specific issue, run `okt access check <user> <app>`. Account status and factors alone do not establish access.")
	}
	if r.SignIns.Denials > 0 {
		checks = append(checks, "Review the sign-on policy and context for the denied attempts. A denial alone does not identify an app assignment problem.")
	}
	if r.Factors.Truncated {
		checks = append(checks, "The factor summary is capped at 200. Verify the full enrollment list in Okta.")
	}
	if r.SignIns.Truncated {
		checks = append(checks, "The event sample is partial. Narrow --since or increase --limit up to 100.")
	}
	return checks
}

// coverage states what a count covers: truncated sources are lower bounds.
func coverage(truncated bool, what string) string {
	if truncated {
		return "truncated: lower bound, " + what
	}
	return "complete for " + what
}

// printUserTroubleshootText renders observations, not an access verdict, so
// there is no RESULT row. Tenant text goes through groupText.
func printUserTroubleshootText(w io.Writer, r userTroubleshootResult, st styler) error {
	head := st.newTable(w)
	head.row(st.headCell("USER"), st.plainCell(fmt.Sprintf("%s (%s)", groupText(r.Login), groupText(r.UserID))))
	head.row(st.headCell("STATUS"), st.statusCell(dash(groupText(r.Status))))
	if r.LastLogin != "" {
		head.row(st.headCell("LAST LOGIN"), st.plainCell(groupText(r.LastLogin)))
	}
	if r.PasswordChanged != "" {
		head.row(st.headCell("PASSWORD CHANGED"), st.plainCell(groupText(r.PasswordChanged)))
	}
	head.row(st.headCell("WINDOW (UTC)"), st.plainCell(groupText(r.Since)+" to "+groupText(r.Until)))
	if err := head.flush(); err != nil {
		return err
	}
	fmt.Fprintln(w)

	t := st.newTable(w)
	t.row(st.headCell("OBSERVATION"), st.headCell("VALUE"), st.headCell("COVERAGE"))
	t.row(st.plainCell("Factors observed"), st.plainCell(fmt.Sprintf("%d (%d active)", r.Factors.Observed, r.Factors.Active)), st.plainCell(coverage(r.Factors.Truncated, "the Factors API result")))
	t.row(st.plainCell("Failed sign-ins"), st.plainCell(strconv.Itoa(r.SignIns.Failures)), st.plainCell(coverage(r.SignIns.Truncated, "the System Log sample")))
	t.row(st.plainCell("Sign-on denials"), st.plainCell(strconv.Itoa(r.SignIns.Denials)), st.plainCell(coverage(r.SignIns.Truncated, "the System Log sample")))
	if err := t.flush(); err != nil {
		return err
	}

	if len(r.Factors.Counts) > 0 {
		st.heading(w, "FACTORS")
		ft := st.newTable(w)
		ft.row(st.headCell("TYPE"), st.headCell("STATUS"), st.headCell("COUNT"))
		for _, c := range r.Factors.Counts {
			ft.row(st.plainCell(groupText(c.Type)), st.statusCell(groupText(c.Status)), st.plainCell(strconv.Itoa(c.Count)))
		}
		if err := ft.flush(); err != nil {
			return err
		}
	}
	if l := r.SignIns.Latest; l != nil {
		detail := groupText(l.Reason)
		if detail == "" {
			detail = "-"
		}
		if l.Hint != "" {
			detail += " (" + groupText(l.Hint) + ")"
		}
		st.heading(w, "LATEST FAILURE OR DENIAL")
		lt := st.newTable(w)
		lt.row(st.headCell("TIME"), st.headCell("EVENT"), st.headCell("OUTCOME"), st.headCell("DETAILS"))
		lt.row(st.plainCell(groupText(l.Time)), st.plainCell(groupText(l.EventType)), st.statusCell(groupText(l.Outcome)), st.plainCell(detail))
		if err := lt.flush(); err != nil {
			return err
		}
	}
	if r.Truncated {
		st.heading(w, "PARTIAL")
		fmt.Fprintln(w, "Counts for each truncated source are lower bounds.")
	}
	if len(r.NextChecks) > 0 {
		st.heading(w, "NEXT CHECKS")
		for _, c := range r.NextChecks {
			fmt.Fprintf(w, "- %s\n", c)
		}
	}
	st.heading(w, "EVIDENCE")
	return fprintProse(w, r.Evidence)
}
