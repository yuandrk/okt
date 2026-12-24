package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// logsNow is the single clock of `logs failures`; tests replace it.
var logsNow = time.Now

const (
	defaultLogsLimit = 20
)

func newLogsCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "logs",
		Short:       "Read narrow, bounded Okta System Log slices",
		Args:        noLogsArgs,
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newLogsFailuresCmd(opts), newLogsChangesCmd(opts), newLogsDeviceAccessCmd(opts), newLogsSprayCmd(opts))
	return cmd
}

// logsFailuresResult is the JSON `result` of `logs failures`. Part of the
// contract: events is never null, and carries no raw log fields.
type logsFailuresResult struct {
	Since     string                     `json:"since"`
	AppID     string                     `json:"app_id,omitempty"`
	Until     string                     `json:"until"`
	Events    []okta.SessionFailureEvent `json:"events"`
	Truncated bool                       `json:"truncated"`
}

func newLogsFailuresCmd(opts *rootOptions) *cobra.Command {
	var user, app, since, outcome string
	var limit int
	var details, follow, withSuccess bool
	var forStr string
	cmd := &cobra.Command{
		Use:   "failures (--user <login|id> | --app <app-id>) [--since 24h] [--limit 20] [--outcome all] [--details]",
		Short: "List failed sign-ins (user.session.start FAILURE) and sign-on policy denials (policy.evaluate_sign_on DENY) of one exact user (--user), or SSO denials of one app (--app)",
		Long: `With --user: list System Log events whose recorded actor equals --user, newest
first, in the fixed window [now-since, now]: failed user.session.start events (outcome
FAILURE) and sign-ons blocked by a sign-on policy, policy.evaluate_sign_on
events with outcome DENY (network zone, device, risk, ...). Each event keeps
event_type and outcome so the two can be told apart. An Okta user ID
(00u + 17 letters/digits, case-sensitive) is matched against actor.id only;
anything else is a login, matched against actor.alternateId
(case-insensitively). With the default --outcome all the list holds BOTH
kinds: branch on event_type/outcome, never count every event as a "failed
sign-in". Not covered: user.authentication.sso (it is always SUCCESS), MFA factor failures, and
denials recorded before the user was identified or with another actor; an empty
list does not prove that nothing failed. The actor is matched as recorded when
the event was produced.

--app <app-id> (an app ID such as 0oa..., never a label; find it with
"okt app get <label>") switches to SSO denials of that one app: sign-on
policy denials (policy.evaluate_sign_on DENY and
application.policy.sign_on.deny_access) and unauthorized access attempts
(app.generic.unauth_app_access_attempt, e.g. not assigned). Okta does not
document the outcome of the last two: it is reported as received, and "hint"
is okt's generic reading of the event type, not Okta text. --app may be
combined with --user; at least one of --user and --app is required. --app
alone reads the denials of every user for that app (still bounded by --since
and --limit). With --app, --outcome deny keeps the two policy event types,
all adds unauthorized attempts, and failure is a usage error.

--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--limit is 1..100. "truncated" is true when more matching events exist.
--outcome is all (default), failure or deny. With --user only: all = failed
user.session.start (FAILURE) + policy.evaluate_sign_on DENY; failure = only
user.session.start FAILURE; deny = only policy.evaluate_sign_on DENY. With
--app: all = policy.evaluate_sign_on DENY + application.policy.sign_on.deny_access
+ app.generic.unauth_app_access_attempt; deny = the first two; failure is a
usage error.

--details adds, per event, an optional "details" object taken only from that
same event (no extra requests): transaction id/type, authenticator names, app,
and the client's browser, OS, IP and city/state/country; for a DENY event also
the names of its PolicyEntity/PolicyRule targets. It adds personal data
(IP, location, device): request it only when needed.`,
		Example: `  okt logs failures --user alice@example.com -o json
  okt logs failures --user alice@example.com --outcome deny -o json
  okt logs failures --user 00u1abcd2EFGH3ij4k5L --since 7d --limit 50 -o json
  okt logs failures --user alice@example.com --details -o json
  okt logs failures --user alice@example.com --follow --for 30m
  okt logs failures --user alice@example.com --follow --with-success
  okt logs failures --app 0oa1abcd2EFGH3ij4k5L --since 7d -o json
  okt logs failures --app 0oa1abcd2EFGH3ij4k5L --user alice@example.com -o json`,
		Args:        noLogsArgs,
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkFollowFlags(cmd, opts.output, follow); err != nil {
				return err
			}
			if follow {
				return runLogsFollow(cmd, opts, followFlags{user: user, app: app, since: since, outcome: outcome, details: details, forStr: forStr, withSuccess: withSuccess})
			}
			q, err := buildLogsFailuresQuery(user, app, since, limit, logsNow())
			if err != nil {
				return err
			}
			q.Details = details
			switch outcome {
			case okta.OutcomeAll, okta.OutcomeFailure, okta.OutcomeDeny:
				q.Outcome = outcome
			default:
				return usageError{errors.New("invalid --outcome: want all, failure or deny")}
			}
			if app != "" && outcome == okta.OutcomeFailure {
				return usageError{errors.New("--outcome failure does not apply with --app: failed session starts have no app; use deny or all")}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			res, err := r.ListSessionStartFailures(cmd.Context(), q)
			if err != nil {
				return err
			}
			out := logsFailuresResult{
				Since:     okta.FormatLogTime(q.Since),
				AppID:     q.AppID,
				Until:     okta.FormatLogTime(q.Until),
				Events:    nonNil(res.Events),
				Truncated: res.Truncated,
			}
			return opts.print(cmd, out, func(w io.Writer) error { return printLogsFailuresText(w, out, opts.style()) })
		},
	}
	// pflag's own errors echo the offending value (e.g. a bad --limit); say
	// nothing about it instead.
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt logs failures --help`")}
	})
	cmd.Flags().StringVar(&user, "user", "", "exact Okta user ID or login (required unless --app is given)")
	cmd.Flags().StringVar(&app, "app", "", "app ID (0oa...) to list that app's SSO denials, not a label; alone it covers every user")
	cmd.Flags().StringVar(&since, "since", "24h", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	cmd.Flags().IntVar(&limit, "limit", defaultLogsLimit, fmt.Sprintf("maximum events to return, 1..%d", okta.MaxLogLimit))
	cmd.Flags().StringVar(&outcome, "outcome", okta.OutcomeAll, "which events. --user: all (failed session starts + policy.evaluate_sign_on DENY), failure (session starts only) or deny (policy DENY only). --app: all (+ app.generic.unauth_app_access_attempt), deny (policy.evaluate_sign_on DENY + application.policy.sign_on.deny_access); failure is invalid")
	cmd.Flags().BoolVar(&details, "details", false, "add transaction, authenticator, app, policy, device, IP and location per event (personal data: use only when needed)")
	cmd.Flags().BoolVar(&follow, "follow", false, "live tail (text only, long-running; humans only, agents must not use it): poll every 15s, print new events until --for or Ctrl+C")
	cmd.Flags().BoolVar(&withSuccess, "with-success", false, "with --follow and --user: also show successful sign-ins (user.session.start SUCCESS)")
	cmd.Flags().StringVar(&forStr, "for", defaultFollowFor, "with --follow: how long to watch, a Go duration, at most 2h")
	return cmd
}

// buildSessionFailuresQuery validates flags and fixes the window from one
// clock reading, so every page of the query sees the same bounds. Error
// messages never echo the supplied values.
func buildSessionFailuresQuery(user, since string, limit int, now time.Time) (okta.SessionFailuresQuery, error) {
	if user == "" {
		return okta.SessionFailuresQuery{}, usageError{errors.New("--user is required: logs are only read for one exact user")}
	}
	return buildLogsQuery(user, "", since, limit, now)
}

// buildLogsFailuresQuery is buildSessionFailuresQuery for `logs failures`:
// --app (an app ID, never a label) may replace or accompany --user.
func buildLogsFailuresQuery(user, app, since string, limit int, now time.Time) (okta.SessionFailuresQuery, error) {
	var zero okta.SessionFailuresQuery
	if user == "" && app == "" {
		return zero, usageError{errors.New("--user or --app is required: logs are only read for one exact user or one app")}
	}
	if app != "" && (!looksLikeAppID(app) || !okta.ValidAppPathID(app)) {
		return zero, usageError{errors.New("invalid --app: want an app ID such as 0oa..., not a label; find the ID with `okt app get <label>`")}
	}
	return buildLogsQuery(user, app, since, limit, now)
}

// buildLogsQuery validates the common flags; user may be empty only with an app.
func buildLogsQuery(user, app, since string, limit int, now time.Time) (okta.SessionFailuresQuery, error) {
	var zero okta.SessionFailuresQuery
	if user != "" || app == "" {
		if err := okta.ValidateActor(user); err != nil {
			return zero, usageError{errors.New("invalid --user: must be a non-empty, printable login or ID of at most 256 bytes without surrounding whitespace")}
		}
	}
	d, err := parseSince(since)
	switch {
	case err != nil:
		return zero, usageError{errors.New("invalid --since: want whole days such as 7d, or a Go duration such as 90m or 24h")}
	case d <= 0:
		return zero, usageError{errors.New("invalid --since: must be positive")}
	case d > okta.MaxLogWindow:
		return zero, usageError{fmt.Errorf("invalid --since: must be at most %dd (%dh)", int(okta.MaxLogWindow/(24*time.Hour)), int(okta.MaxLogWindow/time.Hour))}
	}
	if limit < 1 || limit > okta.MaxLogLimit {
		return zero, usageError{fmt.Errorf("invalid --limit: must be 1..%d", okta.MaxLogLimit)}
	}
	until := now.UTC().Truncate(time.Millisecond)
	q := okta.SessionFailuresQuery{Actor: user, AppID: app, Since: until.Add(-d.Truncate(time.Millisecond)), Until: until, Limit: limit}
	if err := q.Validate(); err != nil { // e.g. a window shorter than 1ms
		return zero, usageError{errors.New("invalid --since: window too short")}
	}
	return q, nil
}

// parseSince accepts whole days ("7d", digits then d) or a Go duration
// ("90m", "24h"). Day counts are bounded before multiplying, so a long digit
// string cannot overflow; the caller checks the window itself.
func parseSince(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if n == "" || len(n) > 3 || strings.Trim(n, "0123456789") != "" {
			return 0, errors.New("invalid days")
		}
		days, err := strconv.Atoi(n)
		if err != nil {
			return 0, err
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func printLogsFailuresText(w io.Writer, r logsFailuresResult, st styler) error {
	if r.AppID != "" {
		fmt.Fprintf(w, "SSO denials for app %s, %s to %s\n", groupText(r.AppID), groupText(r.Since), groupText(r.Until))
		if len(r.Events) == 0 {
			return fprintProse(w, "None recorded in this window (this covers only policy.evaluate_sign_on DENY, application.policy.sign_on.deny_access and app.generic.unauth_app_access_attempt events for this app).")
		}
	} else {
		fmt.Fprintf(w, "Failed sign-ins and sign-on policy denials, %s to %s\n", groupText(r.Since), groupText(r.Until))
		if len(r.Events) == 0 {
			return fprintProse(w, "None recorded in this window (this covers only user.session.start FAILURE and policy.evaluate_sign_on DENY events).")
		}
	}
	tw := st.newTable(w)
	for _, e := range r.Events {
		tw.row(st.plainCell(groupText(e.Published)), st.plainCell(groupText(e.EventType)), st.statusCell(groupText(outcomeText(e))), st.plainCell(groupText(reasonText(e))))
		if e.Details != nil {
			if err := tw.flush(); err != nil {
				return err
			}
			fmt.Fprintf(w, "    %s\n", detailsLine(e.Details))
		}
	}
	if err := tw.flush(); err != nil {
		return err
	}
	if r.Truncated {
		_, err := fmt.Fprintln(w, "More matching events exist; raise --limit or narrow --since.")
		return err
	}
	return nil
}

func reasonText(e okta.SessionFailureEvent) string {
	reason := e.Reason
	if reason == "" {
		reason = "-"
	}
	if e.Hint != "" {
		reason += " (" + e.Hint + ")"
	}
	return reason
}

func outcomeText(e okta.SessionFailureEvent) string {
	if e.Outcome == "" {
		return "-"
	}
	return e.Outcome
}

// detailsLine renders the already sanitized details on one line.
func detailsLine(d *okta.EventDetails) string {
	var parts []string
	// Values are tenant data: quote any that could be read as another field
	// (space, '=', ',', quote) so "Password ip=1.2.3.4" cannot fake an ip=.
	add := func(k, v string) {
		if v == "" {
			return
		}
		if strings.ContainsAny(v, " =,\"\\") {
			v = strconv.Quote(v)
		}
		parts = append(parts, k+"="+v)
	}
	if len(d.Authenticators) > 0 {
		add("authenticator", strings.Join(d.Authenticators, "|"))
	}
	if d.App != nil {
		name := d.App.Name
		if name == "" {
			name = d.App.ID
		}
		add("app", name)
	}
	for _, p := range d.Policies {
		add("policy", p.Name)
	}
	if c := d.Client; c != nil {
		if c.Browser != "" || c.OS != "" {
			add("client", c.Browser+"/"+c.OS)
		}
		add("ip", c.IP)
		var loc []string
		for _, p := range []string{c.City, c.State, c.Country} {
			if p != "" {
				loc = append(loc, p)
			}
		}
		add("location", strings.Join(loc, ", "))
	}
	add("tx", d.TransactionID)
	add("tx_type", d.TransactionType)
	if len(parts) == 0 {
		return "details: none"
	}
	return strings.Join(parts, " ")
}

// noLogsArgs rejects positional arguments without echoing them.
func noLogsArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError{errors.New("unexpected argument: this command takes flags only")}
	}
	return nil
}
