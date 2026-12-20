package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultSprayMinUsers = 5
	defaultSprayTop      = 20
)

// logsSprayResult is the JSON `result` of `logs spray`. Part of the contract:
// ips is never null and carries counts only, never attempted usernames.
type logsSprayResult struct {
	Since             string         `json:"since"`
	Until             string         `json:"until"`
	ScannedEvents     int            `json:"scanned_events"`
	Truncated         bool           `json:"truncated"`
	MinUsers          int            `json:"min_users"`
	IPs               []okta.SprayIP `json:"ips"`
	More              bool           `json:"more"`
	UnknownIPFailures int            `json:"unknown_ip_failures"`

	window                 time.Duration // text output only
	windowStart, windowEnd time.Time
}

func newLogsSprayCmd(opts *rootOptions) *cobra.Command {
	var since string
	var minUsers, top int
	var details bool
	cmd := &cobra.Command{
		Use:   "spray [--since 24h] [--min-users 5] [--top 20] [--details]",
		Short: "Find client IPs with failed sign-ins for many different usernames (possible password spraying)",
		Long: fmt.Sprintf(`Detect possible password spraying or credential stuffing: one System Log query
reads failed sign-ins (user.session.start, outcome FAILURE) of all users in the fixed
window [now-since, now] and counts, per client IP, how many DIFFERENT usernames failed
from it. IPs with at least --min-users distinct usernames are listed, most usernames
first (then most failures, then IP), at most --top of them ("more" is true when others exist).

At most %d events are scanned (%d pages of %d, newest first). If the window holds more,
the result is "truncated": true: counts are lower bounds and IPs may be missing; narrow
--since. A truncated scan is still exit 0.

PRIVACY: attempted usernames of failed sign-ins can contain passwords typed into the
username field. They are NEVER printed, stored or returned: only their number per IP.
Client IPs are shown (that is the point); city/country only with --details.

False positives and proxies: the key is client.ipAddress only (request.ipChain is not
used). Behind a corporate NAT, VPN or cloud proxy many legitimate users share one address
and can look like a spray, and an attacker behind a proxy appears as the proxy address.
An IP at or above the threshold is a lead to investigate, not proof of an attack.

Not covered: Okta ThreatInsight detections (security.threat.detected events), attackers
rotating IPv6 addresses inside one /64, sprays spread over many IPs, and failures
without a valid client IP (counted in "unknown_ip_failures" only). No findings does not
prove there was no attack; exit 0 means only that the query completed.

--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--min-users is %d..%d, --top is 1..%d.`, okta.SprayMaxPages*okta.SprayPageSize, okta.SprayMaxPages, okta.SprayPageSize, okta.MinSprayUsers, okta.MaxSprayUsers, okta.MaxSprayTop),
		Example: `  okt logs spray -o json
  okt logs spray --since 7d --min-users 10 --top 50 -o json
  okt logs spray --details`,
		Args:        noLogsArgs,
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			q, err := buildSprayQuery(since, minUsers, top, details, logsNow())
			if err != nil {
				return err
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			res, err := r.ListSignInFailuresByIP(cmd.Context(), q)
			if err != nil {
				return err
			}
			out := logsSprayResult{
				Since:             okta.FormatLogTime(q.Since),
				Until:             okta.FormatLogTime(q.Until),
				ScannedEvents:     res.ScannedEvents,
				Truncated:         res.Truncated,
				MinUsers:          q.MinUsers,
				IPs:               nonNil(res.IPs),
				More:              res.More,
				UnknownIPFailures: res.UnknownIPFailures,
				window:            q.Until.Sub(q.Since),
				windowStart:       q.Since,
				windowEnd:         q.Until,
			}
			return opts.print(cmd, out, func(w io.Writer) error { return printLogsSprayText(w, out, opts.style(), details) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt logs spray --help`")}
	})
	cmd.Flags().StringVar(&since, "since", "24h", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	cmd.Flags().IntVar(&minUsers, "min-users", defaultSprayMinUsers, fmt.Sprintf("report IPs with at least this many distinct failing usernames, %d..%d", okta.MinSprayUsers, okta.MaxSprayUsers))
	cmd.Flags().IntVar(&top, "top", defaultSprayTop, fmt.Sprintf("maximum IPs to report, 1..%d", okta.MaxSprayTop))
	cmd.Flags().BoolVar(&details, "details", false, "add city and country of each IP (personal data: use only when needed)")
	return cmd
}

// buildSprayQuery validates flags and fixes the window from one clock reading.
// Error messages never echo the supplied values.
func buildSprayQuery(since string, minUsers, top int, details bool, now time.Time) (okta.SprayQuery, error) {
	var zero okta.SprayQuery
	d, err := parseSince(since)
	switch {
	case err != nil:
		return zero, usageError{errors.New("invalid --since: want whole days such as 7d, or a Go duration such as 90m or 24h")}
	case d <= 0:
		return zero, usageError{errors.New("invalid --since: must be positive")}
	case d > okta.MaxLogWindow:
		return zero, usageError{fmt.Errorf("invalid --since: must be at most %dd (%dh)", int(okta.MaxLogWindow/(24*time.Hour)), int(okta.MaxLogWindow/time.Hour))}
	}
	if minUsers < okta.MinSprayUsers || minUsers > okta.MaxSprayUsers {
		return zero, usageError{fmt.Errorf("invalid --min-users: must be %d..%d", okta.MinSprayUsers, okta.MaxSprayUsers)}
	}
	if top < 1 || top > okta.MaxSprayTop {
		return zero, usageError{fmt.Errorf("invalid --top: must be 1..%d", okta.MaxSprayTop)}
	}
	until := now.UTC().Truncate(time.Millisecond)
	q := okta.SprayQuery{Since: until.Add(-d.Truncate(time.Millisecond)), Until: until, MinUsers: minUsers, Top: top, Details: details}
	if err := q.Validate(); err != nil {
		return zero, usageError{errors.New("invalid --since: window too short")}
	}
	return q, nil
}

func printLogsSprayText(w io.Writer, r logsSprayResult, st styler, details bool) error {
	fmt.Fprintf(w, "Failed sign-ins by IP · last %s · %s scanned · times UTC\n", humanWindow(r.window), plural(r.ScannedEvents, "event", "events"))
	if r.UnknownIPFailures > 0 {
		fmt.Fprintf(w, "%s without a client IP (not counted)\n", plural(r.UnknownIPFailures, "failure", "failures"))
	}
	if r.Truncated {
		fmt.Fprintln(w, "Scan limit reached: counts are lower bounds; narrow --since.")
	}
	fmt.Fprintln(w)
	if len(r.IPs) == 0 {
		return fprintProse(w, fmt.Sprintf("No IP with ≥ %d distinct failing usernames.", r.MinUsers))
	}
	spansYear := r.windowStart.Year() != r.windowEnd.Year()
	var sb strings.Builder
	tw := st.newTable(&sb)
	for _, ip := range r.IPs {
		reasons := make([]string, 0, len(ip.TopReasons))
		for _, rs := range ip.TopReasons {
			reasons = append(reasons, fmt.Sprintf("%s ×%d", rs.Reason, rs.Count))
		}
		text := "-"
		if len(reasons) > 0 {
			text = strings.Join(reasons, ", ")
		}
		if details {
			if loc := strings.Join(nonEmpty(ip.City, ip.Country), ", "); loc != "" {
				text += " · " + loc
			}
		}
		tw.row(
			cell{text: groupText(ip.IP), codes: sgrBold},
			cell{text: plural(ip.Users, "user", "users"), codes: sgrRed},
			st.plainCell(plural(ip.Failures, "failure", "failures")),
			cell{text: groupText(timeRange(ip, spansYear)), codes: sgrDim},
			st.plainCell(groupText(text)),
		)
	}
	if err := tw.flush(); err != nil {
		return err
	}
	for _, line := range strings.SplitAfter(sb.String(), "\n") {
		if line != "" {
			fmt.Fprint(w, "  "+line)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s with ≥ %d distinct usernames.\n", plural(len(r.IPs), "IP", "IPs"), r.MinUsers)
	if r.More {
		fmt.Fprintf(w, "Showing top %d of more; raise --top.\n", len(r.IPs))
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// humanWindow renders the look-back window: "7 days", "24 hours", "90 minutes".
func humanWindow(d time.Duration) string {
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return plural(int(d/(24*time.Hour)), "day", "days")
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour", "hours")
	}
	return plural(int(d/time.Minute), "minute", "minutes")
}

// timeRange renders first/last seen in UTC at minute precision.
func timeRange(ip okta.SprayIP, withYear bool) string {
	first, err1 := time.Parse(time.RFC3339Nano, ip.FirstSeen)
	last, err2 := time.Parse(time.RFC3339Nano, ip.LastSeen)
	if err1 != nil || err2 != nil {
		return ip.FirstSeen + " → " + ip.LastSeen
	}
	first, last = first.UTC().Truncate(time.Minute), last.UTC().Truncate(time.Minute)
	dayLayout := "Jan 2 15:04"
	if withYear {
		dayLayout = "Jan 2 2006 15:04"
	}
	if ip.Failures <= 1 {
		return first.Format(dayLayout)
	}
	dur := "(" + shortDuration(last.Sub(first)) + ")"
	if first.Equal(last) {
		return first.Format(dayLayout) + " " + dur
	}
	end := last.Format("15:04")
	if first.YearDay() != last.YearDay() || first.Year() != last.Year() {
		end = last.Format(dayLayout)
	}
	return first.Format(dayLayout) + " → " + end + " " + dur
}

// shortDuration renders "<1 min", "5 min", "3 h 10 min", "2 d 4 h".
func shortDuration(d time.Duration) string {
	m := int(d / time.Minute)
	switch {
	case m < 1:
		return "<1 min"
	case m < 60:
		return fmt.Sprintf("%d min", m)
	case m < 24*60:
		if m%60 == 0 {
			return fmt.Sprintf("%d h", m/60)
		}
		return fmt.Sprintf("%d h %d min", m/60, m%60)
	}
	if h := (m % (24 * 60)) / 60; h != 0 {
		return fmt.Sprintf("%d d %d h", m/(24*60), h)
	}
	return fmt.Sprintf("%d d", m/(24*60))
}

func nonEmpty(parts ...string) []string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
