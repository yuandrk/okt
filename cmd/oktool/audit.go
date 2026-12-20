package main

import (
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/spf13/cobra"
)

const (
	defaultAuditLimit = 10
	maxAuditLimit     = 20
	auditCursorPrefix = "uad1"
	auditCaveat       = `Informational review of ONE page of ACTIVE users, not the whole tenant, and not an MFA or compliance verdict. Unknown last login is not "never logged in". A user with no ACTIVE factor returned by the Okta Factors API is NOT proof of missing MFA: enrollment policy and the caller's client context can limit what the API shows. A user may appear in both lists.`
)

// auditResult is the JSON `result` of `audit`. Part of the contract.
type auditResult struct {
	Days             int                `json:"days"`
	Cutoff           string             `json:"cutoff"`
	Scanned          int                `json:"scanned"` // rows of the whole source page, before filtering
	SkippedStatus    int                `json:"skipped_status"`
	UnknownLastLogin int                `json:"unknown_last_login"`
	StaleUsers       []usersStaleRecord `json:"stale_users"`               // never null
	NoActiveFactor   []usersNoMFARecord `json:"no_active_factor_reported"` // never null
	Truncated        bool               `json:"truncated"`
	NextCursor       string             `json:"next_cursor,omitempty"`
	Caveat           string             `json:"caveat"`
}

func newAuditCmd(opts *rootOptions) *cobra.Command {
	var days, limit int
	var after string
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Review one page of ACTIVE users for stale logins or no reported ACTIVE factor",
		Long: `Review one page of ACTIVE users in one pass: those whose recorded last login is
strictly before a cutoff (now minus --days, fixed in whole seconds UTC) and
those for whom the Okta Factors API returned no ACTIVE factor.

One bounded read per call: one page of ACTIVE users (--limit 1..20, default 10),
then one factors read per ACTIVE user on that page, one after another (cost: 1
plus one request per ACTIVE user). --days is 1..3650 (default 90). Any error,
including a 403, 404 or an exhausted --max-requests budget, aborts with exit 2
and no partial result. The result is informational: matches still exit 0.
A user with an unknown last login is counted in unknown_last_login (not "never
logged in") and still gets the factor check. Rows not reporting ACTIVE count
toward skipped_status. A page may hold no match and still be truncated: keep
resuming with --after="$next_cursor". The token is bound to --days, the frozen
cutoff, --limit and the position (omit --days and --limit to reuse the
originals). It only works with okt audit.

` + auditCaveat + ` No factor details are shown.`,
		Example: `  okt audit
  okt audit --days 180 --limit 20 -o json`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if days < 1 || days > maxStaleDays {
				return usageError{fmt.Errorf("--days must be 1..%d", maxStaleDays)}
			}
			if limit < 1 || limit > maxAuditLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", maxAuditLimit)}
			}
			now := logsNow().UTC().Truncate(time.Second)
			cursor := staleCursor{prefix: auditCursorPrefix, days: days, limit: limit, cutoff: now.Add(-time.Duration(days) * 24 * time.Hour).Unix()}
			if cmd.Flags().Changed("after") {
				c, err := parseStaleCursorWith(after, now, auditCursorPrefix, maxAuditLimit)
				if err != nil {
					return err
				}
				if cmd.Flags().Changed("days") && days != c.days {
					return usageError{fmt.Errorf("--after days mismatch: omit --days or reuse the initial value")}
				}
				if cmd.Flags().Changed("limit") && limit != c.limit {
					return usageError{fmt.Errorf("--after limit mismatch: omit --limit or reuse the initial value")}
				}
				cursor = c
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			page, err := r.ListUsersByStatusPage(cmd.Context(), "ACTIVE", cursor.after, cursor.limit)
			if err != nil {
				return err
			}
			stale := buildStaleResult(page, cursor)
			res := auditResult{
				Days: stale.Days, Cutoff: stale.Cutoff, Scanned: stale.Scanned, SkippedStatus: stale.SkippedStatus,
				UnknownLastLogin: stale.UnknownLastLogin, StaleUsers: stale.Users, NoActiveFactor: []usersNoMFARecord{},
				Truncated: stale.Truncated, NextCursor: stale.NextCursor, Caveat: auditCaveat,
			}
			for _, u := range page.Users {
				if u.Status != "ACTIVE" {
					continue
				}
				has, err := activeFactorReported(cmd.Context(), r, "audit", u.ID)
				if err != nil {
					return err
				}
				if !has {
					res.NoActiveFactor = append(res.NoActiveFactor, usersNoMFARecord{ID: u.ID, Login: u.Login, Status: u.Status})
				}
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAuditText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&days, "days", defaultStaleDays, fmt.Sprintf("flag logins older than this many days, 1..%d", maxStaleDays))
	cmd.Flags().IntVar(&limit, "limit", defaultAuditLimit, fmt.Sprintf("ACTIVE users reviewed per page, 1..%d", maxAuditLimit))
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor (same cutoff, days and limit)")
	return cmd
}

// printAuditText renders an observation report for ONE page: not a verdict,
// so there is no RESULT row. Tenant text goes through groupText.
func printAuditText(w io.Writer, r auditResult, st styler) error {
	head := st.newTable(w)
	head.row(st.headCell("ACTIVE ACCOUNT REVIEW"), st.plainCell("observations for this page only, not the whole tenant"))
	head.row(st.headCell("LAST LOGIN BEFORE"), st.plainCell(fmt.Sprintf("%s (%d days, UTC)", groupText(r.Cutoff), r.Days)))
	head.row(st.headCell("SCANNED"), st.plainCell(strconv.Itoa(r.Scanned)))
	head.row(st.headCell("UNKNOWN LAST LOGIN"), st.plainCell(strconv.Itoa(r.UnknownLastLogin)))
	head.row(st.headCell("SKIPPED (NOT ACTIVE)"), st.plainCell(strconv.Itoa(r.SkippedStatus)))
	if err := head.flush(); err != nil {
		return err
	}

	st.heading(w, fmt.Sprintf("STALE LAST LOGIN (%d)", len(r.StaleUsers)))
	if len(r.StaleUsers) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("LOGIN"), st.headCell("ID"), st.headCell("STATUS"), st.headCell("LAST LOGIN"))
		for _, u := range r.StaleUsers {
			tw.row(st.plainCell(groupText(u.Login)), st.plainCell(groupText(u.ID)), st.statusCell(groupText(u.Status)), st.plainCell(groupText(u.LastLogin)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	st.heading(w, fmt.Sprintf("NO ACTIVE FACTOR REPORTED (%d)", len(r.NoActiveFactor)))
	if len(r.NoActiveFactor) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("LOGIN"), st.headCell("ID"), st.headCell("STATUS"))
		for _, u := range r.NoActiveFactor {
			tw.row(st.plainCell(groupText(u.Login)), st.plainCell(groupText(u.ID)), st.statusCell(groupText(u.Status)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	st.heading(w, "CAVEAT")
	if err := fprintProse(w, r.Caveat); err != nil {
		return err
	}
	if r.Truncated {
		st.heading(w, "TRUNCATED")
		_, err := fmt.Fprintf(w, "More users to review; resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}
