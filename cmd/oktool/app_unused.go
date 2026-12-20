package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultUnusedDays   = 30
	maxUnusedAssigned   = 2000 // assignments read; more is APP_TOO_LARGE
	unusedAssignedPage  = 1000
	unusedCaveat        = "Counts only SSO through Okta (user.authentication.sso). Use through long-lived app sessions, refresh tokens, mobile apps, direct app logins, API tokens or provisioning-only apps is invisible, so \"not signed in via Okta\" is not \"not using the app\". For GROUP-scope users, removing a license means changing group membership, not the assignment."
	unusedRetentionNote = "Okta keeps the System Log about 90 days."
)

type unusedCounts struct {
	Assigned         int `json:"assigned"`
	SignedIn         int `json:"signed_in"`
	NotSignedIn      int `json:"not_signed_in"`
	RecentlyAssigned int `json:"recently_assigned"`
}

type unusedUser struct {
	ID               string  `json:"id"`
	Login            string  `json:"login"`
	Status           string  `json:"status"`
	Scope            string  `json:"scope"`
	LastSSO          *string `json:"last_sso"`
	RecentlyAssigned bool    `json:"recently_assigned,omitempty"`
}

// appUnusedResult is the JSON `result` of `app unused`. Part of the contract.
type appUnusedResult struct {
	App            appRef       `json:"app"`
	Days           int          `json:"days"`
	Since          string       `json:"since"`
	Until          string       `json:"until"`
	EffectiveSince string       `json:"effective_since"`
	ScanComplete   bool         `json:"scan_complete"`
	All            bool         `json:"all"`
	Counts         unusedCounts `json:"counts"`
	Users          []unusedUser `json:"users"` // unused users, or every assigned user with --all; sorted by login, then id; never null
	Note           string       `json:"note"`
}

func newAppUnusedCmd(opts *rootOptions) *cobra.Command {
	var days int
	var all bool
	cmd := &cobra.Command{
		Use:   "unused <app-id|label>",
		Short: "List users assigned to an app who have not signed in to it through Okta SSO",
		Long: `License clean-up: list the users assigned to an app (directly or via a group)
who have no Okta SSO sign-in to it in the last --days days.

<app> is an app ID (0oa...) or the app's label, resolved exactly like
"okt app members". All assignments are read first (at most 2000; a larger app
is APP_TOO_LARGE, because "unused" cannot be decided without the full list).
Then one bounded System Log stream (eventType user.authentication.sso, target
= the app) is scanned, newest first, up to 50 pages of 1000 events; only the
latest sign-in time of assigned users is kept. If the scan cap is hit, the
result is still true but for a shorter window: scan_complete is false and
effective_since is the oldest time scanned. Users assigned after
effective_since are flagged recently_assigned: they cannot be judged yet.

--days is 1..90 (default 30); Okta keeps the System Log about 90 days.
By default only users without a sign-in are listed; --all lists everyone with
LAST SSO. Users that are not ACTIVE (SUSPENDED, DEPROVISIONED, ...) are listed
with their status: they are often the best clean-up candidates.

` + unusedCaveat + `

Works with OKTA_ORG_URL and OKTA_API_TOKEN, or a browser session with
okta.apps.read and okta.logs.read.`,
		Example: `  okt app unused Slack
  okt app unused 0oa1abcd2EFGH3ij4k56 --days 60 --all -o json
  okt app unused Slack -o csv`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return usageError{fmt.Errorf("app must not be empty or blank")}
			}
			if looksLikeAppID(args[0]) && !okta.ValidAppPathID(args[0]) {
				return usageError{fmt.Errorf("invalid app ID")}
			}
			if days < 1 || days > okta.MaxAppSSODays {
				return usageError{fmt.Errorf("invalid --days %d: want 1..%d (%s)", days, okta.MaxAppSSODays, unusedRetentionNote)}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			app, err := resolveApp(ctx, r, args[0])
			if err != nil {
				return err
			}
			if !okta.ValidAppPathID(app.ID) || (looksLikeAppID(args[0]) && args[0] != app.ID) {
				return fmt.Errorf("app identity mismatch: %w", okta.ErrAPI)
			}
			assigned, err := readAllAppUsers(cmd, r, app.ID)
			if err != nil {
				return err
			}
			until := logsNow().UTC().Truncate(time.Millisecond)
			since := until.Add(-time.Duration(days) * 24 * time.Hour)
			scan := okta.AppSSOScan{Complete: true, EffectiveSince: since}
			if len(assigned) > 0 {
				set := make(map[string]struct{}, len(assigned))
				for _, u := range assigned {
					set[u.ID] = struct{}{}
				}
				scan, err = r.ScanAppSSO(ctx, okta.AppSSOQuery{AppID: app.ID, Since: since, Until: until, Users: set})
				if err != nil {
					return err
				}
			}
			res := buildUnusedResult(app, assigned, scan, days, since, until, all)
			if opts.output == outputCSV {
				return writeUnusedCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppUnusedText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&days, "days", defaultUnusedDays, fmt.Sprintf("look-back window in days, 1..%d (%s)", okta.MaxAppSSODays, unusedRetentionNote))
	cmd.Flags().BoolVar(&all, "all", false, "list every assigned user with LAST SSO, not only users without a sign-in")
	return cmd
}

// readAllAppUsers reads the complete assignment list or fails: nobody can be
// called unused from a partial list.
func readAllAppUsers(cmd *cobra.Command, r okta.Reader, appID string) ([]okta.AppUser, error) {
	var out []okta.AppUser
	ids := map[string]struct{}{}
	cursors := map[string]struct{}{}
	after := ""
	// Enough calls for a full list plus the last (possibly empty) page; more
	// means Okta keeps returning cursors without data.
	for calls := 0; ; calls++ {
		if calls >= maxUnusedAssigned/unusedAssignedPage+2 {
			return nil, fmt.Errorf("list app users: %w: too many pages", okta.ErrAPI)
		}
		page, err := r.ListAppUsers(cmd.Context(), appID, after, unusedAssignedPage)
		if err != nil {
			return nil, err
		}
		for _, u := range page.Users {
			if _, dup := ids[u.ID]; dup {
				return nil, fmt.Errorf("list app users: %w: duplicate ID across pages (inconsistent read)", okta.ErrAPI)
			}
			ids[u.ID] = struct{}{}
			out = append(out, u)
		}
		if len(out) > maxUnusedAssigned {
			return nil, fmt.Errorf("%w: more than %d users are assigned", okta.ErrAppTooLarge, maxUnusedAssigned)
		}
		if page.NextAfter == "" {
			return out, nil
		}
		if _, dup := cursors[page.NextAfter]; dup || page.NextAfter == after {
			return nil, fmt.Errorf("list app users: %w: repeated pagination cursor", okta.ErrAPI)
		}
		cursors[page.NextAfter] = struct{}{}
		after = page.NextAfter
	}
}

func buildUnusedResult(app okta.App, assigned []okta.AppUser, scan okta.AppSSOScan, days int, since, until time.Time, all bool) appUnusedResult {
	res := appUnusedResult{
		App:            appRef{ID: app.ID, Label: app.Label, Name: app.Name, Status: app.Status},
		Days:           days,
		Since:          okta.FormatLogTime(since),
		Until:          okta.FormatLogTime(until),
		EffectiveSince: okta.FormatLogTime(scan.EffectiveSince),
		ScanComplete:   scan.Complete,
		All:            all,
		Counts:         unusedCounts{Assigned: len(assigned)},
		Users:          []unusedUser{},
		Note:           unusedCaveat,
	}
	sort.Slice(assigned, func(i, j int) bool {
		a, b := assigned[i], assigned[j]
		return a.Login < b.Login || (a.Login == b.Login && a.ID < b.ID)
	})
	for _, u := range assigned {
		row := unusedUser{ID: u.ID, Login: u.Login, Status: u.Status, Scope: u.Scope}
		if t, ok := scan.LastSSO[u.ID]; ok {
			s := okta.FormatLogTime(t)
			row.LastSSO = &s
			res.Counts.SignedIn++
			if all {
				res.Users = append(res.Users, row)
			}
			continue
		}
		res.Counts.NotSignedIn++
		if !u.AssignedAt.IsZero() && u.AssignedAt.After(scan.EffectiveSince) {
			row.RecentlyAssigned = true
			res.Counts.RecentlyAssigned++
		}
		res.Users = append(res.Users, row)
	}
	return res
}

// unusedClock renders the RFC 3339 times of a result in the compact text style:
// "Jan 2 15:04" in UTC, minute precision; the year is added only when the
// window spans a year boundary.
type unusedClock struct{ year bool }

func newUnusedClock(r appUnusedResult) unusedClock {
	since, e1 := time.Parse(time.RFC3339Nano, r.Since)
	until, e2 := time.Parse(time.RFC3339Nano, r.Until)
	return unusedClock{year: e1 != nil || e2 != nil || since.UTC().Year() != until.UTC().Year()}
}

func (c unusedClock) format(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return groupText(s)
	}
	layout := "Jan 2 15:04"
	if c.year {
		layout = "Jan 2 2006 15:04"
	}
	return t.UTC().Truncate(time.Minute).Format(layout)
}

func printAppUnusedText(w io.Writer, r appUnusedResult, st styler) error {
	clk := newUnusedClock(r)
	days := "days"
	if r.Days == 1 {
		days = "day"
	}
	fmt.Fprintf(w, "App: %s (%s) · last %d %s · times UTC\n", groupText(r.App.Label), groupText(r.App.ID), r.Days, days)
	if !r.ScanComplete {
		fmt.Fprintf(w, "Scan limit reached: only SSO since %s is known; narrow --days.\n", clk.format(r.EffectiveSince))
	}
	fmt.Fprintf(w, "Assigned: %d  Signed in: %d  Not signed in: %d\n", r.Counts.Assigned, r.Counts.SignedIn, r.Counts.NotSignedIn)
	if len(r.Users) == 0 {
		if err := fprintProse(w, "Nobody to list."); err != nil {
			return err
		}
	} else {
		tw := st.newTable(w)
		tw.row(st.headCell("LOGIN"), st.headCell("ID"), st.headCell("STATUS"), st.headCell("SCOPE"), st.headCell("LAST SSO"))
		for _, u := range r.Users {
			last := "none in " + fmt.Sprintf("%dd", r.Days)
			if !r.ScanComplete {
				last = "none since " + clk.format(r.EffectiveSince)
			}
			if u.LastSSO != nil {
				last = clk.format(*u.LastSSO)
			} else if u.RecentlyAssigned {
				last = "none (assigned recently)"
			}
			tw.row(st.plainCell(groupText(u.Login)), st.plainCell(groupText(u.ID)), st.statusCell(groupText(u.Status)), st.plainCell(groupText(u.Scope)), st.plainCell(last))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	return fprintProse(w, "Note: "+r.Note)
}

// noSSOText says what "no sign-in" covers: the requested days for a full scan,
// otherwise only the time since the oldest event scanned.
func noSSOText(r appUnusedResult) string {
	if r.ScanComplete {
		return fmt.Sprintf("none in %dd", r.Days)
	}
	return "none since " + r.EffectiveSince
}

func writeUnusedCSV(out, meta io.Writer, r appUnusedResult) error {
	rows := make([][]string, 0, len(r.Users))
	for _, u := range r.Users {
		last := noSSOText(r)
		if u.LastSSO != nil {
			last = *u.LastSSO
		} else if u.RecentlyAssigned {
			last = "none (assigned recently)"
		}
		rows = append(rows, []string{r.App.ID, u.ID, u.Login, u.Status, u.Scope, last, fmt.Sprint(u.RecentlyAssigned)})
	}
	return writeCSVPage(out, meta, []string{"app_id", "user_id", "login", "status", "scope", "last_sso", "recently_assigned"}, rows, map[string]any{
		"app_id": r.App.ID, "days": r.Days, "since": r.Since, "until": r.Until, "effective_since": r.EffectiveSince,
		"scan_complete": r.ScanComplete, "all": r.All, "assigned": r.Counts.Assigned, "signed_in": r.Counts.SignedIn,
		"not_signed_in": r.Counts.NotSignedIn, "recently_assigned": r.Counts.RecentlyAssigned, "note": r.Note,
	})
}
