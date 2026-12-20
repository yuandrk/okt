package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultStaleDays = 90
	maxStaleDays     = 3650
	staleCaveat      = `Active users without a usable last login count toward unknown_last_login,
not matches. A missing date does not prove the user never logged in.
Okta's status filter can lag. Rows not reporting ACTIVE count toward
skipped_status.`
)

// usersStaleResult is the JSON `result` of `users stale`. Part of the contract.
type usersStaleResult struct {
	Days             int                `json:"days"`
	Cutoff           string             `json:"cutoff"`
	Scanned          int                `json:"scanned"` // rows of the whole source page, before filtering
	UnknownLastLogin int                `json:"unknown_last_login"`
	SkippedStatus    int                `json:"skipped_status"`
	Users            []usersStaleRecord `json:"users"` // page order (login, then id); never null
	Truncated        bool               `json:"truncated"`
	NextCursor       string             `json:"next_cursor,omitempty"`
}

type usersStaleRecord struct {
	ID        string `json:"id"`
	Login     string `json:"login"`
	Status    string `json:"status"`
	LastLogin string `json:"last_login"`
}

// staleCursor is a versioned, bounded token bound to days, the frozen cutoff
// (Unix seconds), limit and the Okta position: no login, credential or row.
type staleCursor struct {
	prefix      string // "" means the users stale prefix
	days, limit int
	cutoff      int64
	after       string
}

func (c staleCursor) encode() string {
	prefix := c.prefix
	if prefix == "" {
		prefix = "ust1"
	}
	return prefix + "." + strconv.Itoa(c.days) + "." + strconv.FormatInt(c.cutoff, 10) + "." + strconv.Itoa(c.limit) + "." + base64.RawURLEncoding.EncodeToString([]byte(c.after))
}

// parseStaleCursor accepts only the canonical form this tool issues and
// rejects a cutoff in the future, including a cutoff whose original read time
// (cutoff + days) would lie in the future.
func parseStaleCursor(s string, now time.Time) (staleCursor, error) {
	return parseStaleCursorWith(s, now, "ust1", okta.MaxUsersStatusLimit)
}

// parseStaleCursorWith is parseStaleCursor for a command with its own cursor
// prefix and maximum limit (okt audit).
func parseStaleCursorWith(s string, now time.Time, prefix string, maxLimit int) (staleCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return staleCursor{}, invalid
	}
	p := strings.SplitN(s, ".", 5)
	if len(p) != 5 || p[0] != prefix {
		return staleCursor{}, invalid
	}
	days, e1 := strconv.Atoi(p[1])
	cutoff, e2 := strconv.ParseInt(p[2], 10, 64)
	limit, e3 := strconv.Atoi(p[3])
	a, e4 := base64.RawURLEncoding.DecodeString(p[4])
	c := staleCursor{prefix: prefix, days: days, limit: limit, cutoff: cutoff, after: string(a)}
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil ||
		days < 1 || days > maxStaleDays || limit < 1 || limit > maxLimit ||
		cutoff < 1 || cutoff > now.Unix()-int64(days)*86400 ||
		!okta.ValidAppAfter(c.after) || c.encode() != s {
		return staleCursor{}, invalid
	}
	return c, nil
}

func newUsersStaleCmd(opts *rootOptions) *cobra.Command {
	var days, limit int
	var after string
	cmd := &cobra.Command{
		Use:   "stale",
		Short: "List ACTIVE users whose last login is older than --days, one page",
		Long: `List ACTIVE users whose recorded last login is strictly before a cutoff
(now minus --days days, fixed in whole seconds UTC): id, login, status, last_login.

--days is 1..3650 (default 90). One bounded read per call: Okta returns one
page of ACTIVE users (--limit 1..200, default 50) and the filter is applied
locally to that page. A page may hold no stale user and still be truncated:
keep resuming with --after="$next_cursor". The token is bound to --days, the
frozen cutoff, --limit and the position (omit --days and --limit to reuse the
originals), so every page uses the same cutoff.

` + staleCaveat + ` An empty list is normal and exits 0.`,
		Example: `  okt users stale
  okt users stale --days 180 --limit 200 -o json
  okt users stale -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if days < 1 || days > maxStaleDays {
				return usageError{fmt.Errorf("--days must be 1..%d", maxStaleDays)}
			}
			if limit < 1 || limit > okta.MaxUsersStatusLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxUsersStatusLimit)}
			}
			now := logsNow().UTC().Truncate(time.Second)
			cursor := staleCursor{days: days, limit: limit, cutoff: now.Add(-time.Duration(days) * 24 * time.Hour).Unix()}
			if cmd.Flags().Changed("after") {
				c, err := parseStaleCursor(after, now)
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
			res := buildStaleResult(page, cursor)
			if opts.output == outputCSV {
				return writeStaleCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printStaleText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&days, "days", defaultStaleDays, fmt.Sprintf("list logins older than this many days, 1..%d", maxStaleDays))
	cmd.Flags().IntVar(&limit, "limit", defaultUsersStatusLimit, "ACTIVE users read per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor (same cutoff, days and limit)")
	return cmd
}

func buildStaleResult(page okta.UsersStatusPage, c staleCursor) usersStaleResult {
	cutoff := time.Unix(c.cutoff, 0).UTC()
	res := usersStaleResult{Days: c.days, Cutoff: cutoff.Format(time.RFC3339), Scanned: len(page.Users), Users: []usersStaleRecord{}, Truncated: page.NextAfter != ""}
	for _, u := range page.Users {
		if u.Status != "ACTIVE" {
			res.SkippedStatus++
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, u.LastLogin)
		if u.LastLogin == "" || err != nil {
			res.UnknownLastLogin++
			continue
		}
		if t.UTC().Before(cutoff) {
			res.Users = append(res.Users, usersStaleRecord{ID: u.ID, Login: u.Login, Status: u.Status, LastLogin: u.LastLogin})
		}
	}
	if res.Truncated {
		res.NextCursor = (staleCursor{prefix: c.prefix, days: c.days, limit: c.limit, cutoff: c.cutoff, after: page.NextAfter}).encode()
	}
	return res
}

func printStaleText(w io.Writer, r usersStaleResult, st styler) error {
	fmt.Fprintf(w, "Stale ACTIVE users: last login before %s (%d days, UTC)\nMatches (this page): %d  Scanned: %d  Unknown last login: %d  Skipped (not ACTIVE): %d\n",
		groupText(r.Cutoff), r.Days, len(r.Users), r.Scanned, r.UnknownLastLogin, r.SkippedStatus)
	if len(r.Users) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("  LOGIN"), st.headCell("ID"), st.headCell("STATUS"), st.headCell("LAST LOGIN"))
		for _, u := range r.Users {
			tw.row(st.plainCell("  "+groupText(u.Login)), st.plainCell(groupText(u.ID)), st.statusCell(groupText(u.Status)), st.plainCell(groupText(u.LastLogin)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if r.UnknownLastLogin > 0 {
		if err := fprintProse(w, "Note: users with an unknown last login are not listed; that is not proof they never logged in."); err != nil {
			return err
		}
	}
	if r.Truncated {
		_, err := fmt.Fprintf(w, "Truncated: more users to scan; resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

func writeStaleCSV(out, meta io.Writer, r usersStaleResult) error {
	rows := make([][]string, 0, len(r.Users))
	for _, u := range r.Users {
		rows = append(rows, []string{u.ID, u.Login, u.Status, u.LastLogin})
	}
	return writeCSVPage(out, meta, []string{"id", "login", "status", "last_login"}, rows, map[string]any{
		"days": r.Days, "cutoff": r.Cutoff, "scanned": r.Scanned, "unknown_last_login": r.UnknownLastLogin,
		"skipped_status": r.SkippedStatus, "truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
