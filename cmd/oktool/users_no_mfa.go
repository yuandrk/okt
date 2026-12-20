package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultNoMFALimit = 10
	maxNoMFALimit     = 20
	noMFACaveat       = `No ACTIVE factor was returned by the Okta Factors API for these users. This is NOT proof of missing MFA: enrollment policy and the caller's client context can limit what the API shows.`
)

// usersNoMFAResult is the JSON `result` of `users no-mfa`. Part of the contract.
type usersNoMFAResult struct {
	Scanned       int                `json:"scanned"` // rows of the whole source page, before filtering
	SkippedStatus int                `json:"skipped_status"`
	Users         []usersNoMFARecord `json:"users"` // page order; never null
	Truncated     bool               `json:"truncated"`
	NextCursor    string             `json:"next_cursor,omitempty"`
	Caveat        string             `json:"caveat"`
}

type usersNoMFARecord struct {
	ID     string `json:"id"`
	Login  string `json:"login"`
	Status string `json:"status"`
}

// noMFACursor is a versioned, bounded token bound to the limit and the Okta
// position: no login, credential or row.
type noMFACursor struct {
	limit int
	after string
}

func (c noMFACursor) encode() string {
	return "unm1." + strconv.Itoa(c.limit) + "." + base64.RawURLEncoding.EncodeToString([]byte(c.after))
}

// parseNoMFACursor accepts only the canonical form this tool issues.
func parseNoMFACursor(s string) (noMFACursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return noMFACursor{}, invalid
	}
	p := strings.SplitN(s, ".", 3)
	if len(p) != 3 || p[0] != "unm1" {
		return noMFACursor{}, invalid
	}
	limit, e1 := strconv.Atoi(p[1])
	a, e2 := base64.RawURLEncoding.DecodeString(p[2])
	c := noMFACursor{limit: limit, after: string(a)}
	if e1 != nil || e2 != nil || limit < 1 || limit > maxNoMFALimit || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return noMFACursor{}, invalid
	}
	return c, nil
}

func newUsersNoMFACmd(opts *rootOptions) *cobra.Command {
	var limit int
	var after string
	cmd := &cobra.Command{
		Use:   "no-mfa",
		Short: "List ACTIVE users for whom the Factors API reports no ACTIVE factor, one small page",
		Long: `List ACTIVE users for whom the Okta Factors API returned no ACTIVE factor:
id, login, status.

One bounded read per call: one page of ACTIVE users (--limit 1..20, default 10),
then one factors read per ACTIVE user on that page, one after another (cost: 1
plus one request per ACTIVE user). Any error, including a 403, 404 or an
exhausted --max-requests budget, aborts with exit 2 and no partial result.
Rows not reporting ACTIVE count toward skipped_status. A page may hold no match
and still be truncated: keep resuming with --after="$next_cursor". The token is
bound to --limit and the position (omit --limit to reuse the original).

` + noMFACaveat + ` No factor details are shown.
An empty list is normal and exits 0.`,
		Example: `  okt users no-mfa
  okt users no-mfa --limit 20 -o json
  okt users no-mfa -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 || limit > maxNoMFALimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", maxNoMFALimit)}
			}
			cursor := noMFACursor{limit: limit}
			if cmd.Flags().Changed("after") {
				c, err := parseNoMFACursor(after)
				if err != nil {
					return err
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
			res := usersNoMFAResult{Scanned: len(page.Users), Users: []usersNoMFARecord{}, Truncated: page.NextAfter != "", Caveat: noMFACaveat}
			for _, u := range page.Users {
				if u.Status != "ACTIVE" {
					res.SkippedStatus++
					continue
				}
				has, err := activeFactorReported(cmd.Context(), r, "users no-mfa", u.ID)
				if err != nil {
					return err
				}
				if !has {
					res.Users = append(res.Users, usersNoMFARecord{ID: u.ID, Login: u.Login, Status: u.Status})
				}
			}
			if res.Truncated {
				res.NextCursor = (noMFACursor{limit: cursor.limit, after: page.NextAfter}).encode()
			}
			if opts.output == outputCSV {
				return writeNoMFACSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printNoMFAText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultNoMFALimit, fmt.Sprintf("ACTIVE users checked per page, 1..%d", maxNoMFALimit))
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor (same limit)")
	return cmd
}

// activeFactorReported validates the ID and reads whether Okta returned an
// ACTIVE factor for the user. Shared by users no-mfa and audit so the two
// cannot drift.
func activeFactorReported(ctx context.Context, r okta.Reader, command, id string) (bool, error) {
	if !safeOktaID(id) {
		return false, fmt.Errorf("%s: invalid user ID: %w", command, okta.ErrAPI)
	}
	return r.ListActiveFactorEvidence(ctx, id)
}

func printNoMFAText(w io.Writer, r usersNoMFAResult, st styler) error {
	fmt.Fprintf(w, "ACTIVE users with no ACTIVE factor reported\nMatches (this page): %d  Scanned: %d  Skipped (not ACTIVE): %d\n",
		len(r.Users), r.Scanned, r.SkippedStatus)
	if len(r.Users) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("  LOGIN"), st.headCell("ID"), st.headCell("STATUS"))
		for _, u := range r.Users {
			tw.row(st.plainCell("  "+groupText(u.Login)), st.plainCell(groupText(u.ID)), st.statusCell(groupText(u.Status)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if err := fprintProse(w, "Caveat: "+r.Caveat); err != nil {
		return err
	}
	if r.Truncated {
		_, err := fmt.Fprintf(w, "Truncated: more users to check; resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

func writeNoMFACSV(out, meta io.Writer, r usersNoMFAResult) error {
	rows := make([][]string, 0, len(r.Users))
	for _, u := range r.Users {
		rows = append(rows, []string{u.ID, u.Login, u.Status})
	}
	return writeCSVPage(out, meta, []string{"id", "login", "status"}, rows, map[string]any{
		"scanned": r.Scanned, "skipped_status": r.SkippedStatus, "truncated": r.Truncated, "next_cursor": r.NextCursor, "caveat": r.Caveat,
	})
}
