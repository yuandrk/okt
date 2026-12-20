package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const defaultUsersStatusLimit = 50

// usersResult is the JSON `result` of `users --status`. Part of the contract.
type usersResult struct {
	Status     string            `json:"status"`
	Users      []okta.StatusUser `json:"users"` // sorted within the page by login, then id; never null
	Truncated  bool              `json:"truncated"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

// usersCursor is a versioned, bounded token bound to the status and limit:
// no login, credentials, URL or fetched rows.
type usersCursor struct {
	status, after string
	limit         int
}

func (c usersCursor) encode() string {
	return "us1." + c.status + "." + strconv.Itoa(c.limit) + "." + base64.RawURLEncoding.EncodeToString([]byte(c.after))
}

func parseUsersCursor(s string) (usersCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return usersCursor{}, invalid
	}
	p := strings.SplitN(s, ".", 4)
	if len(p) != 4 || p[0] != "us1" || !okta.ValidUserStatus(p[1]) {
		return usersCursor{}, invalid
	}
	n, err := strconv.Atoi(p[2])
	a, e := base64.RawURLEncoding.DecodeString(p[3])
	c := usersCursor{p[1], string(a), n}
	if err != nil || e != nil || n < 1 || n > okta.MaxUsersStatusLimit || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return usersCursor{}, invalid
	}
	return c, nil
}

func newUsersCmd(opts *rootOptions) *cobra.Command {
	var status, after string
	var limit int
	cmd := &cobra.Command{
		Use:   "users --status <STATUS>",
		Short: "List users in one status (for example LOCKED_OUT), one page",
		Long: `List users in exactly one lifecycle status: id, login, display name, status,
status_changed and last_login (no email or other profile attributes).

--status is required and must be one of: ` + strings.Join(okta.UserStatuses, ", ") + `.

One bounded read per call: up to --limit users (1..200, default 50), sorted
within the page by login then id. When truncated, resume with
--after="$next_cursor"; the token is bound to the status and limit (omit
--limit to reuse the original size). An empty list is normal and exits 0.

Okta's status filter is eventually consistent: a user whose status changed
moments ago (for example just unlocked) may still appear for a short time.`,
		Example: `  okt users --status LOCKED_OUT
  okt users --status PASSWORD_EXPIRED --limit 100 -o json
  okt users --status SUSPENDED -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.Flags().Changed("status") {
				return usageError{fmt.Errorf("--status is required: one of %s", strings.Join(okta.UserStatuses, ", "))}
			}
			if !okta.ValidUserStatus(status) {
				return usageError{fmt.Errorf("invalid --status: want one of %s", strings.Join(okta.UserStatuses, ", "))}
			}
			if limit < 1 || limit > okta.MaxUsersStatusLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxUsersStatusLimit)}
			}
			var cursor usersCursor
			resume := cmd.Flags().Changed("after")
			if resume {
				var err error
				if cursor, err = parseUsersCursor(after); err != nil {
					return err
				}
				if cursor.status != status {
					return usageError{fmt.Errorf("--after status mismatch: use the cursor with the same --status")}
				}
				if cmd.Flags().Changed("limit") && limit != cursor.limit {
					return usageError{fmt.Errorf("--after limit mismatch: omit --limit or reuse the initial value")}
				}
				limit = cursor.limit
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			page, err := r.ListUsersByStatusPage(cmd.Context(), status, cursor.after, limit)
			if err != nil {
				return err
			}
			res := usersResult{Status: status, Users: nonNil(page.Users), Truncated: page.NextAfter != ""}
			if res.Truncated {
				res.NextCursor = (usersCursor{status: status, after: page.NextAfter, limit: limit}).encode()
			}
			if opts.output == outputCSV {
				return writeUsersCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUsersText(w, res, opts.style()) })
		},
	}
	cmd.Flags().StringVar(&status, "status", "", "required: one of "+strings.Join(okta.UserStatuses, ", "))
	cmd.Flags().IntVar(&limit, "limit", defaultUsersStatusLimit, "maximum users per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same status and original limit")
	cmd.AddCommand(newUsersStaleCmd(opts), newUsersNoMFACmd(opts))
	return cmd
}

func printUsersText(w io.Writer, r usersResult, st styler) error {
	fmt.Fprintf(w, "Status: %s\nUsers (this page): %d\n", st.status(r.Status), len(r.Users))
	if len(r.Users) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("  LOGIN"), st.headCell("ID"), st.headCell("STATUS CHANGED"), st.headCell("LAST LOGIN"))
		for _, u := range r.Users {
			tw.row(st.plainCell("  "+groupText(u.Login)), st.plainCell(groupText(u.ID)), st.plainCell(groupText(u.StatusChanged)), st.plainCell(groupText(u.LastLogin)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if r.Truncated {
		_, err := fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

func writeUsersCSV(out, meta io.Writer, r usersResult) error {
	rows := make([][]string, 0, len(r.Users))
	for _, u := range r.Users {
		rows = append(rows, []string{u.ID, u.Login, u.DisplayName, u.Status, u.StatusChanged, u.LastLogin})
	}
	return writeCSVPage(out, meta, []string{"id", "login", "display_name", "status", "status_changed", "last_login"}, rows, map[string]any{
		"status": r.Status, "truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
