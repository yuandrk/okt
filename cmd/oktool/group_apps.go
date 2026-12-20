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

const defaultGroupAppsLimit = 20

// groupAppsResult is the JSON `result` of `group apps`. Part of the contract.
// It lists app assignments only: an app's status is not effective access.
type groupAppsResult struct {
	Group      okta.GroupRef `json:"group"`
	Apps       []okta.App    `json:"apps"` // sorted within the page by label, then id; never null
	Truncated  bool          `json:"truncated"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// groupAppsCursor is a versioned, bounded token bound to the resolved group ID
// and the limit: no credentials, URL or fetched rows.
type groupAppsCursor struct {
	groupID, after string
	limit          int
}

func (c groupAppsCursor) encode() string {
	return strings.Join([]string{"ga1", c.groupID, strconv.Itoa(c.limit), b64(c.after)}, ".")
}

func parseGroupAppsCursor(s string) (groupAppsCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 4096 {
		return groupAppsCursor{}, invalid
	}
	p := strings.Split(s, ".")
	if len(p) != 4 || p[0] != "ga1" || !safeOktaID(p[1]) {
		return groupAppsCursor{}, invalid
	}
	n, err := strconv.Atoi(p[2])
	a, e := base64.RawURLEncoding.DecodeString(p[3])
	c := groupAppsCursor{p[1], string(a), n}
	if err != nil || e != nil || n < 1 || n > okta.MaxAppsPageLimit || c.after == "" || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return groupAppsCursor{}, invalid
	}
	return c, nil
}

func newGroupAppsCmd(opts *rootOptions) *cobra.Command {
	var after string
	var limit int
	cmd := &cobra.Command{
		Use:   "apps <group-id|name>",
		Short: "List the apps assigned to a group, one page",
		Long: `List the apps assigned to a group: label, name (app key), id, status and
sign_on_mode. No settings or credentials.

<group> is a group ID (00g...) or the group's exact name (case-insensitive;
several matches, or only prefix matches, are AMBIGUOUS). The reference must be
at most 256 bytes, without surrounding whitespace, control or formatting
characters.

These are assignments only: the apps this group is assigned to. An app's
status (ACTIVE or INACTIVE) is not effective access: it does not say whether
any member can sign in. One group lookup and one page of up to --limit apps (1..200,
default 20), sorted within the page by label then id. When truncated, resume
with --after="$next_cursor"; the token is bound to the resolved group ID and
the limit (omit --limit to reuse the original size). An empty list is normal
and exits 0.`,
		Example: `  okt group apps Admins
  okt group apps 00g1abcd2EFGH3ij4k56 --limit 100 -o json
  okt group apps Admins -o csv`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateGroupRef(args[0]); err != nil {
				return usageError{fmt.Errorf("<group> %w", err)}
			}
			if limit < 1 || limit > okta.MaxAppsPageLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxAppsPageLimit)}
			}
			var cursor groupAppsCursor
			if cmd.Flags().Changed("after") {
				var err error
				if cursor, err = parseGroupAppsCursor(after); err != nil {
					return err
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
			g, err := resolveCheckedGroup(cmd.Context(), r, args[0])
			if err != nil {
				return err
			}
			if cursor.after != "" && cursor.groupID != g.ID {
				return usageError{fmt.Errorf("--after mismatch: the cursor belongs to a different group")}
			}
			page, err := r.ListGroupAppsPage(cmd.Context(), g.ID, cursor.after, limit)
			if err != nil {
				return err
			}
			res := groupAppsResult{Group: g, Apps: nonNil(page.Apps), Truncated: page.NextAfter != ""}
			if res.Truncated {
				res.NextCursor = (groupAppsCursor{groupID: g.ID, after: page.NextAfter, limit: limit}).encode()
			}
			if opts.output == outputCSV {
				return writeGroupAppsCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printGroupAppsText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultGroupAppsLimit, "maximum apps per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same group and original limit")
	return cmd
}

func printGroupAppsText(w io.Writer, r groupAppsResult, st styler) error {
	fmt.Fprintf(w, "Group: %s (%s, %s)\nApps: %d\n", groupText(r.Group.Name), groupText(r.Group.ID), groupText(r.Group.Type), len(r.Apps))
	if len(r.Apps) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("LABEL"), st.headCell("STATUS"), st.headCell("SIGN-ON"), st.headCell("NAME"), st.headCell("ID"))
		for _, a := range r.Apps {
			tw.row(st.plainCell(groupText(a.Label)), st.statusCell(groupText(a.Status)), st.plainCell(groupText(a.SignOnMode)), st.plainCell(groupText(a.Name)), st.plainCell(groupText(a.ID)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if r.Truncated {
		fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
	}
	_, err := fmt.Fprintln(w, "Assignments only: an app's status is not effective access.")
	return err
}

func writeGroupAppsCSV(out, meta io.Writer, r groupAppsResult) error {
	rows := make([][]string, 0, len(r.Apps))
	for _, a := range r.Apps {
		rows = append(rows, []string{a.ID, a.Label, a.Name, a.Status, a.SignOnMode})
	}
	return writeCSVPage(out, meta, []string{"id", "label", "name", "status", "sign_on_mode"}, rows, map[string]any{
		"group_id": r.Group.ID, "truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
