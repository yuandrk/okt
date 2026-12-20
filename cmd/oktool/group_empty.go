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

const (
	defaultGroupEmptyLimit = 50
	groupEmptyCaveat       = "Groups listed here reported zero users to this caller at read time. That is not proof the group is unused or safe to delete: it may be assigned to apps, policies or rules, and the count can lag recent changes or depend on what the caller can see."
)

// groupEmptyResult is the JSON `result` of `group empty`. Part of the contract.
// Only groups whose usersCount was explicitly 0 are listed; groups without a
// reported count are counted in unknown_count, never listed.
type groupEmptyResult struct {
	Scanned      int             `json:"scanned"`       // groups read on this page
	UnknownCount int             `json:"unknown_count"` // groups on this page without a reported count
	Groups       []okta.GroupRef `json:"groups"`        // reported zero users; sorted by name, then id; never null
	Truncated    bool            `json:"truncated"`
	NextCursor   string          `json:"next_cursor,omitempty"`
}

// groupEmptyCursor is a versioned, bounded token bound to the limit: no
// credentials, URL or fetched rows. It is distinct from other cursors by prefix.
type groupEmptyCursor struct {
	after string
	limit int
}

func (c groupEmptyCursor) encode() string {
	return strings.Join([]string{"ge1", strconv.Itoa(c.limit), b64(c.after)}, ".")
}

func parseGroupEmptyCursor(s string) (groupEmptyCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 4096 {
		return groupEmptyCursor{}, invalid
	}
	p := strings.Split(s, ".")
	if len(p) != 3 || p[0] != "ge1" {
		return groupEmptyCursor{}, invalid
	}
	n, err := strconv.Atoi(p[1])
	a, e := base64.RawURLEncoding.DecodeString(p[2])
	c := groupEmptyCursor{string(a), n}
	if err != nil || e != nil || n < 1 || n > okta.MaxGroupStatsLimit || c.after == "" || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return groupEmptyCursor{}, invalid
	}
	return c, nil
}

func newGroupEmptyCmd(opts *rootOptions) *cobra.Command {
	var after string
	var limit int
	cmd := &cobra.Command{
		Use:   "empty",
		Short: "List groups that report zero users, one page",
		Long: `List the groups on one page whose member count is explicitly reported as zero:
id, name and type. Groups without a reported count are never listed; they are
counted in unknown_count.

"Empty" means Okta reported zero users to this caller. It is not proof that a
group is unused or safe to delete: it may still be assigned to apps, policies
or rules, the count can lag recent changes, and it depends on what the caller
can see.

One request reads one page of up to --limit groups (1..200, default 50),
sorted by name then id. Only the matches of that page are listed, so a page can
have no matches and still be truncated. When truncated, resume with
--after="$next_cursor"; the token is bound to the limit (omit --limit to reuse
the original size). Finding nothing is normal and exits 0.`,
		Example: `  okt group empty
  okt group empty --limit 200 -o json
  okt group empty -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 || limit > okta.MaxGroupStatsLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxGroupStatsLimit)}
			}
			var cursor groupEmptyCursor
			if cmd.Flags().Changed("after") {
				var err error
				if cursor, err = parseGroupEmptyCursor(after); err != nil {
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
			page, err := r.ListGroupStatsPage(cmd.Context(), cursor.after, limit)
			if err != nil {
				return err
			}
			res, err := buildGroupEmptyResult(page, cursor.after, limit)
			if err != nil {
				return err
			}
			if opts.output == outputCSV {
				return writeGroupEmptyCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printGroupEmptyText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultGroupEmptyLimit, fmt.Sprintf("maximum groups scanned per page, 1..%d", okta.MaxGroupStatsLimit))
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the original limit")
	return cmd
}

// buildGroupEmptyResult validates the whole page before keeping any row, so a
// bad page is an error and never a partial result.
func buildGroupEmptyResult(page okta.GroupStatsPage, after string, limit int) (groupEmptyResult, error) {
	bad := func(why string) error { return fmt.Errorf("list groups: %w: %s", okta.ErrAPI, why) }
	if len(page.Groups) > limit {
		return groupEmptyResult{}, bad("page larger than the requested limit")
	}
	res := groupEmptyResult{Scanned: len(page.Groups), Groups: []okta.GroupRef{}}
	seen := make(map[string]struct{}, len(page.Groups))
	for _, g := range page.Groups {
		if !safeOktaID(g.Group.ID) {
			return groupEmptyResult{}, bad("invalid group ID")
		}
		if _, dup := seen[g.Group.ID]; dup {
			return groupEmptyResult{}, bad("duplicate group ID")
		}
		seen[g.Group.ID] = struct{}{}
		switch {
		case g.UsersCount == nil:
			res.UnknownCount++
		case *g.UsersCount < 0:
			return groupEmptyResult{}, bad("negative member count")
		case *g.UsersCount == 0:
			res.Groups = append(res.Groups, g.Group)
		}
	}
	if page.NextAfter != "" {
		if !okta.ValidAppAfter(page.NextAfter) || page.NextAfter == after {
			return groupEmptyResult{}, bad("invalid pagination cursor")
		}
		res.Truncated = true
		res.NextCursor = (groupEmptyCursor{after: page.NextAfter, limit: limit}).encode()
	}
	return res, nil
}

func printGroupEmptyText(w io.Writer, r groupEmptyResult, st styler) error {
	fmt.Fprintf(w, "Scanned: %d  Reported zero users: %d  Count unknown: %d\n", r.Scanned, len(r.Groups), r.UnknownCount)
	if len(r.Groups) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("NAME"), st.headCell("TYPE"), st.headCell("ID"))
		for _, g := range r.Groups {
			tw.row(st.plainCell(groupText(g.Name)), st.plainCell(groupText(g.Type)), st.plainCell(groupText(g.ID)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	} else if err := fprintProse(w, "No group on this page reported zero users."); err != nil {
		return err
	}
	if r.Truncated {
		fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
	}
	return fprintProse(w, "Note: "+groupEmptyCaveat)
}

func writeGroupEmptyCSV(out, meta io.Writer, r groupEmptyResult) error {
	rows := make([][]string, 0, len(r.Groups))
	for _, g := range r.Groups {
		rows = append(rows, []string{g.ID, g.Name, g.Type})
	}
	return writeCSVPage(out, meta, []string{"id", "name", "type"}, rows, map[string]any{
		"scanned": r.Scanned, "unknown_count": r.UnknownCount, "truncated": r.Truncated, "next_cursor": r.NextCursor, "note": groupEmptyCaveat,
	})
}
