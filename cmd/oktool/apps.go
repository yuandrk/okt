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

const defaultAppsLimit = 50

// appsResult is the JSON `result` of `apps`. Part of the contract.
type appsResult struct {
	Apps       []okta.App `json:"apps"` // sorted within the page by label, then id; never null
	Truncated  bool       `json:"truncated"`
	NextCursor string     `json:"next_cursor,omitempty"`
}

// appsCursor is a versioned, bounded token bound to the search, status and
// limit: no credentials, URL or fetched rows.
type appsCursor struct {
	search, status, after string
	limit                 int
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func (c appsCursor) encode() string {
	return strings.Join([]string{"ap1", b64(c.search), c.status, strconv.Itoa(c.limit), b64(c.after)}, ".")
}

func parseAppsCursor(s string) (appsCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 4096 {
		return appsCursor{}, invalid
	}
	p := strings.Split(s, ".")
	if len(p) != 5 || p[0] != "ap1" || (p[2] != "" && !okta.ValidAppStatus(p[2])) {
		return appsCursor{}, invalid
	}
	n, err := strconv.Atoi(p[3])
	q, e1 := base64.RawURLEncoding.DecodeString(p[1])
	a, e2 := base64.RawURLEncoding.DecodeString(p[4])
	c := appsCursor{string(q), p[2], string(a), n}
	if err != nil || e1 != nil || e2 != nil || n < 1 || n > okta.MaxAppsPageLimit || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return appsCursor{}, invalid
	}
	return c, nil
}

func newAppsCmd(opts *rootOptions) *cobra.Command {
	var search, status, after string
	var limit int
	cmd := &cobra.Command{
		Use:   "apps",
		Short: "List apps (label, ID, status, sign-on mode), one page",
		Long: `List Okta apps: label, name (app key), id, status and sign_on_mode. No
settings or credentials. Use it to find an app's label or ID.

--search is Okta's prefix match on label or name. --status is ACTIVE or
INACTIVE. One bounded read per call: up to --limit apps (1..200, default 50),
sorted within the page by label then id. When truncated, resume with
--after="$next_cursor"; the token is bound to the search, status and limit
(omit --limit to reuse the original size). An empty list is normal and exits 0.`,
		Example: `  okt apps --search sales
  okt apps --status INACTIVE --limit 100 -o json
  okt apps -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("status") && !okta.ValidAppStatus(status) {
				return usageError{fmt.Errorf("invalid --status: want one of %s", strings.Join(okta.AppStatuses, ", "))}
			}
			if limit < 1 || limit > okta.MaxAppsPageLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxAppsPageLimit)}
			}
			if len(search) > 256 {
				return usageError{fmt.Errorf("--search is too long (max 256 bytes)")}
			}
			var cursor appsCursor
			if cmd.Flags().Changed("after") {
				var err error
				if cursor, err = parseAppsCursor(after); err != nil {
					return err
				}
				if cursor.search != search || cursor.status != status {
					return usageError{fmt.Errorf("--after mismatch: use the cursor with the same --search and --status")}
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
			page, err := r.ListAppsPage(cmd.Context(), search, status, cursor.after, limit)
			if err != nil {
				return err
			}
			res := appsResult{Apps: nonNil(page.Apps), Truncated: page.NextAfter != ""}
			if res.Truncated {
				res.NextCursor = (appsCursor{search: search, status: status, after: page.NextAfter, limit: limit}).encode()
			}
			if opts.output == outputCSV {
				return writeAppsCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppsText(w, res, opts.style()) })
		},
	}
	cmd.Flags().StringVar(&search, "search", "", "prefix match on app label or name (Okta q)")
	cmd.Flags().StringVar(&status, "status", "", "only apps in this status: "+strings.Join(okta.AppStatuses, " or "))
	cmd.Flags().IntVar(&limit, "limit", defaultAppsLimit, "maximum apps per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same search, status and original limit")
	return cmd
}

func printAppsText(w io.Writer, r appsResult, st styler) error {
	if len(r.Apps) == 0 {
		fmt.Fprintln(w, "No apps found.")
	} else {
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
		_, err := fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

func writeAppsCSV(out, meta io.Writer, r appsResult) error {
	rows := make([][]string, 0, len(r.Apps))
	for _, a := range r.Apps {
		rows = append(rows, []string{a.ID, a.Label, a.Name, a.Status, a.SignOnMode})
	}
	return writeCSVPage(out, meta, []string{"id", "label", "name", "status", "sign_on_mode"}, rows, map[string]any{
		"truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
