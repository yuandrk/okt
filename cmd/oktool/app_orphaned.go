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
	defaultOrphanedLimit = 5
	maxOrphanedLimit     = 10
	orphanedCaveat       = "Apps listed here showed no user or group assignment to this caller at read time. That is not evidence the app is unused or safe to delete: service and API apps may need no assignments, the read is not atomic, and it depends on what the caller can see."
)

// appOrphanedResult is the JSON `result` of `app orphaned`. Part of the contract.
type appOrphanedResult struct {
	Scanned    int        `json:"scanned"` // apps examined on this page, all statuses
	Apps       []okta.App `json:"apps"`    // no visible user or group assignment; page order; never null
	Truncated  bool       `json:"truncated"`
	NextCursor string     `json:"next_cursor,omitempty"`
	Caveat     string     `json:"caveat"`
}

// appOrphanedCursor is a versioned, bounded token bound to the limit: no
// credentials, URL or fetched rows. It is distinct from other cursors by prefix.
type appOrphanedCursor struct {
	after string
	limit int
}

func (c appOrphanedCursor) encode() string {
	return strings.Join([]string{"ao1", strconv.Itoa(c.limit), b64(c.after)}, ".")
}

func parseAppOrphanedCursor(s string) (appOrphanedCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 4096 {
		return appOrphanedCursor{}, invalid
	}
	p := strings.Split(s, ".")
	if len(p) != 3 || p[0] != "ao1" {
		return appOrphanedCursor{}, invalid
	}
	n, err := strconv.Atoi(p[1])
	a, e := base64.RawURLEncoding.DecodeString(p[2])
	c := appOrphanedCursor{string(a), n}
	if err != nil || e != nil || n < 1 || n > maxOrphanedLimit || c.after == "" || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return appOrphanedCursor{}, invalid
	}
	return c, nil
}

func newAppOrphanedCmd(opts *rootOptions) *cobra.Command {
	var after string
	var limit int
	cmd := &cobra.Command{
		Use:   "orphaned",
		Short: "List apps with no visible user or group assignment, one small page",
		Long: `Scan one small page of apps (any status) and list those with no user and no
group assignment visible to this caller: label, name, id, status and sign-on
mode. Each scanned app costs one or two reads (users first, groups only when
no user is assigned), made one after another.

"Orphaned" means no assignment was visible at read time. It is not evidence
that the app is unused or safe to delete: service and API apps may need no
assignments, the read is not atomic, and it depends on what the caller can see.

--limit bounds the apps scanned per call (1..` + strconv.Itoa(maxOrphanedLimit) + `, default ` + strconv.Itoa(defaultOrphanedLimit) + `). A page can have
no matches and still be truncated. When truncated, resume with
--after="$next_cursor"; the token is bound to the limit (omit --limit to reuse
the original size). Any Okta error (including 403 or 404, or an exhausted
--max-requests budget) fails the whole command with exit 2 and no partial
list. Finding nothing is normal and exits 0.

Works with OKTA_ORG_URL and OKTA_API_TOKEN, or a browser session with
okta.apps.read.`,
		Example: `  okt app orphaned
  okt app orphaned --limit 10 -o json
  okt app orphaned -o csv`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 || limit > maxOrphanedLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", maxOrphanedLimit)}
			}
			var cursor appOrphanedCursor
			if cmd.Flags().Changed("after") {
				var err error
				if cursor, err = parseAppOrphanedCursor(after); err != nil {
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
			ctx := cmd.Context()
			page, err := r.ListAppsPage(ctx, "", "", cursor.after, limit)
			if err != nil {
				return err
			}
			if err := validateOrphanedPage(page, cursor.after, limit); err != nil {
				return err
			}
			res := appOrphanedResult{Scanned: len(page.Apps), Apps: []okta.App{}, Caveat: orphanedCaveat}
			for _, a := range page.Apps {
				assigned, err := r.GetAppAssignmentPresence(ctx, a.ID)
				if err != nil {
					return err // all or nothing: no partial list
				}
				if !assigned {
					res.Apps = append(res.Apps, a)
				}
			}
			if page.NextAfter != "" {
				res.Truncated = true
				res.NextCursor = (appOrphanedCursor{after: page.NextAfter, limit: limit}).encode()
			}
			if opts.output == outputCSV {
				return writeAppOrphanedCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppOrphanedText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultOrphanedLimit, fmt.Sprintf("maximum apps scanned per call, 1..%d", maxOrphanedLimit))
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the original limit")
	return cmd
}

// validateOrphanedPage checks the whole page before any per-app read, so a bad
// page is an error and IDs never reach a request path unchecked.
func validateOrphanedPage(page okta.AppsPage, after string, limit int) error {
	bad := func(why string) error { return fmt.Errorf("list apps: %w: %s", okta.ErrAPI, why) }
	if len(page.Apps) > limit {
		return bad("page larger than the requested limit")
	}
	seen := make(map[string]struct{}, len(page.Apps))
	for _, a := range page.Apps {
		if !okta.ValidAppPathID(a.ID) {
			return bad("invalid app ID")
		}
		if _, dup := seen[a.ID]; dup {
			return bad("duplicate app ID")
		}
		seen[a.ID] = struct{}{}
	}
	if page.NextAfter != "" && (!okta.ValidAppAfter(page.NextAfter) || page.NextAfter == after) {
		return bad("invalid pagination cursor")
	}
	return nil
}

func printAppOrphanedText(w io.Writer, r appOrphanedResult, st styler) error {
	fmt.Fprintf(w, "Scanned: %d  No visible assignment: %d\n", r.Scanned, len(r.Apps))
	if len(r.Apps) > 0 {
		tw := st.newTable(w)
		tw.row(st.headCell("LABEL"), st.headCell("STATUS"), st.headCell("SIGN-ON"), st.headCell("NAME"), st.headCell("ID"))
		for _, a := range r.Apps {
			tw.row(st.plainCell(groupText(a.Label)), st.statusCell(groupText(a.Status)), st.plainCell(groupText(a.SignOnMode)), st.plainCell(groupText(a.Name)), st.plainCell(groupText(a.ID)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	} else if err := fprintProse(w, "No app on this page lacked a visible assignment."); err != nil {
		return err
	}
	if r.Truncated {
		fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
	}
	return fprintProse(w, "Note: "+r.Caveat)
}

func writeAppOrphanedCSV(out, meta io.Writer, r appOrphanedResult) error {
	rows := make([][]string, 0, len(r.Apps))
	for _, a := range r.Apps {
		rows = append(rows, []string{a.ID, a.Label, a.Name, a.Status, a.SignOnMode})
	}
	return writeCSVPage(out, meta, []string{"id", "label", "name", "status", "sign_on_mode"}, rows, map[string]any{
		"scanned": r.Scanned, "truncated": r.Truncated, "next_cursor": r.NextCursor, "caveat": r.Caveat,
	})
}
