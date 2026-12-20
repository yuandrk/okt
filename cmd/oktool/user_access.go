package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// Fixed bounds of `user access`. They are never raised by a flag.
const (
	accessDefaultLimit   = 10
	accessMaxGroupsRead  = okta.MaxUserGroupsLimit // one page of the user's groups, shared by all rows
	accessMaxAssignments = 200                     // one page of assigned groups per GROUP app
	accessCaveat         = "Assignment records Okta returned for this user, not a claim of effective access: sign-on policies, app and assignment status, and other rules still decide whether sign-in works. Matched groups are evidence from two bounded reads, not authoritative provenance."
)

// Values of userAccessApp.Via and userAccessApp.GroupEvidence.
const (
	accessViaDirect = "direct"
	accessViaGroup  = "group"
	evidenceNA      = "not_applicable" // direct assignment: no group is involved
	evidenceMatched = "matched"        // at least one group ID is in both reads
	evidenceUnknown = "unknown"        // no group ID is in both reads
)

type userAccessApp struct {
	ID               string      `json:"id"`
	Label            string      `json:"label"`
	Name             string      `json:"name"`
	AppStatus        string      `json:"app_status"`
	SignOnMode       string      `json:"sign_on_mode,omitempty"`
	Scope            string      `json:"scope"` // Okta's scope: USER or GROUP
	Via              string      `json:"via"`   // direct (USER) or group (GROUP)
	AssignmentStatus string      `json:"assignment_status"`
	GroupEvidence    string      `json:"group_evidence"`
	MatchedGroups    []peerGroup `json:"matched_groups"` // groups present in the user's groups and the app's assigned groups
	Incomplete       bool        `json:"incomplete"`     // GROUP row whose group evidence was clipped by a source continuation
}

// userAccessResult is the JSON `result` of `user access`. Part of the contract.
//
// truncated is true when more apps exist (next_cursor) or any row's group
// evidence is incomplete.
type userAccessResult struct {
	User                 peersUser       `json:"user"`
	Limit                int             `json:"limit"`
	Apps                 []userAccessApp `json:"apps"` // sorted within the page by label, then id; never null
	AppsTruncated        bool            `json:"apps_truncated"`
	UserGroupsIncomplete bool            `json:"user_groups_incomplete"` // read only for GROUP rows
	RowsIncomplete       int             `json:"rows_incomplete"`
	Truncated            bool            `json:"truncated"`
	NextCursor           string          `json:"next_cursor,omitempty"`
	Note                 string          `json:"note"`
}

// Versioned, bounded token: no login, credentials, URL or fetched rows.
type accessCursor struct {
	id, after string
	limit     int
}

func (c accessCursor) encode() string {
	enc := base64.RawURLEncoding.EncodeToString
	return "ua1." + strconv.Itoa(c.limit) + "." + enc([]byte(c.id)) + "." + enc([]byte(c.after))
}

func parseAccessCursor(s string) (accessCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return accessCursor{}, invalid
	}
	p := strings.SplitN(s, ".", 4)
	if len(p) != 4 || p[0] != "ua1" {
		return accessCursor{}, invalid
	}
	n, err := strconv.Atoi(p[1])
	id, e1 := base64.RawURLEncoding.DecodeString(p[2])
	a, e2 := base64.RawURLEncoding.DecodeString(p[3])
	c := accessCursor{string(id), string(a), n}
	if err != nil || e1 != nil || e2 != nil || n < 1 || n > okta.MaxUserAppsLimit || !okta.ValidUserGroupRef(c.id) || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return accessCursor{}, invalid
	}
	return c, nil
}

func newUserAccessCmd(opts *rootOptions) *cobra.Command {
	var limit int
	var after string
	cmd := &cobra.Command{
		Use:   "access <id|login>",
		Short: "List one page of the apps a user is assigned to, directly or through a group (assignments, not effective access)",
		Long: `List the apps Okta reports as assigned to <user>: one bounded page of up to
--limit apps (1..20, default 10), sorted within the page by label then ID.

Per app: the app status and the assignment status are separate fields. Scope
USER means the user is assigned directly (via "direct"); GROUP means Okta
reports the assignment as coming through a group (via "group").

For GROUP rows only, okt reads one page (at most 200) of the user's groups,
once, and one page (at most 200) of assigned groups per GROUP app, and lists
the group IDs found in both as matched_groups. That is evidence, not
authoritative provenance: group_evidence is "unknown" when no group matches.
When either source indicates continuation, the row is marked incomplete.
truncated is true when more apps exist (resume with --after="$next_cursor"; the
token is bound to the user and limit, omit --limit to reuse the original size)
or any row is incomplete.

This lists assignment records. It does not claim effective access: sign-on
policies and other rules still apply. Any read error exits 2 with no partial
result. <user> is resolved as in "user get" (ID, login or login shortname).`,
		Example: `  okt user access alice@example.com
  okt user access alice@example.com --limit 20 -o json
  okt user access alice@example.com -o csv`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !okta.ValidUserGroupRef(args[0]) {
				return usageError{fmt.Errorf("expected a nonblank user ID or login without surrounding whitespace or path separators")}
			}
			if limit < 1 || limit > okta.MaxUserAppsLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxUserAppsLimit)}
			}
			var cursor accessCursor
			resume := cmd.Flags().Changed("after")
			if resume {
				var err error
				if cursor, err = parseAccessCursor(after); err != nil {
					return err
				}
				if cmd.Flags().Changed("limit") && limit != cursor.limit {
					return usageError{fmt.Errorf("--after limit mismatch: omit --limit or reuse the initial value")}
				}
				limit = cursor.limit
			}
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			if okta.IsOktaUserID(args[0]) && u.ID != args[0] {
				return accessAPIError("user identity mismatch")
			}
			if resume && u.ID != cursor.id {
				return usageError{fmt.Errorf("--after user mismatch")}
			}
			res, err := findUserAccess(cmd, r, u, cursor.after, limit)
			if err != nil {
				return err
			}
			if opts.output == outputCSV {
				return writeUserAccessCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserAccessText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", accessDefaultLimit, "maximum apps per page, 1..20")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same user and original limit")
	return cmd
}

func accessAPIError(what string) error {
	return fmt.Errorf("%s: %w", what, okta.ErrAPI)
}

// findUserAccess does all I/O after the user lookup; any error aborts with no
// partial result.
func findUserAccess(cmd *cobra.Command, r okta.Reader, u okta.User, after string, limit int) (userAccessResult, error) {
	ctx := cmd.Context()
	page, err := r.ListUserAppsPage(ctx, u.ID, after, limit)
	if err != nil {
		return userAccessResult{}, err
	}
	if len(page.Apps) > limit {
		return userAccessResult{}, accessAPIError("user apps page exceeds the requested limit")
	}
	seenApp := map[string]bool{}
	hasGroupRow := false
	for _, a := range page.Apps {
		if !okta.ValidAppPathID(a.App.ID) || seenApp[a.App.ID] {
			return userAccessResult{}, accessAPIError("invalid or duplicate app identity")
		}
		seenApp[a.App.ID] = true
		switch a.Scope {
		case okta.ScopeUser:
		case okta.ScopeGroup:
			hasGroupRow = true
		default:
			return userAccessResult{}, accessAPIError("unknown assignment scope")
		}
	}
	if page.NextAfter != "" && (page.NextAfter == after || !okta.ValidAppAfter(page.NextAfter)) {
		return userAccessResult{}, accessAPIError("invalid user apps continuation")
	}

	res := userAccessResult{
		User:          peersUser{ID: u.ID, Login: u.Login},
		Limit:         limit,
		Apps:          []userAccessApp{},
		AppsTruncated: page.NextAfter != "",
		Note:          accessCaveat,
	}
	userGroups := map[string]string{} // valid group ID -> name
	if hasGroupRow {
		gp, err := r.ListUserGroupsPage(ctx, u.ID, "", accessMaxGroupsRead)
		if err != nil {
			return userAccessResult{}, err
		}
		if len(gp.Groups) > accessMaxGroupsRead {
			return userAccessResult{}, accessAPIError("user groups page exceeds the requested limit")
		}
		res.UserGroupsIncomplete = gp.NextAfter != ""
		for _, g := range gp.Groups {
			if !okta.ValidAppPathID(g.ID) {
				return userAccessResult{}, accessAPIError("invalid user group identity")
			}
			userGroups[g.ID] = g.Name
		}
	}
	for _, a := range page.Apps {
		row := userAccessApp{
			ID: a.App.ID, Label: a.App.Label, Name: a.App.Name, AppStatus: a.App.Status, SignOnMode: a.App.SignOnMode,
			Scope: a.Scope, AssignmentStatus: a.AssignmentStatus, MatchedGroups: []peerGroup{},
		}
		if a.Scope == okta.ScopeUser {
			row.Via, row.GroupEvidence = accessViaDirect, evidenceNA
			res.Apps = append(res.Apps, row)
			continue
		}
		row.Via = accessViaGroup
		as, err := r.ListAppGroupAssignments(ctx, a.App.ID, "", accessMaxAssignments)
		if err != nil {
			return userAccessResult{}, err
		}
		if len(as.Groups) > accessMaxAssignments {
			return userAccessResult{}, accessAPIError("app group assignments page exceeds the requested limit")
		}
		seenGroup := map[string]bool{}
		for _, g := range as.Groups {
			if !okta.ValidAppPathID(g.ID) {
				return userAccessResult{}, accessAPIError("invalid app group assignment identity")
			}
			name, ok := userGroups[g.ID]
			if !ok || seenGroup[g.ID] {
				continue
			}
			seenGroup[g.ID] = true
			if name == "" {
				name = g.Name
			}
			row.MatchedGroups = append(row.MatchedGroups, peerGroup{ID: g.ID, Name: name})
		}
		sort.Slice(row.MatchedGroups, func(i, j int) bool {
			x, y := row.MatchedGroups[i], row.MatchedGroups[j]
			return x.Name < y.Name || (x.Name == y.Name && x.ID < y.ID)
		})
		row.GroupEvidence = evidenceUnknown
		if len(row.MatchedGroups) > 0 {
			row.GroupEvidence = evidenceMatched
		}
		row.Incomplete = res.UserGroupsIncomplete || as.NextAfter != ""
		if row.Incomplete {
			res.RowsIncomplete++
		}
		res.Apps = append(res.Apps, row)
	}
	res.Truncated = res.AppsTruncated || res.RowsIncomplete > 0
	if res.AppsTruncated {
		res.NextCursor = (accessCursor{id: u.ID, after: page.NextAfter, limit: limit}).encode()
	}
	return res, nil
}

func accessGroupsText(gs []peerGroup) string {
	parts := make([]string, len(gs))
	for i, g := range gs {
		parts[i] = groupText(g.Name) + " (" + groupText(g.ID) + ")"
	}
	return strings.Join(parts, ", ")
}

func printUserAccessText(w io.Writer, r userAccessResult, st styler) error {
	if _, err := fmt.Fprintf(w, "User: %s (%s)\n", groupText(r.User.Login), groupText(r.User.ID)); err != nil {
		return err
	}
	if len(r.Apps) == 0 {
		fmt.Fprintln(w, "No app assignments found.")
	} else {
		tw := st.newTable(w)
		tw.row(st.headCell("APP"), st.headCell("APP STATUS"), st.headCell("ASSIGNMENT"), st.headCell("SCOPE"), st.headCell("VIA"), st.headCell("GROUP EVIDENCE"), st.headCell("ID"))
		for _, a := range r.Apps {
			ev := a.GroupEvidence
			switch {
			case a.GroupEvidence == evidenceMatched:
				ev = accessGroupsText(a.MatchedGroups)
			case a.GroupEvidence == evidenceNA:
				ev = "-"
			}
			if a.Incomplete {
				ev += " [incomplete]"
			}
			tw.row(st.plainCell(groupText(a.Label)), st.statusCell(groupText(a.AppStatus)), st.statusCell(groupText(a.AssignmentStatus)),
				st.plainCell(groupText(a.Scope)), st.plainCell(a.Via), st.plainCell(ev), st.plainCell(groupText(a.ID)))
		}
		if err := tw.flush(); err != nil {
			return err
		}
	}
	if r.UserGroupsIncomplete {
		fmt.Fprintln(w, "Incomplete: Okta indicated more groups for the user; subsequent pages were not read (up to 200 read).")
	}
	if r.RowsIncomplete > 0 {
		fmt.Fprintf(w, "Incomplete: group evidence for %d row(s) is clipped by a source continuation; matches may be missing.\n", r.RowsIncomplete)
	}
	if r.AppsTruncated {
		fmt.Fprintf(w, "Truncated: more apps exist; resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
	} else if r.Truncated {
		fmt.Fprintln(w, "Truncated: yes (group evidence incomplete).")
	}
	_, err := fmt.Fprintln(w, r.Note)
	return err
}

func writeUserAccessCSV(out, meta io.Writer, r userAccessResult) error {
	rows := make([][]string, 0, len(r.Apps))
	for _, a := range r.Apps {
		rows = append(rows, []string{a.ID, a.Label, a.Name, a.AppStatus, a.SignOnMode, a.Scope, a.Via, a.AssignmentStatus,
			a.GroupEvidence, accessGroupsText(a.MatchedGroups), strconv.FormatBool(a.Incomplete)})
	}
	return writeCSVPage(out, meta, []string{"app_id", "label", "name", "app_status", "sign_on_mode", "scope", "via", "assignment_status", "group_evidence", "matched_groups", "incomplete"}, rows, map[string]any{
		"user_id": r.User.ID, "apps_truncated": r.AppsTruncated, "user_groups_incomplete": r.UserGroupsIncomplete,
		"rows_incomplete": r.RowsIncomplete, "truncated": r.Truncated, "next_cursor": r.NextCursor,
	})
}
