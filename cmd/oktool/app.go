package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/why"
)

func newAppCmd(opts *rootOptions) *cobra.Command {
	get := newAppGetCmd(opts)
	cmd := &cobra.Command{
		Use:   "app [<id|label>]",
		Short: "Read Okta apps",
		Long: `Read Okta apps. "okt app <id|label>" is a shortcut for "okt app get <id|label>"
and accepts the same flags. A subcommand name always wins: for an app labelled
literally "get", "link", "members", "orphaned" or "unused" use "okt app get <label>".`,
		Example:     "  okt app Slack\n  okt app 0oa1abcd2EFGH3ij4k56 -o json",
		Args:        shortcutArgs("app"),
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(get)
	cmd.AddCommand(newAppLinkCmd(opts))
	cmd.AddCommand(newAppMembersCmd(opts))
	cmd.AddCommand(newAppOrphanedCmd(opts))
	cmd.AddCommand(newAppUnusedCmd(opts))
	return cmd
}

// builtInAppNote explains why the assignment lists of a built-in app are not
// the access list.
const builtInAppNote = "Built-in Okta app: every active user can use it without an assignment, so these lists are not the access list."

// appRef is the app identity in the result.
type appRef struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// appMembersResult is the JSON `result` of `app members`. Part of the contract.
type appMembersResult struct {
	NextCursor      string         `json:"next_cursor,omitempty"`
	Scope           string         `json:"scope,omitempty"`
	GroupsQueried   bool           `json:"groups_queried"`
	FilterNote      string         `json:"filter_note,omitempty"`
	App             appRef         `json:"app"`
	BuiltIn         bool           `json:"built_in"`       // first-party app usable without an assignment (exact name match)
	Note            string         `json:"note,omitempty"` // set when built_in
	Users           []okta.AppUser `json:"users"`          // sorted by login, then id; never null
	UsersTruncated  bool           `json:"users_truncated"`
	Groups          []okta.Group   `json:"groups"` // sorted by name, then id; never null
	GroupsTruncated bool           `json:"groups_truncated"`
}

func newAppMembersCmd(opts *rootOptions) *cobra.Command {
	var limit int
	var scope, after string
	cmd := &cobra.Command{
		Use:   "members <app-id|label>",
		Short: "List the users and groups Okta reports as assigned to an app",
		Long: `List the assignments Okta reports for an app: users (id, Okta login, Okta
status, scope USER = direct, GROUP = via a group) and assigned groups (id,
name). Email, profile and app credentials are not returned.

<app> is an app ID (0oa...) or the app's label (case-insensitive exact match;
several matches, or only prefix matches, are AMBIGUOUS).

Return at most --limit entries (1..1000, default 20) per unfinished list.
Use --after next_cursor with the same app and scope. Omit --limit on resume
or repeat its original value. Native request sizes stay fixed: up to 200 per
request, at most max(1, floor(limit/200)) requests per stream before retries.
For limits below 20 we slice a native 20-group page across calls. A short
page may still have a cursor. Each page is sorted by login or name, then id.

--scope USER|GROUP filters a bounded page of user assignments locally and
skips assigned groups. An empty filtered page is not proof of no assignments:
users_truncated means source pages remain, not that another match exists.
No next_cursor means the read is finished.

This is the list of assignments Okta reports. It is NOT a sign-in guarantee:
user status, app status, sign-on policies and MFA still apply. Use
"okt access check <user> <app>" for one user. Built-in apps (okta_enduser,
okta_browser_plugin) are usable by every active user without an assignment, so their
assignment list is not the access list ("built_in": true).`,
		Example: `  okt app members Slack -o json
  okt app members 0oa1abcd2EFGH3ij4k56 --limit 500 -o csv`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return usageError{fmt.Errorf("app must not be empty or blank")}
			}
			if looksLikeAppID(args[0]) && !okta.ValidAppPathID(args[0]) {
				return usageError{fmt.Errorf("invalid app ID")}
			}
			if limit < 1 || limit > maxMembersLimit {
				return usageError{fmt.Errorf("invalid --limit %d: want 1..%d", limit, maxMembersLimit)}
			}
			if cmd.Flags().Changed("scope") && scope != okta.ScopeUser && scope != okta.ScopeGroup {
				return usageError{fmt.Errorf("invalid --scope: want USER or GROUP")}
			}
			var cursor appCursor
			resume := cmd.Flags().Changed("after")
			if resume {
				var err error
				cursor, err = parseAppCursor(after)
				if err != nil {
					return err
				}
				if looksLikeAppID(args[0]) && cursor.App != args[0] {
					return usageError{fmt.Errorf("--after app mismatch")}
				}
				if cmd.Flags().Changed("limit") && limit != cursor.Limit {
					return usageError{fmt.Errorf("--after limit mismatch: omit --limit or reuse the initial value")}
				}
				limit = cursor.Limit
				if cursor.Scope != scope {
					return usageError{fmt.Errorf("--after scope mismatch")}
				}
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
			if resume && cursor.App != app.ID {
				return usageError{fmt.Errorf("--after app mismatch")}
			}
			cursor.Version, cursor.App, cursor.Scope, cursor.Limit = 1, app.ID, scope, limit
			var us okta.AppUsers
			var gs okta.AppGroupAssignments
			if !resume || cursor.Users != "" {
				us, err = r.ListAppUsers(ctx, app.ID, cursor.Users, limit)
				if err != nil {
					return err
				}
			}
			groupsQueried := scope == "" && (!resume || cursor.Groups != "" || cursor.Skip != 0)
			if groupsQueried {
				gs, err = r.ListAppGroupAssignments(ctx, app.ID, cursor.Groups, max(20, limit))
				if err != nil {
					return err
				}
				gs.Groups, err = cursor.consumeGroupPage(gs)
				if err != nil {
					return err
				}
			}
			cursor.Users = us.NextAfter
			if scope != "" {
				matches := us.Users[:0]
				for _, u := range us.Users {
					if u.Scope == scope {
						matches = append(matches, u)
					}
				}
				us.Users = matches
			}
			res := appMembersResult{
				Scope:           scope,
				GroupsQueried:   groupsQueried,
				App:             appRef{ID: app.ID, Label: app.Label, Name: app.Name, Status: app.Status},
				BuiltIn:         why.IsBuiltInApp(app.Name),
				Users:           nonNil(us.Users),
				UsersTruncated:  us.NextAfter != "",
				Groups:          nonNil(gs.Groups),
				GroupsTruncated: cursor.Groups != "" || cursor.Skip != 0,
			}
			if scope != "" {
				res.FilterNote = "User assignments filtered on this source page; an empty page does not imply no assignments. Assigned groups not queried."
			}
			if res.UsersTruncated || res.GroupsTruncated {
				res.NextCursor, err = cursor.encode()
				if err != nil {
					return fmt.Errorf("invalid continuation: %w", okta.ErrAPI)
				}
			}
			if res.BuiltIn {
				res.Note = builtInAppNote
			}
			if opts.output == outputCSV {
				return writeAppCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppMembersText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum entries returned per unfinished list, 1..1000 (omit or repeat on resume)")
	cmd.Flags().StringVar(&scope, "scope", "", "only user assignments with scope USER or GROUP; skip assigned groups")
	cmd.Flags().StringVar(&after, "after", "", "opaque next_cursor for the same app and scope")
	return cmd
}

func printAppMembersText(w io.Writer, r appMembersResult, st styler) error {
	fmt.Fprintf(w, "App: %s (%s, %s, %s)\n", groupText(r.App.Label), groupText(r.App.ID), groupText(r.App.Name), groupText(r.App.Status))
	if r.BuiltIn {
		if err := fprintProse(w, "Note: "+r.Note); err != nil {
			return err
		}
	}
	fmt.Fprintf(w, "Users: %d\n", len(r.Users))
	tw := st.newTable(w)
	for _, u := range r.Users {
		tw.row(st.plainCell("  "+groupText(u.Login)), st.statusCell(groupText(u.Status)), st.plainCell(groupText(u.Scope)), st.plainCell(groupText(u.ID)))
	}
	if err := tw.flush(); err != nil {
		return err
	}
	if r.UsersTruncated {
		fmt.Fprintln(w, "Truncated: more user assignment source pages remain.")
	}
	if r.FilterNote != "" {
		fmt.Fprintln(w, r.FilterNote)
	} else if !r.GroupsQueried {
		fmt.Fprintln(w, "Groups: already finished")
	} else {
		fmt.Fprintf(w, "Groups: %d\n", len(r.Groups))
	}
	for _, g := range r.Groups {
		name := g.Name
		if name == "" {
			name = "(name not reported)"
		}
		tw.row(st.plainCell("  "+groupText(name)), st.plainCell(groupText(g.ID)))
	}
	if err := tw.flush(); err != nil {
		return err
	}
	if r.GroupsTruncated {
		fmt.Fprintln(w, "Truncated: more group assignments or source pages remain.")
	}
	if r.NextCursor != "" {
		fmt.Fprintf(w, "Next cursor (--after): %s\n", groupText(r.NextCursor))
	}
	return fprintProse(w, "Note: these are assignments Okta reports, not a sign-in guarantee; use `okt access check <user> <app>` for one user.")
}
