package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

func newUserCmd(opts *rootOptions) *cobra.Command {
	get := newUserGetCmd(opts)
	cmd := &cobra.Command{
		Use:   "user [<id|login>]",
		Short: "Read Okta users",
		Long: `Read Okta users. "okt user <id|login>" is a shortcut for "okt user get <id|login>"
and accepts the same flags. A subcommand name always wins: for a login that is
literally "get", "diff", "timeline", "troubleshoot", "factors", "fastpass", "devices", "psso", "peers", "access" or "search" use "okt user get <login>".`,
		Example:     "  okt user alice@example.com\n  okt user 00u1abcd2EFGH3ij4k5 -o json",
		Args:        shortcutArgs("user"),
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(get, newUserDiffCmd(opts), newUserTimelineCmd(opts), newUserTroubleshootCmd(opts), newUserFactorsCmd(opts), newUserDevicesCmd(opts), newUserPSSOCmd(opts), newUserFastPassCmd(opts), newUserPeersCmd(opts), newUserAccessCmd(opts), newUserSearchCmd(opts))
	return cmd
}

// userGetResult is the JSON `result` of `user get`. Part of the contract.
//
// `dates` is a sibling of `user` (not inside it, so `why` output is
// unchanged): lifecycle timestamps in RFC 3339 UTC, each omitted when absent.
// `last_login` is Okta's recorded last successful login and may be missing.
type userGetResult struct {
	User            okta.User      `json:"user"`
	Dates           okta.UserDates `json:"dates"`
	Groups          []okta.Group   `json:"groups"`
	GroupsTotal     *int           `json:"groups_total"`
	GroupsTruncated bool           `json:"groups_truncated"`
	NextCursor      string         `json:"next_cursor,omitempty"`
	Factors         []okta.Factor  `json:"factors"`
	resumed         bool           // --after used: earlier groups are not part of this page
}

// Versioned, bounded token: no login, credentials, URL or fetched rows.
type userCursor struct {
	id, after string
	limit     int
}

func (c userCursor) encode() string {
	enc := base64.RawURLEncoding.EncodeToString
	return "ug1." + strconv.Itoa(c.limit) + "." + enc([]byte(c.id)) + "." + enc([]byte(c.after))
}

func parseUserCursor(s string) (userCursor, error) {
	invalid := usageError{fmt.Errorf("invalid --after: use the returned next_cursor unchanged")}
	if len(s) > 2048 {
		return userCursor{}, invalid
	}
	p := strings.SplitN(s, ".", 4)
	if len(p) != 4 || p[0] != "ug1" {
		return userCursor{}, invalid
	}
	n, err := strconv.Atoi(p[1])
	id, e1 := base64.RawURLEncoding.DecodeString(p[2])
	a, e2 := base64.RawURLEncoding.DecodeString(p[3])
	c := userCursor{string(id), string(a), n}
	if err != nil || e1 != nil || e2 != nil || n < 1 || n > okta.MaxUserGroupsLimit || !okta.ValidUserGroupRef(c.id) || !okta.ValidAppAfter(c.after) || c.encode() != s {
		return userCursor{}, invalid
	}
	return c, nil
}

func newUserGetCmd(opts *rootOptions) *cobra.Command {
	var limit int
	var after string
	cmd := &cobra.Command{
		Use:   "get <id|login>",
		Short: "Show a user's status, lifecycle dates, one page of groups and enrolled MFA factors",
		Long: `Show a user's status, lifecycle dates (created, activated, status changed,
last login, last updated, password changed), groups and enrolled MFA factors.

Groups are sorted within each page (default 20). Use --after with next_cursor
to resume for the same user; omit --limit to reuse the original size.
groups_total is null unless this invocation observed the complete membership.
For one group, prefer group members <group> --user <exact-login-or-id> when supported.

Dates are RFC 3339 UTC and omitted when Okta does not report them.
last_login is Okta's recorded last successful login; dates Okta has not recorded are omitted. Times are UTC, to the second.`,
		Example: `  okt user get alice@example.com
  okt user get 00u1abcd2EFGH3ij4k5 -o json
  okt user get alice@example.com -o mermaid
  okt user get alice@example.com -o tree`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyViews,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !okta.ValidUserGroupRef(args[0]) {
				return usageError{fmt.Errorf("expected a nonblank user ID or login without surrounding whitespace or path separators")}
			}
			if limit < 1 || limit > okta.MaxUserGroupsLimit {
				return usageError{fmt.Errorf("--limit must be 1..%d", okta.MaxUserGroupsLimit)}
			}
			var cursor userCursor
			resume := cmd.Flags().Changed("after")
			if resume {
				var err error
				cursor, err = parseUserCursor(after)
				if err != nil {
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

			u, err := r.GetUser(ctx, args[0])
			if err != nil {
				return err
			}
			// A login or shortname can look like an ID. Only GetUser's
			// returned ID identifies the user for membership and continuation.
			if !okta.ValidUserGroupRef(u.ID) {
				return fmt.Errorf("invalid returned user identity: %w", okta.ErrAPI)
			}
			if resume && u.ID != cursor.id {
				return usageError{fmt.Errorf("--after user mismatch")}
			}
			page, err := r.ListUserGroupsPage(ctx, u.ID, cursor.after, limit)
			if err != nil {
				return err
			}
			factors, err := r.ListFactors(ctx, u.ID)
			if err != nil {
				return err
			}
			res := userGetResult{User: u, Dates: u.Dates, Groups: nonNil(page.Groups), Factors: nonNil(factors), GroupsTruncated: page.NextAfter != "", resumed: resume}
			if res.GroupsTruncated {
				res.NextCursor = (userCursor{id: u.ID, after: page.NextAfter, limit: limit}).encode()
			} else if !resume {
				n := len(res.Groups)
				res.GroupsTotal = &n
			}
			switch opts.output {
			case outputMermaid:
				return writeUserMermaid(cmd.OutOrStdout(), res)
			case outputTree:
				return writeUserTree(cmd.OutOrStdout(), res, opts.style())
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum groups per page, 1..200")
	cmd.Flags().StringVar(&after, "after", "", "resume with next_cursor for the same user and original limit")
	return cmd
}

// nonNil makes empty lists encode as [] instead of null: easier for agents.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func printUserText(w io.Writer, r userGetResult, st styler) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "User:\t%s (%s)\n", groupText(r.User.Login), groupText(r.User.ID))
	if r.User.DisplayName != "" {
		fmt.Fprintf(tw, "Name:\t%s\n", groupText(r.User.DisplayName))
	}
	fmt.Fprintf(tw, "Status:\t%s\n", st.status(groupText(r.User.Status)))
	for _, d := range []struct{ label, val string }{
		{"Created", r.Dates.Created},
		{"Activated", r.Dates.Activated},
		{"Status changed", r.Dates.StatusChanged},
		{"Last login", r.Dates.LastLogin},
		{"Last updated", r.Dates.LastUpdated},
		{"Password changed", r.Dates.PasswordChanged},
	} {
		if d.val != "" {
			fmt.Fprintf(tw, "%s:\t%s\n", d.label, groupText(d.val))
		}
	}
	if r.GroupsTotal != nil {
		fmt.Fprintf(tw, "Groups:\t%d\n", *r.GroupsTotal)
	} else {
		fmt.Fprintf(tw, "Groups (this page):\t%d (total unknown)\n", len(r.Groups))
	}
	for _, g := range r.Groups {
		fmt.Fprintf(tw, "\t- %s (%s)\n", groupText(g.Name), groupText(g.ID))
	}
	if r.NextCursor != "" {
		fmt.Fprintf(tw, "Next cursor (--after):\t%s\n", groupText(r.NextCursor))
	}
	fmt.Fprintf(tw, "Factors:\t%d\n", len(r.Factors))
	for _, f := range r.Factors {
		fmt.Fprintf(tw, "\t- %s / %s [%s]\n", groupText(f.Type), groupText(f.Provider), st.status(groupText(f.Status)))
	}
	return tw.Flush()
}
