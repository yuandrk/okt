package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/snapshot"
)

const (
	defaultGroupMembersLimit = 20
	defaultMembersLimit      = 100 // app members contract
	maxMembersLimit          = 1000
	// maxSnapshotMembers is the hard cap for --snapshot. A bigger group fails
	// with GROUP_TOO_LARGE (ErrGroupTooLarge); a snapshot is never partial.
	maxSnapshotMembers = 10000
)

func newGroupCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "group",
		Short:       "Read Okta groups",
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newGroupMembersCmd(opts), newGroupAppsCmd(opts), newGroupSourceCmd(opts), newGroupDiffCmd(opts), newGroupEmptyCmd(opts))
	return cmd
}

// groupMembersResult is the JSON `result` of `group members`. Part of the contract.
type groupMembersResult struct {
	Group      okta.GroupRef      `json:"group"`
	Members    []okta.GroupMember `json:"members"` // sorted by login, then id; never null
	Total      *int32             `json:"total"`
	NextCursor string             `json:"next_cursor,omitempty"`
	Truncated  bool               `json:"truncated"`
}

func newGroupMembersCmd(opts *rootOptions) *cobra.Command {
	var limit int
	var snap bool
	var after, user string
	cmd := &cobra.Command{
		Use:   "members <group-id|name>",
		Short: "List a group's members (id, login, status), or print a drift snapshot",
		Long: `List the members of a group: id, login and status only (no email or profile).

<group> is a group ID (00g...) or the group's name (case-insensitive exact
match; several matches, or only prefix matches, are AMBIGUOUS). Name lookup
cannot paginate; if its page is full or incomplete, retry with the group ID.

Each page returns up to --limit members (1..1000, default 20), sorted within
that page by login then id. When truncated, use the same --limit and --after="$cursor" to resume.
Native requests use min(limit,200) members, with only whole requests fitting
within the limit. A short or empty page may still carry a next_cursor.
The total is Okta's reported usersCount, null if unavailable.

--user searches for one exact login (case-insensitive) or user ID. Search is
eventually consistent: not_reported does not prove non-membership. APP_GROUP
search is unsupported. Do not combine --user with --after, --limit or --snapshot.

--snapshot is for CI drift detection of critical groups (for example admins).
It reads the COMPLETE membership (--limit is ignored; more than 10000 members
fails) and prints exactly the canonical snapshot document (schema_version,
group_id, sorted member_ids) to stdout, not the JSON envelope; --output is
ignored for text/json (csv is incompatible). In snapshot mode stdout carries either the snapshot or nothing: any
error, including usage errors, goes to stderr as text and exits 2, so
"> file" can never capture an error. Write to a temp file, check the exit
code, then compare: git diff --exit-code. Snapshots are identity data: keep
them in a private repository.`,
		Example: `  okt group members Admins -o json
  okt group members 00g1abcd2EFGH3ij4k56 --limit 500 -o csv
  okt group members 00g1abcd2EFGH3ij4k56 --snapshot > admins.json`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnlyCSV,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return usageError{fmt.Errorf("group must be nonblank")}
			}
			if !snap && (limit < 1 || limit > maxMembersLimit) {
				return usageError{fmt.Errorf("invalid --limit %d: want 1..%d", limit, maxMembersLimit)}
			}
			hasUser, hasAfter := cmd.Flags().Changed("user"), cmd.Flags().Changed("after")
			if opts.output == outputCSV && (snap || hasUser) {
				return usageError{fmt.Errorf("--output csv cannot be combined with --snapshot or --user")}
			}
			if (snap && (hasUser || hasAfter)) || (hasUser && (hasAfter || cmd.Flags().Changed("limit"))) {
				return usageError{fmt.Errorf("--user conflicts with --limit, --after and --snapshot; --after conflicts with --snapshot")}
			}
			if hasAfter && !okta.ValidGroupCursor(after) {
				return usageError{fmt.Errorf("invalid --after cursor")}
			}
			if hasUser && okta.ValidateActor(user) != nil {
				return usageError{fmt.Errorf("--user must be a printable exact login or user ID without surrounding whitespace")}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			g, err := resolveGroup(ctx, r, args[0])
			if err != nil {
				return err
			}
			if snap {
				b, err := buildSnapshot(ctx, r, g.ID)
				if err != nil {
					return err
				}
				_, err = cmd.OutOrStdout().Write(b)
				return err
			}
			if hasUser {
				if g.Type == "APP_GROUP" {
					//lint:ignore ST1005 the message starts with the proper noun Okta
					return usageError{fmt.Errorf("Okta does not support --user membership search on APP_GROUP")}
				}
				return printGroupMemberMatch(cmd, opts, r, g, user)
			}
			total, err := r.GetGroupMemberTotal(ctx, g.ID)
			if err != nil {
				return err
			}
			ms, err := r.ListGroupMembersPage(ctx, g.ID, after, limit)
			if err != nil {
				return err
			}
			res := groupMembersResult{Group: g, Members: nonNil(ms.Members), Truncated: ms.More, Total: total, NextCursor: ms.NextCursor}
			if opts.output == outputCSV {
				return writeGroupCSV(cmd.OutOrStdout(), cmd.ErrOrStderr(), res)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printGroupMembersText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultGroupMembersLimit, "maximum members to return, 1..1000 (ignored with --snapshot)")
	cmd.Flags().StringVar(&after, "after", "", "resume from the previous page's next_cursor (not with --user or --snapshot)")
	cmd.Flags().StringVar(&user, "user", "", "search for one exact login or ID; eventually consistent, unsupported for APP_GROUP")
	cmd.Flags().BoolVar(&snap, "snapshot", false, "print the raw canonical snapshot document of the complete membership, not the JSON envelope; ignores --output text/json and --limit; rejects csv; errors go to stderr as text, stdout stays empty, exit 2")
	return cmd
}

// printGroupMemberMatch returns a compact search result, never a denial verdict.
func printGroupMemberMatch(cmd *cobra.Command, opts *rootOptions, r okta.Reader, g okta.GroupRef, user string) error {
	m, err := r.GetGroupMemberMatch(cmd.Context(), g.ID, user)
	if err != nil {
		return err
	}
	status := "not_reported"
	if m != nil {
		status = "matched"
	}
	res := struct {
		Group      okta.GroupRef     `json:"group"`
		Membership string            `json:"membership"`
		Member     *okta.GroupMember `json:"member,omitempty"`
	}{g, status, m}
	return opts.print(cmd, res, func(w io.Writer) error {
		if m == nil {
			_, err := fmt.Fprintln(w, "Membership: not_reported (eventually consistent search; not a denial)")
			return err
		}
		_, err := fmt.Fprintf(w, "Membership: matched (%s, %s, %s)\n", groupText(m.Login), groupText(m.ID), groupText(m.Status))
		return err
	})
}

// buildSnapshot reads the complete membership (up to maxSnapshotMembers) and
// renders the canonical snapshot bytes. Never partial.
func buildSnapshot(ctx context.Context, r okta.Reader, groupID string) ([]byte, error) {
	ms, err := r.ListGroupMembers(ctx, groupID, maxSnapshotMembers)
	if err != nil {
		return nil, err
	}
	if ms.More {
		return nil, fmt.Errorf("group has more than %d members, refusing a partial snapshot: %w", maxSnapshotMembers, okta.ErrGroupTooLarge)
	}
	ids := make([]string, len(ms.Members))
	for i, m := range ms.Members {
		ids[i] = m.ID
	}
	b, err := snapshot.Marshal(groupID, ids)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w: %v", okta.ErrAPI, err)
	}
	return b, nil
}

// resolveGroup accepts a group ID or a name. Names must match exactly
// (ignoring case); several matches, or only prefix matches, are AMBIGUOUS.
// Same rules as resolveApp.
func resolveGroup(ctx context.Context, r okta.Reader, ref string) (okta.GroupRef, error) {
	g, err := resolveGroupRef(ctx, r, ref)
	return g, withNotFoundHint(err, groupNotFoundHint)
}

const groupNotFoundHint = "No group with this ID or name. Names match exactly (case-insensitive); groups whose names only start with it would be listed as AMBIGUOUS candidates, so check the spelling or the Admin Console."

func resolveGroupRef(ctx context.Context, r okta.Reader, ref string) (okta.GroupRef, error) {
	if looksLikeGroupID(ref) {
		return r.GetGroup(ctx, ref)
	}
	found, err := r.ListGroupsByName(ctx, ref)
	if err != nil {
		return okta.GroupRef{}, err
	}
	var exact []okta.GroupRef
	for _, g := range found {
		if strings.EqualFold(g.Name, ref) {
			exact = append(exact, g)
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
		if len(found) > 0 {
			return okta.GroupRef{}, ambiguousError{what: "group", query: ref, candidates: found}
		}
		return okta.GroupRef{}, fmt.Errorf("group %q: %w", ref, okta.ErrNotFound)
	default:
		return okta.GroupRef{}, ambiguousError{what: "group", query: ref, candidates: exact}
	}
}

// looksLikeGroupID: Okta group IDs are 20 chars starting with "00g".
func looksLikeGroupID(s string) bool {
	return len(s) == 20 && strings.HasPrefix(s, "00g") && !strings.ContainsAny(s, " \t")
}

func printGroupMembersText(w io.Writer, r groupMembersResult, st styler) error {
	fmt.Fprintf(w, "Group: %s (%s, %s)\nMembers: %d\n", groupText(r.Group.Name), groupText(r.Group.ID), groupText(r.Group.Type), len(r.Members))
	if r.Total == nil {
		fmt.Fprintln(w, "Total: unavailable")
	} else {
		fmt.Fprintf(w, "Total: %d\n", *r.Total)
	}
	tw := st.newTable(w)
	for _, m := range r.Members {
		tw.row(st.plainCell("  "+groupText(m.Login)), st.statusCell(groupText(m.Status)), st.plainCell(groupText(m.ID)))
	}
	if err := tw.flush(); err != nil {
		return err
	}
	if r.Truncated {
		_, err := fmt.Fprintf(w, "Truncated: resume with --after (next_cursor: %s)\n", groupText(r.NextCursor))
		return err
	}
	return nil
}

// Escape controls and formatting characters only at the text presentation boundary.
func groupText(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) }) >= 0 {
		return strconv.QuoteToASCII(s)
	}
	return s
}
