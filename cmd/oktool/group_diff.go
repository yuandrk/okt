package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/diff"
	"github.com/yuandrk/okt/internal/okta"
)

// maxGroupRefLen bounds a group reference before any I/O.
const maxGroupRefLen = 256

// groupDiffResult is the JSON `result` of `group diff`. Part of the contract.
// It is informational: it never implies grants, removals or effective access.
type groupDiffResult struct {
	GroupA      okta.GroupRef `json:"group_a"`
	GroupB      okta.GroupRef `json:"group_b"`
	OnlyA       []diffUser    `json:"only_a"` // sorted by id, unique, never null
	OnlyB       []diffUser    `json:"only_b"`
	CommonCount int           `json:"common_count"`
}

func newGroupDiffCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "diff <a> <b>",
		Short: "Compare two groups' complete visible memberships in both directions",
		Long: `Compare the complete memberships of two groups, in both directions.

<a> and <b> are group IDs (00g...) or exact group names (case-insensitive;
several matches, or only prefix matches, are AMBIGUOUS). Names may contain
slashes. Each reference must be at most 256 bytes, without surrounding
whitespace, control or formatting characters.

result: group_a and group_b ({id, name, type}), only_a (members only in A),
only_b (members only in B), common_count. Lists hold {id, login}, sorted by id,
unique, [] when empty. Members are compared by user ID, never by login: two
members with the same login but different IDs are different members, and one ID
whose login changed between reads is the same member. The report includes
only the ID and login for each listed member.

This compares group membership visible to the read-only caller only: not
effective access, app assignments, roles or policies, and not an atomic
snapshot (the two memberships are read one after another and may change in
between). Comparing a group with itself (same ID, or the same name) is
allowed: only_a and only_b are empty, and its membership is read once. A
completed comparison exits 0 even when members differ. Each membership is read
completely, up to 10000 members: a larger group fails with GROUP_TOO_LARGE, and
any lookup or read error, malformed identity, duplicate member or unexpected
continuation fails with exit 2 and no partial result.`,
		Example: `  okt group diff Admins Ops
  okt group diff 00g1abcd2EFGH3ij4k56 00g1abcd2EFGH3ij4k57 -o json`,
		Args:        usageArgs(cobra.ExactArgs(2)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			for i, name := range []string{"<a>", "<b>"} {
				if err := validateGroupRef(args[i]); err != nil {
					return usageError{fmt.Errorf("%s %w", name, err)}
				}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			res, err := diffGroups(cmd.Context(), r, args[0], args[1])
			if err != nil {
				return err
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printGroupDiffText(w, res) })
		},
	}
}

// validateGroupRef rejects references that must never reach a request: a
// blank, oversized, non-UTF-8 or control-bearing value, and anything shaped
// like a group ID (it would become a URL path segment) that is not one safe
// segment. Any other value is a name, sent as a query value; names may
// legitimately contain slashes.
func validateGroupRef(ref string) error {
	switch {
	case strings.TrimSpace(ref) == "":
		return fmt.Errorf("must not be empty or blank")
	case len(ref) > maxGroupRefLen:
		return fmt.Errorf("is longer than %d bytes", maxGroupRefLen)
	case !utf8.ValidString(ref):
		return fmt.Errorf("is not valid UTF-8")
	case strings.TrimSpace(ref) != ref:
		return fmt.Errorf("must not have leading or trailing whitespace")
	}
	for _, c := range ref {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return fmt.Errorf("must not contain control or formatting characters")
		}
	}
	if len(ref) == 20 && strings.HasPrefix(ref, "00g") && !safeOktaID(ref) {
		return fmt.Errorf("looks like a group ID but is not a valid one")
	}
	return nil
}

// safeOktaID reports whether s is one plain path segment: letters and digits only.
func safeOktaID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// diffGroups does all I/O, then hands complete member lists to the pure
// diff.CompareGroups (ID and login travel as its ID and Name). Any error
// aborts: no partial result is ever returned.
func diffGroups(ctx context.Context, r okta.Reader, aRef, bRef string) (groupDiffResult, error) {
	a, err := resolveCheckedGroup(ctx, r, aRef)
	if err != nil {
		return groupDiffResult{}, err
	}
	b := a
	if bRef != aRef { // the same literal reference needs no second lookup
		if b, err = resolveCheckedGroup(ctx, r, bRef); err != nil {
			return groupDiffResult{}, err
		}
	}
	ma, err := readDiffMembers(ctx, r, a.ID)
	if err != nil {
		return groupDiffResult{}, err
	}
	mb := ma
	if b.ID != a.ID { // the same group is read once
		if mb, err = readDiffMembers(ctx, r, b.ID); err != nil {
			return groupDiffResult{}, err
		}
	}
	d := diff.CompareGroups(ma, mb)
	return groupDiffResult{
		GroupA:      a,
		GroupB:      b,
		OnlyA:       fromDiffMembers(d.OnlyA),
		OnlyB:       fromDiffMembers(d.OnlyB),
		CommonCount: d.CommonCount,
	}, nil
}

// resolveCheckedGroup resolves a reference and checks what came back: a usable
// ID, and for a direct ID the very group that was asked for.
func resolveCheckedGroup(ctx context.Context, r okta.Reader, ref string) (okta.GroupRef, error) {
	g, err := resolveGroup(ctx, r, ref)
	if err != nil {
		return okta.GroupRef{}, err
	}
	if !safeOktaID(g.ID) {
		return okta.GroupRef{}, fmt.Errorf("group lookup returned a malformed group ID: %w", okta.ErrAPI)
	}
	if looksLikeGroupID(ref) && g.ID != ref {
		return okta.GroupRef{}, fmt.Errorf("group lookup returned a different group than requested: %w", okta.ErrAPI)
	}
	return g, nil
}

// readDiffMembers reads one complete membership and fails closed on anything
// short of it.
func readDiffMembers(ctx context.Context, r okta.Reader, groupID string) ([]diff.Group, error) {
	ms, err := r.ListGroupMembers(ctx, groupID, maxSnapshotMembers)
	if err != nil {
		return nil, err
	}
	if ms.More || len(ms.Members) > maxSnapshotMembers {
		return nil, fmt.Errorf("group has more than %d members, refusing a partial comparison: %w", maxSnapshotMembers, okta.ErrGroupTooLarge)
	}
	if ms.NextCursor != "" {
		return nil, fmt.Errorf("unexpected membership continuation, refusing a partial comparison: %w", okta.ErrAPI)
	}
	out := make([]diff.Group, 0, len(ms.Members))
	seen := make(map[string]bool, len(ms.Members))
	for _, m := range ms.Members {
		if !safeOktaID(m.ID) {
			return nil, fmt.Errorf("group membership has a malformed member ID: %w", okta.ErrAPI)
		}
		if seen[m.ID] {
			return nil, fmt.Errorf("group membership has a duplicate member: %w", okta.ErrAPI)
		}
		seen[m.ID] = true
		out = append(out, diff.Group{ID: m.ID, Name: m.Login})
	}
	return out, nil
}

func fromDiffMembers(gs []diff.Group) []diffUser {
	out := make([]diffUser, 0, len(gs))
	for _, g := range gs {
		out = append(out, diffUser{ID: g.ID, Login: g.Name})
	}
	return out
}

func printGroupDiffText(w io.Writer, r groupDiffResult) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "A: %s (%s)\nB: %s (%s)\n", groupText(r.GroupA.Name), groupText(r.GroupA.ID), groupText(r.GroupB.Name), groupText(r.GroupB.ID))
	section := func(title string, us []diffUser) {
		fmt.Fprintf(&sb, "%s: %d\n", title, len(us))
		for _, u := range us {
			fmt.Fprintf(&sb, "  - %s (%s)\n", groupText(u.Login), groupText(u.ID))
		}
	}
	section("Only A", r.OnlyA)
	section("Only B", r.OnlyB)
	fmt.Fprintf(&sb, "In both: %d\n", r.CommonCount)
	sb.WriteString("Group membership visible to this read-only token only, read one group after the other (not atomic); not effective access.\n")
	_, err := io.WriteString(w, sb.String())
	return err
}
