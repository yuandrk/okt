package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/diff"
	"github.com/yuandrk/okt/internal/okta"
)

type diffUser struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

type diffGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// userDiffResult is the JSON `result` of `user diff`. Part of the contract.
// It is informational: it never implies grants, removals or effective access.
type userDiffResult struct {
	UserA       diffUser    `json:"user_a"`
	UserB       diffUser    `json:"user_b"`
	OnlyA       []diffGroup `json:"only_a"` // sorted by id, unique, never null
	OnlyB       []diffGroup `json:"only_b"`
	CommonCount int         `json:"common_count"`
}

func newUserDiffCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "diff <a> <b>",
		Short: "Compare two users' group memberships in both directions",
		Long: `Compare the complete group memberships of two users, in both directions.

<a> and <b> are Okta user IDs, logins or login shortnames.

result: user_a and user_b ({id, login}), only_a (groups only A is in),
only_b (groups only B is in), common_count. Lists hold {id, name}, sorted by id,
unique, [] when empty. This compares group membership visible to the read-only
caller only: not app assignments, roles, policies or effective access, and not an
atomic snapshot (lists are read one after another). Comparing a user with
themselves (same <a> and <b>) is allowed: only_a and only_b are empty. A completed comparison exits 0
even when groups differ. Any lookup error exits 2 with no partial result.`,
		Example: `  okt user diff alice@example.com bob@example.com
  okt user diff alice@example.com bob@example.com -o json`,
		Args:        usageArgs(cobra.ExactArgs(2)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			// A blank user ref would reach GET /api/v1/users/ (not a lookup).
			for i, name := range []string{"<a>", "<b>"} {
				if strings.TrimSpace(args[i]) == "" {
					return usageError{fmt.Errorf("%s must not be empty or blank", name)}
				}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			res, err := diffUsers(cmd.Context(), r, args[0], args[1])
			if err != nil {
				return err
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserDiffText(w, res) })
		},
	}
}

// diffUsers does all I/O, then hands complete lists to the pure
// diff.CompareGroups. Any error aborts: no partial result is ever returned.
func diffUsers(ctx context.Context, r okta.Reader, aRef, bRef string) (userDiffResult, error) {
	a, err := r.GetUser(ctx, aRef)
	if err != nil {
		return userDiffResult{}, err
	}
	b, err := r.GetUser(ctx, bRef)
	if err != nil {
		return userDiffResult{}, err
	}
	ga, err := r.ListUserGroups(ctx, a.ID)
	if err != nil {
		return userDiffResult{}, err
	}
	gb, err := r.ListUserGroups(ctx, b.ID)
	if err != nil {
		return userDiffResult{}, err
	}
	d := diff.CompareGroups(toDiffGroups(ga), toDiffGroups(gb))
	return userDiffResult{
		UserA:       diffUser{ID: a.ID, Login: a.Login},
		UserB:       diffUser{ID: b.ID, Login: b.Login},
		OnlyA:       fromDiffGroups(d.OnlyA),
		OnlyB:       fromDiffGroups(d.OnlyB),
		CommonCount: d.CommonCount,
	}, nil
}

func toDiffGroups(gs []okta.Group) []diff.Group {
	out := make([]diff.Group, 0, len(gs))
	for _, g := range gs {
		out = append(out, diff.Group{ID: g.ID, Name: g.Name})
	}
	return out
}

func fromDiffGroups(gs []diff.Group) []diffGroup {
	out := make([]diffGroup, 0, len(gs))
	for _, g := range gs {
		out = append(out, diffGroup{ID: g.ID, Name: g.Name})
	}
	return out
}

func printUserDiffText(w io.Writer, r userDiffResult) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "A: %s (%s)\nB: %s (%s)\n", groupText(r.UserA.Login), groupText(r.UserA.ID), groupText(r.UserB.Login), groupText(r.UserB.ID))
	section := func(title string, gs []diffGroup) {
		fmt.Fprintf(&sb, "%s: %d\n", title, len(gs))
		for _, g := range gs {
			fmt.Fprintf(&sb, "  - %s (%s)\n", groupText(g.Name), groupText(g.ID))
		}
	}
	section("Only A", r.OnlyA)
	section("Only B", r.OnlyB)
	fmt.Fprintf(&sb, "In both: %d\n", r.CommonCount)
	sb.WriteString("Group membership visible to this read-only token only; not app assignments, roles or effective access.\n")
	_, err := io.WriteString(w, sb.String())
	return err
}
