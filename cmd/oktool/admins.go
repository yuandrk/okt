package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultAdminsLimit = 50
	maxAdminsLimit     = 200
)

// adminsResult is the JSON `result` of `admins`. Part of the contract.
type adminsResult struct {
	Admins    []okta.Admin `json:"admins"` // sorted by login, then id; roles sorted by type; never null
	Truncated bool         `json:"truncated"`
}

func newAdminsCmd(opts *rootOptions) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "admins",
		Short: "List Okta-reported admin role assignees with roles (may be incomplete)",
		Long: `List the users Okta reports as role assignees (GET /api/v1/iam/assignees/users)
and, for each, its role assignments: type, label and assignment_type (USER =
assigned to the user, GROUP = via a group; custom roles also carry role_id).

At most --limit users (1..200, default 50) are returned, sorted by login then
id; roles are sorted by type. "truncated": true means Okta reports more
assignees; which ones were kept is Okta's order. Any failure is an error with
no partial result.

Cost: one call per page of assignees, then two calls per returned user (roles
and identity), sequential: at most 2*--limit calls plus pages. Expect it to be
slow near the maximum and to meet rate limits (RATE_LIMITED, no partial result).

The list may be incomplete: users whose admin role comes only via a group may
not be listed by Okta's assignee endpoint (unverified), and API service
apps/clients that hold roles are not covered. An empty or short list is not
proof that there are no other admins. Resource-set and permission detail is
not read. The token must be
able to read roles; otherwise the error is FORBIDDEN.`,
		Example:     `  okt admins -o json`,
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if limit < 1 || limit > maxAdminsLimit {
				return usageError{fmt.Errorf("invalid --limit %d: want 1..%d", limit, maxAdminsLimit)}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			a, err := r.ListAdmins(cmd.Context(), limit)
			if err != nil {
				return err
			}
			res := adminsResult{Admins: nonNil(a.Admins), Truncated: a.More}
			for i := range res.Admins {
				res.Admins[i].Roles = nonNil(res.Admins[i].Roles)
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAdminsText(w, res, opts.style()) })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", defaultAdminsLimit, "maximum users to return, 1..200 (two Okta calls per user)")
	return cmd
}

func printAdminsText(w io.Writer, r adminsResult, st styler) error {
	fmt.Fprintf(w, "Admins: %d (may be incomplete: group-only admins and service apps may be missing)\n", len(r.Admins))
	tw := st.newTable(w)
	for _, a := range r.Admins {
		roles := make([]string, len(a.Roles))
		for i, ro := range a.Roles {
			roles[i] = groupText(ro.Type + "/" + ro.AssignmentType)
			if ro.Type == "CUSTOM" && ro.Label != "" {
				roles[i] = groupText(ro.Type + "(" + ro.Label + ")/" + ro.AssignmentType)
			}
		}
		tw.row(st.plainCell("  "+groupText(a.Login)), st.statusCell(groupText(a.Status)), st.plainCell(strings.Join(roles, ",")), st.plainCell(groupText(a.ID)))
	}
	if err := tw.flush(); err != nil {
		return err
	}
	if r.Truncated {
		fmt.Fprintln(w, "Truncated: Okta reports more role assignees than --limit.")
	}
	return nil
}
