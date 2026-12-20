package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// logsChangesResult is the JSON `result` of `logs changes`. Part of the
// contract: events is never null, and carries no raw log fields.
type logsChangesResult struct {
	UserID    string            `json:"user_id"`
	Since     string            `json:"since"`
	Until     string            `json:"until"`
	Events    []okta.UserChange `json:"events"`
	Truncated bool              `json:"truncated"`
}

func newLogsChangesCmd(opts *rootOptions) *cobra.Command {
	var user, since string
	var limit int
	cmd := &cobra.Command{
		Use:   "changes --user <login|id> [--since 24h] [--limit 20]",
		Short: "List administrative changes that targeted one user (groups, apps, admin roles, MFA, password, lock, lifecycle)",
		Long: `Answer "yesterday it worked: what changed for this user, and who did it?".

The user is resolved first (an unknown user is NOT_FOUND), then one System Log
query asks for SUCCESS events whose target is that exact user ID and whose type
is in a fixed allowlist, newest first, in the fixed window [now-since, now]:

  group.user_membership.add / .remove            GROUP_ADDED / GROUP_REMOVED
  application.user_membership.add / .remove      APP_ASSIGNED / APP_UNASSIGNED
  user.account.privilege.grant / .revoke         ROLE_GRANTED / ROLE_REVOKED
  user.mfa.factor.reset_all / .deactivate        MFA_RESET / MFA_DEACTIVATED
  user.account.reset_password / .expire_password PASSWORD_RESET / PASSWORD_EXPIRED
  user.account.lock / .unlock_by_admin           LOCKED / UNLOCKED
  user.lifecycle.suspend / .unsuspend / .deactivate / .activate / .reactivate
                                                 SUSPENDED / UNSUSPENDED / DEACTIVATED / ACTIVATED / REACTIVATED

Each event has published, event_type, change, actor {id, login, type} (who did
it; a system actor for automation and group rules) and, for group and app
changes, object {type, id, name}. Only changes that happened (outcome SUCCESS)
are listed. Not covered: any other event type, changes to groups the user is
in that grant apps, and group-rule edits; an empty list does not prove that
nothing changed.

--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--limit is 1..100. "truncated" is true when more matching events exist.
Works with OKTA_ORG_URL and OKTA_API_TOKEN, or a browser session with
okta.logs.read and okta.users.read.`,
		Example: `  okt logs changes --user alice@example.com -o json
  okt logs changes --user 00u1abcd2EFGH3ij4k5L --since 7d --limit 50 -o json`,
		Args:        noLogsArgs,
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			base, err := buildSessionFailuresQuery(user, since, limit, logsNow())
			if err != nil {
				return err
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			u, err := r.GetUser(cmd.Context(), user)
			if err != nil {
				return err
			}
			if !okta.IsOktaUserID(u.ID) {
				return fmt.Errorf("get user: %w: unexpected user ID in response", okta.ErrAPI)
			}
			res, err := r.ListUserChanges(cmd.Context(), okta.UserChangesQuery{UserID: u.ID, Since: base.Since, Until: base.Until, Limit: limit})
			if err != nil {
				return err
			}
			out := logsChangesResult{
				UserID:    u.ID,
				Since:     okta.FormatLogTime(base.Since),
				Until:     okta.FormatLogTime(base.Until),
				Events:    nonNil(res.Events),
				Truncated: res.Truncated,
			}
			return opts.print(cmd, out, func(w io.Writer) error { return printLogsChangesText(w, out) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt logs changes --help`")}
	})
	cmd.Flags().StringVar(&user, "user", "", "Okta user ID or login (required; must exist)")
	cmd.Flags().StringVar(&since, "since", "24h", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	cmd.Flags().IntVar(&limit, "limit", defaultLogsLimit, fmt.Sprintf("maximum events to return, 1..%d", okta.MaxLogLimit))
	return cmd
}

func printLogsChangesText(w io.Writer, r logsChangesResult) error {
	fmt.Fprintf(w, "Administrative changes to %s, %s to %s (SUCCESS only)\n", groupText(r.UserID), groupText(r.Since), groupText(r.Until))
	if len(r.Events) == 0 {
		return fprintProse(w, "None recorded in this window (this covers only the allowlisted change event types).")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, e := range r.Events {
		actor := groupText(e.Actor.Login)
		if actor == "" {
			actor = groupText(e.Actor.ID)
		}
		if actor == "" {
			actor = "-"
		}
		if e.Actor.Type != "" {
			actor += " (" + groupText(e.Actor.Type) + ")"
		}
		obj := "-"
		if o := e.Object; o != nil {
			name := groupText(o.Name)
			if name == "" {
				name = groupText(o.ID)
			}
			obj = groupText(o.Type) + " " + name
		}
		fmt.Fprintf(tw, "%s\t%s\tby %s\t%s\n", groupText(e.Published), groupText(e.Change), strings.ReplaceAll(actor, "\t", " "), obj)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if r.Truncated {
		_, err := fmt.Fprintln(w, "More matching events exist; raise --limit or narrow --since.")
		return err
	}
	return nil
}
