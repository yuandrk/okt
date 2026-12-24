package main

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// logsDeviceAccessResult is the JSON `result` of `logs device-access`. Part of
// the contract: events is never null, and carries no raw log fields.
type logsDeviceAccessResult struct {
	UserID    string                   `json:"user_id"`
	Outcome   string                   `json:"outcome"`
	Since     string                   `json:"since"`
	Until     string                   `json:"until"`
	Events    []okta.DeviceAccessEvent `json:"events"`
	Truncated bool                     `json:"truncated"`
}

func newLogsDeviceAccessCmd(opts *rootOptions) *cobra.Command {
	var user, since, outcome string
	var limit int
	cmd := &cobra.Command{
		Use:   "device-access --user <login|id> [--since 24h] [--limit 20] [--outcome problem]",
		Short: "List FastPass and other MFA, Platform SSO, Desktop MFA and device session events of one user",
		Long: `Answer "why did FastPass, Platform SSO or Desktop MFA not work for this user?".

The user is resolved first (an unknown user is NOT_FOUND), then one System Log
query asks for events in a fixed allowlist where that exact user ID is the
actor or a target, newest first, in the fixed window [now-since, now]:

  FASTPASS / MFA   user.authentication.auth_via_mfa
  OKTA_VERIFY      device.enrollment.create, device.user.add / .remove
  PLATFORM_SSO     device.platform_sso.enrollment.create / .authentication / .keys.register
  DESKTOP_MFA      device.desktop_mfa.enrollment.create / .recovery_pin.generate / .device_logout.*
  DEVICE_SESSION   user.device_session.start / .end (Device-Bound SSO)

Each event has event_id (pass it to "okt event"), published, event_type, area,
action, outcome, reason and, when Okta recorded them, factor, app and device.

auth_via_mfa covers every authenticator. "area" is FASTPASS only when the
event's factor is SIGNED_NONCE, Okta's log name for FastPass; otherwise it is
MFA. A Desktop MFA sign-in is therefore usually an MFA or FASTPASS event: read
"app". Okta does not guarantee the factor field, so a missing one reads as MFA.

--outcome problem (default) lists every outcome except SUCCESS. UNANSWERED can
also appear next to a sign-in that succeeded. --outcome all adds successes.
--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--limit is 1..100. "truncated" is true when more matching events exist.

Not visible here: MDM profiles, the state of the SSO extension, local logs and
anything the Mac did not send to Okta. An empty list does not prove that
nothing failed. Works with OKTA_ORG_URL and OKTA_API_TOKEN, or a browser
session with okta.logs.read and okta.users.read.`,
		Example: `  okt logs device-access --user alice@example.com -o json
  okt logs device-access --user alice@example.com --since 7d --outcome all -o json`,
		Args:        noLogsArgs,
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if outcome != okta.DeviceOutcomeProblem && outcome != okta.DeviceOutcomeAll {
				return usageError{errors.New("invalid --outcome: want problem or all")}
			}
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
			res, err := r.ListDeviceAccessEvents(cmd.Context(), okta.DeviceAccessQuery{UserID: u.ID, Outcome: outcome, Since: base.Since, Until: base.Until, Limit: limit})
			if err != nil {
				return err
			}
			out := logsDeviceAccessResult{
				UserID:    u.ID,
				Outcome:   outcome,
				Since:     okta.FormatLogTime(base.Since),
				Until:     okta.FormatLogTime(base.Until),
				Events:    nonNil(res.Events),
				Truncated: res.Truncated,
			}
			return opts.print(cmd, out, func(w io.Writer) error { return printLogsDeviceAccessText(w, out) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt logs device-access --help`")}
	})
	cmd.Flags().StringVar(&user, "user", "", "Okta user ID or login (required; must exist)")
	cmd.Flags().StringVar(&since, "since", "24h", "look-back window: days (7d) or Go duration (24h), max 168h (7d)")
	cmd.Flags().IntVar(&limit, "limit", defaultLogsLimit, fmt.Sprintf("maximum events to return, 1..%d", okta.MaxLogLimit))
	cmd.Flags().StringVar(&outcome, "outcome", okta.DeviceOutcomeProblem, "problem (every outcome except SUCCESS) or all")
	return cmd
}

func printLogsDeviceAccessText(w io.Writer, r logsDeviceAccessResult) error {
	fmt.Fprintf(w, "Device access events of %s, %s to %s (outcome: %s)\n", groupText(r.UserID), groupText(r.Since), groupText(r.Until), groupText(r.Outcome))
	if len(r.Events) == 0 {
		return fprintProse(w, "None recorded in this window. This does not prove that nothing failed: the Mac may not have reached Okta.")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tAREA\tACTION\tOUTCOME\tREASON\tFACTOR\tAPP\tDEVICE\tEVENT ID")
	for _, e := range r.Events {
		var app, device string
		if e.App != nil {
			app = nameOrID(e.App.Name, e.App.ID)
		}
		if e.Device != nil {
			device = nameOrID(e.Device.Name, e.Device.ID)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", groupText(e.Published), groupText(e.Area), groupText(e.Action),
			dash(groupText(e.Outcome)), dash(groupText(e.Reason)), dash(groupText(e.Factor)), dash(groupText(app)), dash(groupText(device)), dash(groupText(e.EventID)))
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

func nameOrID(name, id string) string {
	if name != "" {
		return name
	}
	return id
}
