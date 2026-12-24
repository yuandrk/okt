package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// Values of userFastPassResult.Status.
const (
	fastPassWorking     = "working"      // newest FastPass event read succeeded
	fastPassFailing     = "failing"      // newest FastPass event read did not succeed
	fastPassNotUsed     = "not_used"     // factor reported, no FastPass event read
	fastPassNotReported = "not_reported" // no factor reported, no FastPass event read
)

// fastPassDevice is one device that carries, or could carry, FastPass.
type fastPassDevice struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name,omitempty"`
	Platform    string `json:"platform,omitempty"`
	OSVersion   string `json:"os_version,omitempty"`
	Status      string `json:"status,omitempty"`
	Managed     *bool  `json:"managed,omitempty"`
	Registered  bool   `json:"registered"`
}

type fastPassFactorUse struct {
	Factor string `json:"factor"`
	Count  int    `json:"count"`
}

// fastPassUsage summarizes the MFA events read. With truncated, counts are
// lower bounds.
type fastPassUsage struct {
	Successes   int                     `json:"successes"`
	Problems    int                     `json:"problems"` // any outcome other than SUCCESS
	LastSuccess *okta.DeviceAccessEvent `json:"last_success"`
	LastProblem *okta.DeviceAccessEvent `json:"last_problem"`
	// OtherFactors counts successful verifications with other factors.
	OtherFactors []fastPassFactorUse `json:"other_factors"`
	Truncated    bool                `json:"truncated"`
}

// userFastPassResult is the JSON `result` of `user fastpass`. Part of the contract.
type userFastPassResult struct {
	UserID           string              `json:"user_id"`
	Login            string              `json:"login"`
	Since            string              `json:"since"`
	Until            string              `json:"until"`
	Status           string              `json:"status"`
	Factors          []okta.FactorDetail `json:"factors"`
	FactorsTruncated bool                `json:"factors_truncated"`
	Devices          []fastPassDevice    `json:"devices"`
	DevicesTruncated bool                `json:"devices_truncated"`
	Usage            fastPassUsage       `json:"usage"`
	NextChecks       []string            `json:"next_checks"`
}

func newUserFastPassCmd(opts *rootOptions) *cobra.Command {
	var since string
	cmd := &cobra.Command{
		Use:   "fastpass <id|login> [--since 7d]",
		Short: "Show whether Okta FastPass is enrolled, on which devices, and whether it works",
		Long: fmt.Sprintf(`Answer "does FastPass work for this user, and if not, where does it stop?".

FastPass signs a user in with a key that Okta Verify keeps on the device. The
command puts together the FastPass factors of the user (signed_nonce in the
Factors API), the devices they enrolled in Okta Verify, and the MFA events of
the window: how often FastPass succeeded or not, the newest event of each kind
with app, device and reason, and which other factors were used instead.

status:
  working       the newest FastPass event read succeeded
  failing       the newest FastPass event read did not succeed
  not_used      a FastPass factor is reported, but no FastPass event was read
  not_reported  neither a FastPass factor nor a FastPass event was read

not_reported does not prove FastPass is not enrolled. An ACTIVE factor does not
prove the user has it on the device in front of them.

At most the newest %d MFA events are read; usage.truncated means counts are
lower bounds. Four requests: the user, factors, devices and one page of logs;
more only when Okta splits the result into pages.

--since is whole days (e.g. 7d) or a Go duration (e.g. 24h), at most 7d (168h).
A completed run exits 0 whatever it observed.

<user> is resolved as in "user get" (ID, login or login shortname).`, okta.MaxLogLimit),
		Example: `  okt user fastpass alice@example.com
  okt user fastpass 00u1abcd2EFGH3ij4k5L --since 24h -o json`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			base, err := buildSessionFailuresQuery(args[0], since, okta.MaxLogLimit, logsNow())
			if err != nil {
				return err
			}
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			fd, err := r.ListFactorDetails(cmd.Context(), u.ID)
			if err != nil {
				return err
			}
			ud, err := r.ListUserDevices(cmd.Context(), u.ID)
			if err != nil {
				return err
			}
			ev, err := r.ListDeviceAccessEvents(cmd.Context(), okta.DeviceAccessQuery{
				UserID: u.ID, Outcome: okta.DeviceOutcomeAll, MFAOnly: true, Since: base.Since, Until: base.Until, Limit: okta.MaxLogLimit})
			if err != nil {
				return err
			}
			res := buildFastPass(u, fd, ud, ev)
			res.Since, res.Until = okta.FormatLogTime(base.Since), okta.FormatLogTime(base.Until)
			return opts.print(cmd, res, func(w io.Writer) error { return printUserFastPassText(w, res) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt user fastpass --help`")}
	})
	cmd.Flags().StringVar(&since, "since", "7d", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	return cmd
}

// buildFastPass is pure: it summarizes already collected facts. Events come
// newest first.
func buildFastPass(u okta.User, fd okta.FactorDetails, ud okta.UserDevices, ev okta.DeviceAccessEvents) userFastPassResult {
	res := userFastPassResult{
		UserID: u.ID, Login: u.Login, Status: fastPassNotReported,
		Factors: []okta.FactorDetail{}, FactorsTruncated: fd.Truncated,
		Devices: []fastPassDevice{}, DevicesTruncated: ud.Truncated,
		Usage: fastPassUsage{OtherFactors: []fastPassFactorUse{}, Truncated: ev.Truncated},
	}
	for _, f := range fd.Factors {
		if f.FastPass {
			res.Factors = append(res.Factors, f)
			res.Status = fastPassNotUsed
		}
	}
	for _, d := range ud.Devices {
		res.Devices = append(res.Devices, fastPassDevice{ID: d.ID, DisplayName: d.DisplayName, Platform: d.Platform,
			OSVersion: d.OSVersion, Status: d.Status, Managed: d.Managed, Registered: d.Registered})
	}
	other := map[string]int{}
	seen := false
	for i := range ev.Events {
		e := &ev.Events[i]
		ok := e.Outcome == okta.ResultSuccess
		if e.Area != okta.AreaFastPass {
			if ok {
				name := e.Factor
				if name == "" {
					name = "unknown"
				}
				other[name]++
			}
			continue
		}
		if !seen {
			seen = true
			res.Status = fastPassFailing
			if ok {
				res.Status = fastPassWorking
			}
		}
		if ok {
			res.Usage.Successes++
			if res.Usage.LastSuccess == nil {
				res.Usage.LastSuccess = e
			}
		} else {
			res.Usage.Problems++
			if res.Usage.LastProblem == nil {
				res.Usage.LastProblem = e
			}
		}
	}
	for f, n := range other {
		res.Usage.OtherFactors = append(res.Usage.OtherFactors, fastPassFactorUse{f, n})
	}
	sort.Slice(res.Usage.OtherFactors, func(i, j int) bool {
		a, b := res.Usage.OtherFactors[i], res.Usage.OtherFactors[j]
		return a.Count > b.Count || a.Count == b.Count && a.Factor < b.Factor
	})
	res.NextChecks = fastPassChecks(res)
	return res
}

func fastPassChecks(r userFastPassResult) []string {
	checks := []string{}
	active, inactiveDevice := false, false
	for _, f := range r.Factors {
		active = active || strings.EqualFold(f.Status, "ACTIVE")
	}
	for _, d := range r.Devices {
		inactiveDevice = inactiveDevice || d.Status != "" && !strings.EqualFold(d.Status, "ACTIVE")
	}
	switch r.Status {
	case fastPassFailing:
		checks = append(checks, "Read usage.last_problem: its reason, app and device. All related events: `okt logs device-access --user <user>`.")
	case fastPassNotUsed:
		checks = append(checks, "FastPass is enrolled but was not used in this window. Check that Okta Verify is running on the device and that the app's sign-in policy allows FastPass.")
	case fastPassNotReported:
		if len(r.Devices) == 0 && !r.DevicesTruncated {
			checks = append(checks, "No device is enrolled. The user needs to add their account in Okta Verify on the device.")
		} else {
			checks = append(checks, "A device is enrolled, but no FastPass factor is reported. Check that the authenticator settings allow FastPass and that the account in Okta Verify has it turned on.")
		}
	}
	if len(r.Factors) > 0 && !active {
		checks = append(checks, "No reported FastPass factor is ACTIVE. Check its status in Okta.")
	}
	if inactiveDevice {
		checks = append(checks, "At least one device is not ACTIVE. FastPass does not work from a suspended or deactivated device.")
	}
	if r.Usage.Truncated {
		checks = append(checks, "Only the newest MFA events were read. Use a smaller --since for complete counts.")
	}
	return checks
}

func printUserFastPassText(w io.Writer, r userFastPassResult) error {
	fmt.Fprintf(w, "User: %s (%s)\nFastPass: %s (window %s to %s)\n", groupText(r.Login), groupText(r.UserID), r.Status, groupText(r.Since), groupText(r.Until))
	table := func(head string, rows func(tw io.Writer)) error {
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, head)
		rows(tw)
		return tw.Flush()
	}
	if len(r.Factors) == 0 {
		fmt.Fprintln(w, "\nNo FastPass factor reported.")
	} else if err := table("FACTOR\tSTATUS\tDEVICE\tPLATFORM\tCREATED", func(tw io.Writer) {
		for _, f := range r.Factors {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", groupText(f.ID), dash(groupText(f.Status)), dash(groupText(f.DeviceName)), dash(groupText(f.Platform)), dash(groupText(f.Created)))
		}
	}); err != nil {
		return err
	}
	if len(r.Devices) == 0 {
		fmt.Fprintln(w, "\nNo enrolled devices.")
	} else if err := table("DEVICE\tPLATFORM\tOS\tSTATUS\tMANAGED", func(tw io.Writer) {
		for _, d := range r.Devices {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", groupText(nameOrID(d.DisplayName, d.ID)), dash(groupText(d.Platform)), dash(groupText(d.OSVersion)), dash(groupText(d.Status)), managedText(d.Managed))
		}
	}); err != nil {
		return err
	}
	if r.FactorsTruncated || r.DevicesTruncated {
		fmt.Fprintln(w, "Truncated: more factors or devices exist than were read.")
	}

	bound := ""
	if r.Usage.Truncated {
		bound = " (lower bounds: older events were not read)"
	}
	fmt.Fprintf(w, "\nFastPass events: %d succeeded, %d did not%s\n", r.Usage.Successes, r.Usage.Problems, bound)
	event := func(label string, e *okta.DeviceAccessEvent) {
		if e == nil {
			return
		}
		fmt.Fprintf(w, "%s: %s %s", label, groupText(e.Published), dash(groupText(e.Outcome)))
		if e.Reason != "" {
			fmt.Fprintf(w, " reason=%s", groupText(e.Reason))
		}
		if e.App != nil {
			fmt.Fprintf(w, " app=%s", groupText(nameOrID(e.App.Name, e.App.ID)))
		}
		if e.Device != nil {
			fmt.Fprintf(w, " device=%s", groupText(nameOrID(e.Device.Name, e.Device.ID)))
		}
		if e.EventID != "" {
			fmt.Fprintf(w, " event=%s", groupText(e.EventID))
		}
		fmt.Fprintln(w)
	}
	event("Last success", r.Usage.LastSuccess)
	event("Last problem", r.Usage.LastProblem)
	if len(r.Usage.OtherFactors) > 0 {
		parts := make([]string, len(r.Usage.OtherFactors))
		for i, f := range r.Usage.OtherFactors {
			parts[i] = fmt.Sprintf("%s %d", groupText(f.Factor), f.Count)
		}
		fmt.Fprintf(w, "Other factors that succeeded: %s\n", strings.Join(parts, ", "))
	}
	if len(r.NextChecks) > 0 {
		fmt.Fprintln(w, "\nNext checks:")
		for _, c := range r.NextChecks {
			fmt.Fprintf(w, "- %s\n", c)
		}
	}
	return nil
}
