package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// userDevicesResult is the JSON `result` of `user devices`. Part of the contract.
type userDevicesResult struct {
	UserID    string            `json:"user_id"`
	Login     string            `json:"login"`
	Devices   []okta.UserDevice `json:"devices"`
	Truncated bool              `json:"truncated"`
}

func newUserDevicesCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "devices <id|login>",
		Short: "List the devices a user enrolled, and whether Okta marks them managed",
		Long: `List the devices Okta reports as enrolled by one user: id, status, display
name, platform, OS version, manufacturer, model, managed, registered, secure
hardware present, disk encryption type, created and last updated (RFC 3339
UTC) and enrolled_at (when the user enrolled the device). Fields Okta does not
report are omitted.

"managed" is reported exactly as Okta sends it. When Okta omits it or sends
null it is absent in JSON and "unknown" in text; it is never defaulted to
false. It reflects Okta's device record, not an independent MDM check.
"registered" is a plain boolean from the SDK, so an absent value reads false.

Serial numbers, IMEI, MEID, UDID, SID, TPM key hashes and registration grants
are never returned. The endpoint is not paginated: it is read once and cut at
200 devices ("truncated"). Sorted by display name, then id.

If the devices endpoint is unavailable for the org or edition (HTTP 404 or 400
on that call, the user having been found), the error is OKTA_API_ERROR with a
message saying so.

<user> is resolved as in "user get" (ID, login or login shortname).`,
		Example: `  okt user devices alice@example.com -o json
  okt user devices 00u1abcd2EFGH3ij4k5L`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			ud, err := r.ListUserDevices(cmd.Context(), u.ID)
			if err != nil {
				return err
			}
			res := userDevicesResult{UserID: u.ID, Login: u.Login, Devices: nonNil(ud.Devices), Truncated: ud.Truncated}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserDevicesText(w, res) })
		},
	}
}

func managedText(m *bool) string {
	switch {
	case m == nil:
		return "unknown"
	case *m:
		return "yes"
	}
	return "no"
}

func printUserDevicesText(w io.Writer, r userDevicesResult) error {
	fmt.Fprintf(w, "User: %s (%s)\n", groupText(r.Login), groupText(r.UserID))
	if len(r.Devices) == 0 {
		fmt.Fprintln(w, "No enrolled devices.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPLATFORM\tOS\tMODEL\tMANAGED\tSTATUS\tENROLLED\tID")
	for _, d := range r.Devices {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", dash(groupText(d.DisplayName)), dash(groupText(d.Platform)), dash(groupText(d.OSVersion)), dash(groupText(d.Model)), managedText(d.Managed), dash(groupText(d.Status)), dash(groupText(d.EnrolledAt)), groupText(d.ID))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if r.Truncated {
		fmt.Fprintf(w, "Truncated: only the first %d devices are shown.\n", okta.MaxUserDevices)
	}
	return nil
}
