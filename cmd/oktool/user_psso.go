package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// maxPSSODevices bounds the fan-out: one OS accounts read per computer.
const maxPSSODevices = 10

// pssoDevice is one computer of the user with the linked local accounts.
type pssoDevice struct {
	ID          string               `json:"id"`
	DisplayName string               `json:"display_name,omitempty"`
	Platform    string               `json:"platform"`
	OSVersion   string               `json:"os_version,omitempty"`
	Status      string               `json:"status,omitempty"`
	Managed     *bool                `json:"managed,omitempty"`
	Accounts    []okta.DeviceAccount `json:"accounts"`
	// OtherAccounts counts local accounts Okta does not link to this user.
	OtherAccounts     int  `json:"other_accounts"`
	AccountsTruncated bool `json:"accounts_truncated"`
}

// userPSSOResult is the JSON `result` of `user psso`. Part of the contract.
type userPSSOResult struct {
	UserID  string       `json:"user_id"`
	Login   string       `json:"login"`
	Devices []pssoDevice `json:"devices"`
	// OtherDevices counts the user's devices that are not macOS or Windows.
	OtherDevices int  `json:"other_devices"`
	Truncated    bool `json:"truncated"`
}

func newUserPSSOCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "psso <id|login>",
		Short: "Show a user's Platform SSO and Desktop MFA enrollments on each of their computers",
		Long: fmt.Sprintf(`Answer "on which computers is this user enrolled in Platform SSO or Desktop
MFA, in which mode, and when did it last work?".

For each macOS or Windows device the user enrolled, list the local OS accounts
Okta links to that user: username, status, last_seen and enrollments with type
(platform_sso or desktop_mfa), status, authentication_method (PASSWORD is
Desktop Password Sync, SECURE_ENCLAVE is the passwordless key), created,
last_updated and last_authenticated. Other people's accounts on the same
computer are only counted (other_accounts).

No enrollment means Okta reports none, not that the Mac has no Platform SSO
profile: MDM profiles and local state are visible only on the Mac
("app-sso platform -s").

Requests: the user, their devices, then one per computer, at most %d
computers ("truncated" says when more exist).

Okta marks the OS accounts endpoint Early Access. Where it is unavailable the
error is OKTA_API_ERROR. A browser session needs okta.users.read and the
optional scope okta.devices.read: opt in once with
"okt login --add-scope okta.devices.read" after an Okta admin grants it.

<user> is resolved as in "user get" (ID, login or login shortname).`, maxPSSODevices),
		Example: `  okt user psso alice@example.com -o json
  okt user psso 00u1abcd2EFGH3ij4k5L`,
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
			res := userPSSOResult{UserID: u.ID, Login: u.Login, Devices: []pssoDevice{}, Truncated: ud.Truncated}
			for _, d := range ud.Devices {
				if !strings.EqualFold(d.Platform, "MACOS") && !strings.EqualFold(d.Platform, "WINDOWS") {
					res.OtherDevices++
					continue
				}
				if len(res.Devices) == maxPSSODevices {
					res.Truncated = true
					break
				}
				acc, err := r.ListDeviceAccounts(cmd.Context(), d.ID, u.ID)
				if err != nil {
					return err
				}
				res.Devices = append(res.Devices, pssoDevice{
					ID: d.ID, DisplayName: d.DisplayName, Platform: d.Platform, OSVersion: d.OSVersion, Status: d.Status, Managed: d.Managed,
					Accounts: nonNil(acc.Accounts), OtherAccounts: acc.OtherAccounts, AccountsTruncated: acc.Truncated,
				})
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserPSSOText(w, res) })
		},
	}
}

func printUserPSSOText(w io.Writer, r userPSSOResult) error {
	fmt.Fprintf(w, "User: %s (%s)\n", groupText(r.Login), groupText(r.UserID))
	if len(r.Devices) == 0 {
		fmt.Fprintln(w, "No enrolled macOS or Windows devices.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "DEVICE\tPLATFORM\tOS\tMANAGED\tACCOUNT\tENROLLMENT\tMETHOD\tSTATUS\tLAST USED")
		for _, d := range r.Devices {
			dev := fmt.Sprintf("%s\t%s\t%s\t%s", dash(groupText(nameOrID(d.DisplayName, d.ID))), dash(groupText(d.Platform)), dash(groupText(d.OSVersion)), managedText(d.Managed))
			if len(d.Accounts) == 0 {
				fmt.Fprintf(tw, "%s\t-\tnone reported\t-\t-\t-\n", dev)
			}
			for _, a := range d.Accounts {
				if len(a.Enrollments) == 0 {
					fmt.Fprintf(tw, "%s\t%s\tnone reported\t-\t-\t-\n", dev, dash(groupText(a.Username)))
				}
				for _, e := range a.Enrollments {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", dev, dash(groupText(a.Username)), dash(groupText(e.Type)), dash(groupText(e.AuthenticationMethod)), dash(groupText(e.Status)), dash(groupText(e.LastAuthenticated)))
				}
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if r.OtherDevices > 0 {
		fmt.Fprintf(w, "Not checked: %d device(s) that are not macOS or Windows.\n", r.OtherDevices)
	}
	if r.Truncated {
		fmt.Fprintf(w, "Truncated: at most %d computers are checked; more devices exist.\n", maxPSSODevices)
	}
	return nil
}
