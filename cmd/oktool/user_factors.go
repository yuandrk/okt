package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// userFactorsResult is the JSON `result` of `user factors`. Part of the contract.
type userFactorsResult struct {
	UserID    string              `json:"user_id"`
	Login     string              `json:"login"`
	Factors   []okta.FactorDetail `json:"factors"`
	Truncated bool                `json:"truncated"`
}

// resolveUserForRead is the user resolution shared with `user get`: validate
// the reference before any call, then GetUser; only the returned ID is used.
func resolveUserForRead(cmd *cobra.Command, opts *rootOptions, ref string) (okta.Reader, okta.User, error) {
	if !okta.ValidUserGroupRef(ref) {
		return nil, okta.User{}, usageError{fmt.Errorf("expected a nonblank user ID or login without surrounding whitespace or path separators")}
	}
	r, err := opts.commandReader(cmd)
	if err != nil {
		return nil, okta.User{}, err
	}
	u, err := r.GetUser(cmd.Context(), ref)
	if err != nil {
		return nil, okta.User{}, err
	}
	if !okta.ValidUserGroupRef(u.ID) {
		return nil, okta.User{}, fmt.Errorf("invalid returned user identity: %w", okta.ErrAPI)
	}
	return r, u, nil
}

func newUserFactorsCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "factors <id|login>",
		Short: "List a user's enrolled MFA factors (with a FastPass hint)",
		Long: `List the factors Okta's Factors API reports for one user: id, type, provider,
status, vendor name, created and last updated (RFC 3339 UTC) and, from the
factor profile, only platform, device type, version and device name. Sorted by
type, then id. Fields Okta does not report are omitted.

"fastpass": true marks factorType signed_nonce. okt marks factorType signed_nonce as Okta Verify FastPass (Identity Engine);
Okta documents that FastPass appears in the Factors API, but the type name is
not confirmed in Okta's reference. "fastpass": true is therefore a hint, and
its absence does not prove FastPass is not enrolled (classic orgs never show
it). The Factors API is also not the full authenticator picture (see
docs/user-factors.md).

Only an allowlist of fields is decoded: phone numbers, email addresses,
credential IDs and keys are never returned. At most 200 factors; "truncated"
says when more existed.

<user> is resolved as in "user get" (ID, login or login shortname).`,
		Example: `  okt user factors alice@example.com -o json
  okt user factors 00u1abcd2EFGH3ij4k5L`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			fd, err := r.ListFactorDetails(cmd.Context(), u.ID)
			if err != nil {
				return err
			}
			res := userFactorsResult{UserID: u.ID, Login: u.Login, Factors: nonNil(fd.Factors), Truncated: fd.Truncated}
			return opts.print(cmd, res, func(w io.Writer) error { return printUserFactorsText(w, res) })
		},
	}
}

func printUserFactorsText(w io.Writer, r userFactorsResult) error {
	fmt.Fprintf(w, "User: %s (%s)\n", groupText(r.Login), groupText(r.UserID))
	if len(r.Factors) == 0 {
		fmt.Fprintln(w, "No enrolled factors.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TYPE\tPROVIDER\tSTATUS\tFASTPASS\tDEVICE\tPLATFORM\tCREATED\tID")
	for _, f := range r.Factors {
		fp := ""
		if f.FastPass {
			fp = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", dash(groupText(f.Type)), dash(groupText(f.Provider)), dash(groupText(f.Status)), fp, dash(groupText(f.DeviceName)), dash(groupText(f.Platform)), dash(groupText(f.Created)), groupText(f.ID))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if r.Truncated {
		fmt.Fprintln(w, "Truncated: more factors exist than are shown.")
	}
	return nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
