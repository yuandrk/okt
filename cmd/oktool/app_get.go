package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// appGetResult is the JSON `result` of `app get`. Part of the contract.
type appGetResult struct {
	App okta.AppConfig `json:"app"`
}

// For app get/link the detail read itself verifies a direct ID. Only a
// label needs a separate lookup, including the usual ambiguity checks.
func appDetailTarget(ctx context.Context, r okta.Reader, ref string) (okta.App, error) {
	if looksLikeAppID(ref) {
		return okta.App{ID: ref}, nil
	}
	app, err := resolveApp(ctx, r, ref)
	if err != nil {
		return okta.App{}, err
	}
	if !okta.ValidAppPathID(app.ID) {
		return okta.App{}, fmt.Errorf("app identity mismatch: %w", okta.ErrAPI)
	}
	return app, nil
}

func newAppGetCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "get <app-id|label>",
		Short: "Show an app's configuration (no secrets, no assignments)",
		Long: `Show what Okta reports about one app's configuration: id, label, name, status,
sign-on mode, created and last updated times (RFC 3339 UTC) and, when present,
OIDC settings (client ID, token endpoint auth method, application type, grant
and response types, redirect and post-logout URIs, initiate-login URI), SAML
settings (ACS URL, audience, recipient, destination, name ID format) and the
ID of the app's access policy. Fields Okta does not report are omitted.

Only an allowlist of fields is decoded. Client secrets, signing keys and
certificates, passwords and app-specific settings are never returned.
Assigned users and groups are not fetched: use "okt app members <app>".

<app> is an app ID (0oa...) or the app's label (case-insensitive exact match;
several matches, or only prefix matches, are AMBIGUOUS).`,
		Example: `  okt app get Slack -o json
  okt app get 0oa1abcd2EFGH3ij4k56`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[0]) == "" {
				return usageError{fmt.Errorf("app must not be empty or blank")}
			}
			if looksLikeAppID(args[0]) && !okta.ValidAppPathID(args[0]) {
				return usageError{fmt.Errorf("invalid app ID")}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			app, err := appDetailTarget(ctx, r, args[0])
			if err != nil {
				return err
			}
			cfg, err := r.GetAppConfig(ctx, app.ID)
			if looksLikeAppID(args[0]) {
				err = withNotFoundHint(err, appNotFoundHint)
			}
			if err != nil {
				return err
			}
			if cfg.ID != app.ID {
				return fmt.Errorf("app identity mismatch: %w", okta.ErrAPI)
			}
			res := appGetResult{App: cfg}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppGetText(w, res, opts.style()) })
		},
	}
}

func printAppGetText(w io.Writer, r appGetResult, st styler) error {
	a := r.App
	fmt.Fprintf(w, "App: %s (%s)\n", groupText(a.Label), groupText(a.ID))
	rows := []struct{ k, v string }{
		{"Name", a.Name}, {"Status", a.Status}, {"Sign-on mode", a.SignOnMode},
		{"Created", a.Created}, {"Last updated", a.LastUpdated},
		{"Access policy", a.AccessPolicyID},
		{"Client ID", a.ClientID}, {"Token auth method", a.TokenEndpointAuthMethod}, {"Application type", a.ApplicationType},
		{"Grant types", strings.Join(a.GrantTypes, ", ")}, {"Response types", strings.Join(a.ResponseTypes, ", ")},
		{"Initiate login URI", a.InitiateLoginURI},
		{"SSO ACS URL", a.SSOACSURL}, {"Audience", a.Audience}, {"Recipient", a.Recipient},
		{"Destination", a.Destination}, {"Name ID format", a.SubjectNameIDFormat},
	}
	for _, row := range rows {
		if row.v != "" {
			v := groupText(row.v)
			if row.k == "Status" {
				v = st.status(v)
			}
			fmt.Fprintf(w, "  %-19s %s\n", row.k+":", v)
		}
	}
	for _, l := range []struct {
		k  string
		vs []string
	}{{"Redirect URIs", a.RedirectURIs}, {"Post-logout URIs", a.PostLogoutRedirectURIs}} {
		if len(l.vs) > 0 {
			fmt.Fprintf(w, "  %s:\n", l.k)
			for _, v := range l.vs {
				fmt.Fprintf(w, "    %s\n", groupText(v))
			}
		}
	}
	if len(a.ListsTruncated) > 0 {
		fmt.Fprintf(w, "Truncated lists: %s\n", groupText(strings.Join(a.ListsTruncated, ", ")))
	}
	fmt.Fprintf(w, "Assignments are not shown: use `okt app members %s`.\n", groupText(a.ID))
	return nil
}
