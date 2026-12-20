package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const hostDiffersNote = "host differs from the org URL — custom domain?"

const noAppLinksNote = "this app has no end-user launch links (it may be hidden or not user-facing)"

// appLinkResult is the JSON `result` of `app link`. Part of the contract.
type appLinkResult struct {
	App            appRef         `json:"app"`
	Links          []okta.AppLink `json:"links"`
	LinksDropped   int            `json:"links_dropped,omitempty"`
	LinksTruncated bool           `json:"links_truncated,omitempty"`
	Note           string         `json:"note,omitempty"`
}

func newAppLinkCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "link <app-id|label>",
		Short: "Show the direct sign-in link(s) of an app, as end users get them",
		Long: `Show the end-user launch link(s) Okta reports for one app (the _links.appLinks
of the app), for example https://<org>/home/<app>/<app-id>/<link-id>. This is
the link to send to a user who asks how to open the app.

Links are shown as Okta reports them for this org, including custom-domain
hosts (org_host is false when the host differs from the org URL). Malformed or
unsafe links (not https, credentials, spaces, non-ASCII host) are dropped and
only counted (links_dropped). At most 20 links are shown. An app
with no launch links (hidden from the dashboard, API service apps) returns an
empty list and a note.

The link works only for users who are assigned to the app: check a user with
"okt access check <user> <app>" or "okt app members <app>".

<app> is an app ID (0oa...) or the app's label (case-insensitive exact match;
several matches, or only prefix matches, are AMBIGUOUS).`,
		Example: `  okt app link Slack
  okt app link 0oa1abcd2EFGH3ij4k56 -o json`,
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
			l, err := r.GetAppLinks(ctx, app.ID)
			if looksLikeAppID(args[0]) {
				err = withNotFoundHint(err, appNotFoundHint)
				app.Label, app.Name, app.Status = l.Label, l.Name, l.Status
			}
			if err != nil {
				return err
			}
			if l.ID != app.ID {
				return fmt.Errorf("app identity mismatch: %w", okta.ErrAPI)
			}
			res := appLinkResult{
				App:   appRef{ID: app.ID, Label: app.Label, Name: app.Name, Status: app.Status},
				Links: l.Links, LinksDropped: l.LinksDropped, LinksTruncated: l.LinksTruncated,
			}
			if res.Links == nil {
				res.Links = []okta.AppLink{}
			}
			if len(res.Links) == 0 {
				res.Note = noAppLinksNote
				if res.LinksDropped > 0 {
					res.Note = fmt.Sprintf("%d link(s) were dropped as malformed (not https or invalid URL)", res.LinksDropped)
				}
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printAppLinkText(cmd, w, res) })
		},
	}
}

// printAppLinkText prints the bare URL when there is exactly one link, so it
// is easy to copy; otherwise one "name  href" line per link.
func printAppLinkText(cmd *cobra.Command, w io.Writer, r appLinkResult) error {
	switch len(r.Links) {
	case 0:
		fmt.Fprintf(w, "%s (%s): %s\n", groupText(r.App.Label), groupText(r.App.ID), groupText(r.Note))
	case 1:
		fmt.Fprintln(w, groupText(r.Links[0].Href))
		if !r.Links[0].OrgHost {
			fmt.Fprintln(cmd.ErrOrStderr(), hostDiffersNote)
		}
	default:
		for _, l := range r.Links {
			fmt.Fprintf(w, "%s  %s", groupText(l.Name), groupText(l.Href))
			if !l.OrgHost {
				fmt.Fprintf(w, "  (%s)", hostDiffersNote)
			}
			fmt.Fprintln(w)
		}
	}
	if r.LinksDropped > 0 {
		fmt.Fprintf(w, "%d link(s) dropped (malformed or not https).\n", r.LinksDropped)
	}
	if r.LinksTruncated {
		fmt.Fprintln(w, "More links exist; only the first 20 are shown.")
	}
	return nil
}
