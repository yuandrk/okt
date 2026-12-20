package main

import (
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

// oktaDomains are the Okta cloud domains whose Admin Console host is
// "<sub>-admin.<domain>". The convention is verified only for these; any other
// host (custom domain, okta-gov.com, okta.mil, trexcloud.com) cannot be mapped
// without guessing, so `open` refuses it.
var oktaDomains = []string{"okta.com", "oktapreview.com", "okta-emea.com"}

// annotationOrgStderr sends the text-mode "Org:" line to stderr, so stdout
// carries only the command's own output.
const annotationOrgStderr = "oktool/org-stderr"

var openAnnotations = map[string]string{annotationReadOnly: "true", annotationOrgStderr: "true"}

var appNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// adminHost derives the Admin Console host from a normalized org URL.
func adminHost(orgURL string) (string, error) {
	u, err := url.Parse(orgURL)
	if err != nil || u.Hostname() == "" {
		return "", usageError{fmt.Errorf("cannot read the org URL")}
	}
	if u.Port() != "" {
		return "", usageError{fmt.Errorf("the org URL has a port: the Admin Console host cannot be derived")}
	}
	host := strings.ToLower(u.Hostname())
	for _, d := range oktaDomains {
		sub, ok := strings.CutSuffix(host, "."+d)
		if !ok || sub == "" || strings.Contains(sub, ".") {
			continue
		}
		if strings.HasSuffix(sub, "-admin") {
			return host, nil
		}
		return sub + "-admin." + d, nil
	}
	return "", usageError{fmt.Errorf("the Admin Console host cannot be derived from a custom domain or an unverified Okta cloud: open the object from the Admin Console of your org")}
}

// adminURL builds the console link. These are Okta's current Admin Console
// UI routes, not a stable API: they may change without notice.
func adminURL(orgURL, kind, id, appName string) (string, error) {
	host, err := adminHost(orgURL)
	if err != nil {
		return "", err
	}
	if !okta.ValidAppPathID(id) {
		return "", fmt.Errorf("invalid %s ID: %w", kind, okta.ErrAPI)
	}
	var segs []string
	switch kind {
	case "user":
		segs = []string{"admin", "user", "profile", "view", id}
	case "group":
		segs = []string{"admin", "group", id}
	case "app":
		if !appNameRe.MatchString(appName) {
			return "", fmt.Errorf("unexpected app name: %w", okta.ErrAPI)
		}
		segs = []string{"admin", "app", appName, "instance", id, ""}
	default:
		return "", fmt.Errorf("unknown kind %q: %w", kind, okta.ErrAPI)
	}
	u := url.URL{Scheme: "https", Host: host}
	u.Path = "/" + strings.Join(segs, "/")
	u.RawPath = "/"
	for i, s := range segs {
		if i > 0 {
			u.RawPath += "/"
		}
		u.RawPath += url.PathEscape(s)
	}
	return u.String(), nil
}

// openResult is the JSON `result` of `open`. Part of the contract.
type openResult struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	URL  string `json:"url"`
}

func newOpenCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:         "open",
		Short:       "Open a user, app or group in the Okta Admin Console",
		Args:        usageArgs(cobra.NoArgs),
		Annotations: readOnly,
		RunE:        func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newOpenSubCmd(opts, "user"), newOpenSubCmd(opts, "app"), newOpenSubCmd(opts, "group"))
	return cmd
}

func newOpenSubCmd(opts *rootOptions, kind string) *cobra.Command {
	var printOnly bool
	use := map[string]string{"user": "user <id|login>", "app": "app <id|label>", "group": "group <id|name>"}[kind]
	example := map[string]string{
		"user":  "  okt open user alice@example.com\n  okt open user 00u1abcd2EFGH3ij4k5 --print",
		"app":   "  okt open app Slack\n  okt open app Slack --print -o json",
		"group": "  okt open group Admins --print",
	}[kind]
	cmd := &cobra.Command{
		Use:   use,
		Short: "Open the " + kind + " in the Okta Admin Console",
		Long: `Resolve the ` + kind + ` exactly as the read commands do (same NOT_FOUND, AMBIGUOUS and
USAGE behaviour), then print its Admin Console URL and open it in your default
browser. No Okta write; one or two read requests for the lookup only.

--print (or -o json) only prints the URL and never starts a browser: agents and
scripts must use it and give the link to the human. If the browser cannot be
started, the URL is still printed and the exit code is 0.

The Admin Console host is derived from the org URL (<sub>.okta.com becomes
<sub>-admin.okta.com; also oktapreview.com and okta-emea.com). Any other host
(custom domain, okta-gov.com, ...) is a USAGE error, before any request: the
host is never guessed. In text mode the "Org:" line goes to stderr, so stdout
is exactly the URL.

The browser is started only from a terminal (stdin, stdout and stderr) with text
output and no CI marker; otherwise the command behaves like --print. The console paths are Okta's current UI routes and may change.`,
		Example:     example,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: openAnnotations,
		RunE: func(cmd *cobra.Command, args []string) error {
			ref := args[0]
			if strings.TrimSpace(ref) == "" {
				return usageError{fmt.Errorf("%s must not be empty or blank", kind)}
			}
			switch {
			case kind == "user" && !okta.ValidUserGroupRef(ref):
				return usageError{fmt.Errorf("expected a nonblank user ID or login without surrounding whitespace or path separators")}
			case kind == "app" && looksLikeAppID(ref) && !okta.ValidAppPathID(ref):
				return usageError{fmt.Errorf("invalid app ID")}
			}
			// Fail before any output or request when the host cannot be derived.
			if org, ok := opts.peekOrgURL(); ok {
				if _, err := adminHost(org); err != nil {
					return err
				}
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			if _, err := adminHost(opts.orgURL); err != nil {
				return err
			}
			ctx := cmd.Context()
			var id, appName string
			switch kind {
			case "user":
				u, err := r.GetUser(ctx, ref)
				if err != nil {
					return err
				}
				if !okta.ValidUserGroupRef(u.ID) {
					return fmt.Errorf("invalid returned user identity: %w", okta.ErrAPI)
				}
				id = u.ID
			case "app":
				a, err := resolveApp(ctx, r, ref)
				if err != nil {
					return err
				}
				id, appName = a.ID, a.Name
			case "group":
				g, err := resolveGroup(ctx, r, ref)
				if err != nil {
					return err
				}
				id = g.ID
			}
			link, err := adminURL(opts.orgURL, kind, id, appName)
			if err != nil {
				return err
			}
			res := openResult{Kind: kind, ID: id, URL: link}
			noOpen := printOnly || opts.output == outputJSON ||
				opts.interactive == nil || !opts.interactive() || opts.ciMarker()
			if err := opts.print(cmd, res, func(w io.Writer) error {
				_, err := fmt.Fprintln(w, link)
				return err
			}); err != nil {
				return err
			}
			if noOpen {
				return nil
			}
			if opts.browser == nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "Note: no browser available; open the URL above yourself.")
				return nil
			}
			if err := opts.browser(ctx, link); err != nil {
				fmt.Fprintln(cmd.ErrOrStderr(), "Note: could not start a browser; open the URL above yourself.")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&printOnly, "print", false, "only print the URL; never start a browser")
	return cmd
}

// peekOrgURL returns the org URL commandReader would use, without output or
// network. ok is false when it cannot be determined; commandReader then
// reports the real error.
func (o *rootOptions) peekOrgURL() (string, bool) {
	if o.envConfigPresent() {
		u, err := config.NormalizeOrgURL(strings.TrimSpace(o.getenv(config.EnvOrgURL)), config.EnvOrgURL)
		return u, err == nil
	}
	if o.profiles == nil {
		return "", false
	}
	p, err := o.loadProfile()
	if err != nil || p.OrgURL == "" {
		return "", false
	}
	return p.OrgURL, true
}
