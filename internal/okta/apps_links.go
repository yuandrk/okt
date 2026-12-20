package okta

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// maxAppLinks caps the links returned for one app.
const maxAppLinks = 20

// AppLink is one end-user launch link of an app.
type AppLink struct {
	Name    string `json:"name"`
	Href    string `json:"href"`
	OrgHost bool   `json:"org_host"` // host[:port] equals the org URL's (false: custom domain?)
}

// AppLinks are the validated end-user launch links of one app. Links come from
// the authenticated API for this org, so a different host (custom domain) is
// kept and flagged; only malformed or unsafe links are dropped and counted.
type AppLinks struct {
	ID             string    `json:"id"`
	Label          string    `json:"-"` // directory metadata for the CLI's app reference
	Name           string    `json:"-"`
	Status         string    `json:"-"`
	Links          []AppLink `json:"links"`
	LinksDropped   int       `json:"links_dropped,omitempty"`   // malformed or unsafe links, never shown
	LinksTruncated bool      `json:"links_truncated,omitempty"` // more valid links than the cap
}

type appLinksWire struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Links  struct {
		AppLinks []struct {
			Name string `json:"name"`
			Href string `json:"href"`
		} `json:"appLinks"`
	} `json:"_links"`
}

// GetAppLinks returns the end-user launch links of one app, from
// _links.appLinks. It is a sibling of GetAppConfig so app get is unchanged.
func (r *SDKReader) GetAppLinks(ctx context.Context, appID string) (AppLinks, error) {
	if !ValidAppPathID(appID) {
		return AppLinks{}, fmt.Errorf("get app links: %w: invalid app id", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	a, resp, err := r.api.ApplicationAPI.GetApplication(ctx, appID).Execute()
	if err != nil {
		return AppLinks{}, tr.wrapErr("get app", resp, err)
	}
	var w appLinksWire
	if err := convert(a, &w); err != nil {
		return AppLinks{}, fmt.Errorf("decode app links: %w", err)
	}
	if w.ID != appID || sanitizeText(w.ID, maxAppDetailRunes) != w.ID {
		return AppLinks{}, fmt.Errorf("app identity mismatch: %w", ErrAPI)
	}
	// Match GetApp's directory metadata. Launch link names are sanitized separately.
	out := AppLinks{ID: w.ID, Label: w.Label, Name: w.Name, Status: w.Status, Links: []AppLink{}}
	for _, l := range w.Links.AppLinks {
		href, host, ok := safeLaunchURL(l.Href)
		if !ok {
			out.LinksDropped++
			continue
		}
		if len(out.Links) == maxAppLinks {
			out.LinksTruncated = true
			break
		}
		name := ""
		if strings.TrimSpace(l.Name) != "" {
			name = sanitizeText(l.Name, maxAppDetailRunes)
		}
		out.Links = append(out.Links, AppLink{Name: name, Href: href, OrgHost: r.orgHost != "" && host == r.orgHost})
	}
	return out, nil
}

// orgHostOf returns host[:port] of a configured org URL ("" if unparsable).
func orgHostOf(orgURL string) string {
	u, err := url.Parse(orgURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// safeLaunchURL accepts href only when it is a plain https URL with a
// non-empty ASCII host, without credentials, whitespace or control characters.
// It returns the URL and its lower-cased host[:port].
func safeLaunchURL(href string) (string, string, bool) {
	if href == "" || strings.ContainsFunc(href, func(r rune) bool { return r <= ' ' || r == 0x7f || r > 0x7e }) {
		return "", "", false
	}
	u, err := url.Parse(href)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Hostname() == "" {
		return "", "", false
	}
	return u.String(), strings.ToLower(u.Host), true
}
