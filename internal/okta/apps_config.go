package okta

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// Bounds for Okta-controlled text in AppConfig.
const (
	maxAppDetailRunes = 300 // one string (URIs, labels, audiences)
	maxAppDetailList  = 50  // entries per list
)

// AppConfig is the allowlisted, secret-free configuration of one app. Every
// field except ID is omitted when Okta does not report it. Nothing is
// fabricated. Okta-controlled strings are sanitized (control and bidi
// characters become "?") and capped; lists keep Okta's order and are capped.
type AppConfig struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	SignOnMode  string `json:"sign_on_mode,omitempty"`
	Created     string `json:"created,omitempty"`      // RFC 3339 UTC
	LastUpdated string `json:"last_updated,omitempty"` // RFC 3339 UTC

	// OIDC (settings.oauthClient / credentials.oauthClient).
	ClientID                string   `json:"client_id,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris,omitempty"`
	InitiateLoginURI        string   `json:"initiate_login_uri,omitempty"`

	// SAML (settings.signOn).
	SSOACSURL           string `json:"sso_acs_url,omitempty"`
	Audience            string `json:"audience,omitempty"`
	Recipient           string `json:"recipient,omitempty"`
	Destination         string `json:"destination,omitempty"`
	SubjectNameIDFormat string `json:"subject_name_id_format,omitempty"`

	// AccessPolicyID is the last path segment of _links.accessPolicy.href,
	// only when it looks like an Okta ID.
	AccessPolicyID string `json:"access_policy_id,omitempty"`

	// ListsTruncated names lists cut at the entry cap.
	ListsTruncated []string `json:"lists_truncated,omitempty"`
}

// appConfigWire is an allowlist: fields not listed here (client_secret,
// signing keys and certificates, credentials.signing, scheme passwords,
// settings.app values, ...) are never decoded.
type appConfigWire struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	Name        string  `json:"name"`
	Status      string  `json:"status"`
	SignOnMode  string  `json:"signOnMode"`
	Created     *string `json:"created"`
	LastUpdated *string `json:"lastUpdated"`
	Credentials struct {
		OAuthClient struct {
			ClientID                string `json:"client_id"`
			TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
		} `json:"oauthClient"`
	} `json:"credentials"`
	Settings struct {
		OAuthClient struct {
			ApplicationType        string   `json:"application_type"`
			GrantTypes             []string `json:"grant_types"`
			ResponseTypes          []string `json:"response_types"`
			RedirectURIs           []string `json:"redirect_uris"`
			PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
			InitiateLoginURI       string   `json:"initiate_login_uri"`
		} `json:"oauthClient"`
		SignOn struct {
			SSOACSURL           string `json:"ssoAcsUrl"`
			Audience            string `json:"audience"`
			Recipient           string `json:"recipient"`
			Destination         string `json:"destination"`
			SubjectNameIDFormat string `json:"subjectNameIdFormat"`
		} `json:"signOn"`
	} `json:"settings"`
	Links struct {
		AccessPolicy struct {
			Href string `json:"href"`
		} `json:"accessPolicy"`
	} `json:"_links"`
}

// GetAppConfig returns the allowlisted configuration of one app.
func (r *SDKReader) GetAppConfig(ctx context.Context, appID string) (AppConfig, error) {
	if !ValidAppPathID(appID) {
		return AppConfig{}, fmt.Errorf("get app details: %w: invalid app id", ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	a, resp, err := r.api.ApplicationAPI.GetApplication(ctx, appID).Execute()
	if err != nil {
		return AppConfig{}, tr.wrapErr("get app", resp, err)
	}
	var w appConfigWire
	if err := convert(a, &w); err != nil {
		return AppConfig{}, fmt.Errorf("decode app details: %w", err)
	}
	if w.ID != appID {
		return AppConfig{}, fmt.Errorf("app identity mismatch: %w", ErrAPI)
	}
	return newAppConfig(w), nil
}

func newAppConfig(w appConfigWire) AppConfig {
	var trunc []string
	s := func(v string) string {
		if strings.TrimSpace(v) == "" {
			return ""
		}
		return sanitizeText(v, maxAppDetailRunes)
	}
	list := func(name string, in []string) []string {
		var out []string
		for _, v := range in {
			if strings.TrimSpace(v) == "" {
				continue
			}
			if len(out) == maxAppDetailList {
				trunc = append(trunc, name)
				break
			}
			out = append(out, sanitizeText(v, maxAppDetailRunes))
		}
		return out
	}
	oc, so := w.Settings.OAuthClient, w.Settings.SignOn
	d := AppConfig{
		ID: s(w.ID), Label: s(w.Label), Name: s(w.Name), Status: s(w.Status), SignOnMode: s(w.SignOnMode),
		Created: normTime(w.Created), LastUpdated: normTime(w.LastUpdated),
		ClientID:                s(w.Credentials.OAuthClient.ClientID),
		TokenEndpointAuthMethod: s(w.Credentials.OAuthClient.TokenEndpointAuthMethod),
		ApplicationType:         s(oc.ApplicationType),
		GrantTypes:              list("grant_types", oc.GrantTypes),
		ResponseTypes:           list("response_types", oc.ResponseTypes),
		RedirectURIs:            list("redirect_uris", oc.RedirectURIs),
		PostLogoutRedirectURIs:  list("post_logout_redirect_uris", oc.PostLogoutRedirectURIs),
		InitiateLoginURI:        s(oc.InitiateLoginURI),
		SSOACSURL:               s(so.SSOACSURL),
		Audience:                s(so.Audience),
		Recipient:               s(so.Recipient),
		Destination:             s(so.Destination),
		SubjectNameIDFormat:     s(so.SubjectNameIDFormat),
		AccessPolicyID:          accessPolicyID(w.Links.AccessPolicy.Href),
		ListsTruncated:          trunc,
	}
	return d
}

// accessPolicyID returns the last path segment of an access policy link when
// it is a plausible Okta ID (alphanumeric, 15..40 chars); otherwise "".
func accessPolicyID(href string) string {
	u, err := url.Parse(href)
	if err != nil || href == "" {
		return ""
	}
	p := strings.TrimRight(u.Path, "/")
	id := p[strings.LastIndex(p, "/")+1:]
	if len(id) < 15 || len(id) > 40 {
		return ""
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return ""
		}
	}
	return id
}
