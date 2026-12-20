package okta

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// Explicit SDK configuration.
//
// In v9.0.0, sdk.NewConfiguration first reads YAML files (the current user's
// ~/.okta/okta.yaml and one located relative to the SDK source) and
// OKTA_CLIENT_* / OKTA_TESTING_* environment variables, and only then applies
// setters. Ambient state could therefore change auth mode, proxy, cache,
// retries or the HTTPS check. We build sdk.Configuration directly (the fields
// we need are exported) and never call NewConfiguration.

const (
	maxAllowedRetries = 10 // upper bound for Options.MaxRetries
	maxBackoffSeconds = 30 // the SDK default is 0, which would retry immediately
	requestTimeoutSec = 30 // SDK context timeout per API call, retries included
)

// buildSDKConfig validates the inputs and returns a fully explicit SDK config.
func buildSDKConfig(orgURL, token string, opts Options) (*sdk.Configuration, error) {
	return buildSDKConfigMode(orgURL, token, authSSWS, opts, nil)
}

// authMode is how the credential is sent: an SSWS API token (CI) or an OAuth
// Bearer access token (browser session).
type authMode string

const (
	authSSWS   authMode = "SSWS"
	authBearer authMode = "Bearer"
)

func buildSDKConfigMode(orgURL, token string, mode authMode, opts Options, stats *httpStats) (*sdk.Configuration, error) {
	u, err := parseOrgURL(orgURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("okta token is empty")
	}

	retries := opts.MaxRetries
	if retries == 0 {
		retries = defaultMaxRetries
	}
	if opts.NoRetries || retries < 0 {
		retries = 0
	}
	if retries > maxAllowedRetries {
		retries = maxAllowedRetries
	}

	client := opts.HTTPClient
	if client == nil {
		client = newDefaultHTTPClient()
	}

	userAgent := sdkUserAgent(opts.UserAgent)

	cfg := &sdk.Configuration{
		Host:           u.Host, // keeps the port, unlike URL.Hostname()
		Scheme:         "https",
		DefaultHeader:  map[string]string{},
		UserAgent:      userAgent,
		UserAgentExtra: opts.UserAgent,
		Servers: sdk.ServerConfigurations{{
			URL:         "https://{yourOktaDomain}",
			Description: "Okta org",
			Variables: map[string]sdk.ServerVariable{
				"yourOktaDomain": {DefaultValue: u.Host},
			},
		}},
		OperationServers: map[string]sdk.ServerConfigurations{},
		HTTPClient:       withTrace(client, stats, retries),
	}
	cfg.Okta.Client.OrgUrl = u.String()
	cfg.Okta.Client.Token = token
	cfg.Okta.Client.AuthorizationMode = string(mode)
	cfg.Okta.Client.Cache.Enabled = false // `why` must see the org as it is now
	cfg.Okta.Client.RateLimit.MaxRetries = retries
	cfg.Okta.Client.RateLimit.MaxBackoff = maxBackoffSeconds
	cfg.Okta.Client.RateLimit.Enable = false
	cfg.Okta.Client.RequestTimeout = requestTimeoutSec
	cfg.Okta.Testing.DisableHttpsCheck = false
	// Proxy settings stay zero: the SDK would otherwise replace our client.

	cfg.Context = context.Background()
	if mode == authSSWS {
		cfg.Context = context.WithValue(cfg.Context, sdk.ContextAPIKeys,
			map[string]sdk.APIKey{"API_Token": {Key: token, Prefix: "SSWS"}})
	}
	// Bearer: the SDK's explicit AuthorizationMode adds the one Authorization
	// header; no API-key context value, so no SSWS header can be added.
	return cfg, nil
}

func sdkUserAgent(extra string) string {
	// Mirrors the SDK's own format so Okta logs stay familiar.
	ua := sdk.NewUserAgent(&sdk.Configuration{UserAgentExtra: extra})
	return ua.String()
}

// parseOrgURL accepts only a bare https origin: no credentials, path, query
// or fragment. Plain http would send the API token in clear text.
func parseOrgURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("invalid okta org URL")
	}
	switch {
	case u.Scheme != "https":
		return nil, errors.New("okta org URL must use https")
	case u.Hostname() == "":
		return nil, errors.New("okta org URL has no host")
	case u.User != nil:
		return nil, errors.New("okta org URL must not contain credentials")
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "":
		return nil, errors.New("okta org URL must be a bare origin")
	}
	return &url.URL{Scheme: "https", Host: u.Host}, nil
}

// newDefaultHTTPClient returns a client with TLS 1.2+, standard certificate
// verification, no ambient proxy (HTTP(S)_PROXY is not consulted), a
// per-request timeout, and no redirect following (the API token must never be
// replayed to another location).
func newDefaultHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	tr.Proxy = nil
	return &http.Client{
		Transport: tr,
		Timeout:   2 * time.Minute, // per Do call; each SDK retry is a new call
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
