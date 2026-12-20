// Package config loads oktool settings from the environment.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Environment variable names. Kept as constants so tests and docs
// reference the same strings.
const (
	EnvOrgURL   = "OKTA_ORG_URL"
	EnvAPIToken = "OKTA_API_TOKEN"
)

// Sentinel errors. Callers check them with errors.Is, never by message text.
var (
	ErrMissingEnv = errors.New("missing environment variable")
	ErrInvalidURL = errors.New("invalid org URL")
)

// Config holds everything needed to talk to one Okta org.
type Config struct {
	OrgURL string // normalized: https://host, no trailing slash
	Token  string // SSWS API token; never print it
}

// Load reads and validates configuration. getenv is injected (usually
// os.Getenv) so tests never touch the real environment.
func Load(getenv func(string) string) (Config, error) {
	rawURL := strings.TrimSpace(getenv(EnvOrgURL))
	token := strings.TrimSpace(getenv(EnvAPIToken))

	// Collect every missing variable at once: nicer than fixing them one by one.
	var missing []string
	if rawURL == "" {
		missing = append(missing, EnvOrgURL)
	}
	if token == "" {
		missing = append(missing, EnvAPIToken)
	}
	if len(missing) > 0 {
		return Config{}, fmt.Errorf("%w: %s", ErrMissingEnv, strings.Join(missing, ", "))
	}

	orgURL, err := NormalizeOrgURL(rawURL, EnvOrgURL)
	if err != nil {
		return Config{}, err
	}

	return Config{OrgURL: orgURL, Token: token}, nil
}

// NormalizeOrgURL accepts "https://dev-123.okta.com" or ".../" and rejects
// anything with another scheme, a path, a query or user info. label names the
// input in messages (an env var name or a flag); the raw value is never echoed.
func NormalizeOrgURL(raw, label string) (string, error) {
	// Diagnostics are static on purpose: the raw value and url.Parse errors
	// can contain credentials, paths or tokens, so they are never echoed.
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %s must be a valid URL, e.g. https://dev-123.okta.com", ErrInvalidURL, label)
	}
	// url.Parse is lenient: "dev-123.okta.com" parses fine with an empty
	// Scheme and Host, so check the parts explicitly.
	switch {
	case u.Scheme != "https":
		return "", fmt.Errorf("%w: %s scheme must be https", ErrInvalidURL, label)
	case u.Host == "":
		return "", fmt.Errorf("%w: %s has no host", ErrInvalidURL, label)
	case u.User != nil:
		return "", fmt.Errorf("%w: %s must not contain credentials", ErrInvalidURL, label)
	case strings.Trim(u.Path, "/") != "", u.RawQuery != "", u.Fragment != "":
		return "", fmt.Errorf("%w: %s must be the bare org URL, e.g. https://dev-123.okta.com", ErrInvalidURL, label)
	}
	return u.Scheme + "://" + u.Host, nil
}

// String implements fmt.Stringer. It never includes the token, so printing
// or logging a Config cannot leak it.
func (c Config) String() string {
	return fmt.Sprintf("org_url=%s token=%s", c.OrgURL, redact(c.Token))
}

// GoString covers the %#v verb, which would otherwise bypass String().
func (c Config) GoString() string {
	return fmt.Sprintf("config.Config{OrgURL:%q, Token:%q}", c.OrgURL, redact(c.Token))
}

func redact(s string) string {
	if s == "" {
		return "<missing>"
	}
	return "<redacted>"
}
