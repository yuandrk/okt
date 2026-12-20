package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// envMap turns a map into a getenv-compatible function.
func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

const fakeToken = "test-token-not-real"

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantURL string
		wantErr error
	}{
		{
			name:    "valid",
			env:     map[string]string{EnvOrgURL: "https://dev-123.okta.com", EnvAPIToken: fakeToken},
			wantURL: "https://dev-123.okta.com",
		},
		{
			name:    "trailing slash and spaces trimmed",
			env:     map[string]string{EnvOrgURL: "  https://dev-123.oktapreview.com/ ", EnvAPIToken: fakeToken},
			wantURL: "https://dev-123.oktapreview.com",
		},
		{
			name:    "missing token",
			env:     map[string]string{EnvOrgURL: "https://dev-123.okta.com"},
			wantErr: ErrMissingEnv,
		},
		{
			name:    "missing both",
			env:     map[string]string{},
			wantErr: ErrMissingEnv,
		},
		{
			name:    "http rejected",
			env:     map[string]string{EnvOrgURL: "http://dev-123.okta.com", EnvAPIToken: fakeToken},
			wantErr: ErrInvalidURL,
		},
		{
			name:    "no scheme",
			env:     map[string]string{EnvOrgURL: "dev-123.okta.com", EnvAPIToken: fakeToken},
			wantErr: ErrInvalidURL,
		},
		{
			name:    "admin URL with path",
			env:     map[string]string{EnvOrgURL: "https://dev-123-admin.okta.com/admin/dashboard", EnvAPIToken: fakeToken},
			wantErr: ErrInvalidURL,
		},
		{
			name:    "credentials in URL",
			env:     map[string]string{EnvOrgURL: "https://user:pass@dev-123.okta.com", EnvAPIToken: fakeToken},
			wantErr: ErrInvalidURL,
		},
		{
			name:    "unparseable",
			env:     map[string]string{EnvOrgURL: "https://dev 123.okta.com", EnvAPIToken: fakeToken},
			wantErr: ErrInvalidURL,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(envMap(tt.env))

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Load() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load() unexpected error: %v", err)
			}
			if cfg.OrgURL != tt.wantURL {
				t.Errorf("OrgURL = %q, want %q", cfg.OrgURL, tt.wantURL)
			}
		})
	}
}

// Rejected URLs must never be echoed in the error, whichever part is bad.
func TestLoadInvalidURLDoesNotEchoInput(t *testing.T) {
	const (
		userMark  = "SYNTH-USERINFO"
		passMark  = "SYNTH-PASSWORD"
		pathMark  = "SYNTH-PATH"
		queryMark = "SYNTH-QUERY"
		fragMark  = "SYNTH-FRAGMENT"
		badMark   = "SYNTH-MALFORMED"
	)
	inputs := map[string]string{
		"userinfo":  "https://" + userMark + ":" + passMark + "@dev-123.okta.com",
		"path":      "https://dev-123.okta.com/" + pathMark,
		"query":     "https://dev-123.okta.com/?q=" + queryMark,
		"fragment":  "https://dev-123.okta.com/#" + fragMark,
		"malformed": "https://dev " + badMark + ".okta.com",
		"http":      "http://" + pathMark + ".okta.com",
		"no scheme": badMark + ".okta.com",
		"no host":   "https:///" + pathMark,
	}
	marks := []string{userMark, passMark, pathMark, queryMark, fragMark, badMark}

	for name, raw := range inputs {
		t.Run(name, func(t *testing.T) {
			_, err := Load(envMap(map[string]string{EnvOrgURL: raw, EnvAPIToken: fakeToken}))
			if !errors.Is(err, ErrInvalidURL) {
				t.Fatalf("Load() error = %v, want ErrInvalidURL", err)
			}
			for _, m := range marks {
				if strings.Contains(err.Error(), m) {
					t.Errorf("error leaks %q: %s", m, err)
				}
			}
			if !strings.Contains(err.Error(), EnvOrgURL) {
				t.Errorf("error %q does not name %s", err, EnvOrgURL)
			}
		})
	}
}

func TestLoadMissingListsAllVars(t *testing.T) {
	_, err := Load(envMap(nil))
	for _, v := range []string{EnvOrgURL, EnvAPIToken} {
		if !strings.Contains(err.Error(), v) {
			t.Errorf("error %q does not mention %s", err, v)
		}
	}
}

// The token must not appear in any of the common formatting verbs.
func TestConfigNeverPrintsToken(t *testing.T) {
	cfg := Config{OrgURL: "https://dev-123.okta.com", Token: fakeToken}
	for _, verb := range []string{"%v", "%+v", "%s", "%#v"} {
		if out := fmt.Sprintf(verb, cfg); strings.Contains(out, fakeToken) {
			t.Errorf("%s leaked the token: %s", verb, out)
		}
	}
}
