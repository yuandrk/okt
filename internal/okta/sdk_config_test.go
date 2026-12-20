package okta

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// poisonSDKEnvironment sets synthetic hostile OKTA_* variables, which the
// SDK's NewConfiguration would read. The explicit constructor must ignore them.
// YAML files are excluded by construction (we never call NewConfiguration); the
// test deliberately does not touch the real home directory.
func poisonSDKEnvironment(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"OKTA_CLIENT_ORGURL":                 "http://poison.invalid",
		"OKTA_CLIENT_TOKEN":                  "poison-token",
		"OKTA_CLIENT_AUTHORIZATIONMODE":      "Bearer",
		"OKTA_CLIENT_CACHE_ENABLED":          "true",
		"OKTA_CLIENT_PROXY_HOST":             "127.0.0.1",
		"OKTA_CLIENT_PROXY_PORT":             "1",
		"OKTA_CLIENT_RATE_LIMIT_ENABLE":      "true",
		"OKTA_CLIENT_RATE_LIMIT_MAX_RETRIES": "99",
		"OKTA_CLIENT_REQUEST_TIMEOUT":        "1",
		"OKTA_TESTING_DISABLE_HTTPS_CHECK":   "true",
		"HTTPS_PROXY":                        "http://127.0.0.1:1",
	} {
		t.Setenv(k, v)
	}
}

func TestBuildSDKConfigIgnoresAmbientState(t *testing.T) {
	poisonSDKEnvironment(t)
	cfg, err := buildSDKConfig("https://example.okta.com", fakeToken, Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Okta.Client
	if c.AuthorizationMode != "SSWS" || c.Token != fakeToken || c.OrgUrl != "https://example.okta.com" {
		t.Errorf("auth/org not explicit: mode=%q org=%q", c.AuthorizationMode, c.OrgUrl)
	}
	if c.Cache.Enabled || c.RateLimit.Enable || c.Proxy.Host != "" || cfg.Okta.Testing.DisableHttpsCheck {
		t.Error("ambient cache/ratelimit/proxy/https-check settings leaked in")
	}
	if c.RateLimit.MaxRetries != defaultMaxRetries || c.RateLimit.MaxBackoff != maxBackoffSeconds {
		t.Errorf("retries=%d backoff=%d", c.RateLimit.MaxRetries, c.RateLimit.MaxBackoff)
	}
	if cfg.Scheme != "https" || cfg.Host != "example.okta.com" {
		t.Errorf("scheme/host = %q/%q", cfg.Scheme, cfg.Host)
	}
}

func TestPoisonedEnvironmentRequestUsesExplicitConfig(t *testing.T) {
	poisonSDKEnvironment(t)
	var calls atomic.Int32
	var authOK atomic.Bool // exactly one header equal to the expected value
	var gotUA atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		v := r.Header.Values("Authorization")
		authOK.Store(len(v) == 1 && v[0] == "SSWS "+fakeToken)
		gotUA.Store(r.Header.Get("User-Agent"))
		writeJSON(w, 200, `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`)
	}))
	t.Cleanup(srv.Close)

	r, err := NewSDKReader(testOrgURL, fakeToken, Options{HTTPClient: redirectClient(srv), UserAgent: "oktool/test"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // cache off => both GETs hit the server
		if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
			t.Fatalf("GetUser: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Errorf("server calls = %d, want 2 (cache must be off)", calls.Load())
	}
	if !authOK.Load() {
		t.Error("request must carry exactly one SSWS Authorization header with the explicit token")
	}
	if ua, _ := gotUA.Load().(string); !strings.Contains(ua, "oktool/test") {
		t.Errorf("User-Agent = %q", ua)
	}
}

func TestOrgURLValidation(t *testing.T) {
	for _, raw := range []string{
		"", "http://example.okta.com", "example.okta.com", "https://",
		"https://user:pw@example.okta.com", "https://example.okta.com/path",
		"https://example.okta.com?x=1", "https://example.okta.com#f",
	} {
		if _, err := NewSDKReader(raw, fakeToken, Options{}); err == nil {
			t.Errorf("NewSDKReader(%q) succeeded, want error", raw)
		}
	}
	if _, err := NewSDKReader("https://example.okta.com/", fakeToken, Options{}); err != nil {
		t.Errorf("trailing slash rejected: %v", err)
	}
	_, err := NewSDKReader("https://example.okta.com", "  ", Options{})
	if err == nil {
		t.Error("empty token accepted")
	}
}

func TestRetryBounds(t *testing.T) {
	tests := []struct {
		opts Options
		want int32
	}{
		{Options{}, defaultMaxRetries},
		{Options{MaxRetries: 3}, 3},
		{Options{MaxRetries: -5}, 0},
		{Options{MaxRetries: 1000}, maxAllowedRetries},
		{Options{MaxRetries: 3, NoRetries: true}, 0},
	}
	for _, tt := range tests {
		cfg, err := buildSDKConfig(testOrgURL, fakeToken, tt.opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Okta.Client.RateLimit.MaxRetries; got != tt.want {
			t.Errorf("%+v: retries = %d, want %d", tt.opts, got, tt.want)
		}
	}
}

func TestDefaultHTTPClientIsSecure(t *testing.T) {
	cfg, err := buildSDKConfig(testOrgURL, fakeToken, Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.HTTPClient
	tt, ok := c.Transport.(traceTransport)
	if !ok {
		t.Fatalf("transport = %T, want traceTransport around the default transport", c.Transport)
	}
	tr := tt.base.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Errorf("weak TLS config: %+v", tr.TLSClientConfig)
	}
	if tr.Proxy != nil {
		t.Error("default client must not use an ambient proxy")
	}
	if c.Timeout <= 0 || c.CheckRedirect == nil {
		t.Error("default client needs a timeout and redirect refusal")
	}
	// The shared default transport must not be mutated.
	if dt := http.DefaultTransport.(*http.Transport); dt.TLSClientConfig != nil && dt.TLSClientConfig.MinVersion != 0 {
		t.Error("http.DefaultTransport was modified")
	}
}

func TestInjectedHTTPClientIsUsedAsIs(t *testing.T) {
	base := http.DefaultTransport
	hc := &http.Client{Transport: base, Timeout: 7 * time.Second}
	cfg, err := buildSDKConfig(testOrgURL, fakeToken, Options{HTTPClient: hc})
	if err != nil {
		t.Fatal(err)
	}
	// The injected client is never mutated: the SDK gets a copy whose
	// transport only observes attempt statuses.
	if hc.Transport != base || hc.Timeout != 7*time.Second {
		t.Errorf("injected client mutated: %+v", hc)
	}
	if cfg.HTTPClient == hc {
		t.Error("SDK must use a traced copy, not the injected client itself")
	}
	if tt, ok := cfg.HTTPClient.Transport.(traceTransport); !ok || tt.base != base || cfg.HTTPClient.Timeout != hc.Timeout {
		t.Errorf("traced copy does not wrap the injected transport/settings: %+v", cfg.HTTPClient)
	}
}

// A 429 whose reset time is already in the past gives a zero backoff, so the
// SDK retries immediately; the number of server calls must stay bounded.
func TestRateLimitRetriesAreBounded(t *testing.T) {
	var calls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		now := time.Now().UTC()
		w.Header().Set("Date", now.Format(http.TimeFormat))
		w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now.Unix()-1, 10))
		writeJSON(w, 429, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
	})
	r := newTestReader(t, h, Options{MaxRetries: 2})
	_, err := r.GetUser(context.Background(), "a@example.com")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if n := calls.Load(); n < 2 || n > 4 {
		t.Errorf("server calls = %d, want bounded near retries+1", n)
	}
	t.Logf("server calls with MaxRetries=2: %d", calls.Load())
}

func TestBearerReaderSendsOneBearerHeaderAndKeepsSSWSUnchanged(t *testing.T) {
	poisonSDKEnvironment(t)
	var gotAuth atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Values("Authorization"))
		writeJSON(w, 200, `[]`)
	}))
	t.Cleanup(srv.Close)
	q := SessionFailuresQuery{Actor: "a@example.com", Since: time.Now().Add(-time.Hour).UTC(), Until: time.Now().UTC(), Limit: 5}

	br, err := NewBearerSDKReader(testOrgURL, fakeToken, Options{HTTPClient: redirectClient(srv), NoRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := br.ListSessionStartFailures(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if v, _ := gotAuth.Load().([]string); len(v) != 1 || v[0] != "Bearer "+fakeToken {
		t.Errorf("bearer Authorization headers = %q", v)
	}

	sr, err := NewSDKReader(testOrgURL, fakeToken, Options{HTTPClient: redirectClient(srv), NoRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sr.ListSessionStartFailures(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	if v, _ := gotAuth.Load().([]string); len(v) != 1 || v[0] != "SSWS "+fakeToken {
		t.Errorf("ssws Authorization headers = %q", v)
	}
	cfg, _ := buildSDKConfig(testOrgURL, fakeToken, Options{})
	if cfg.Okta.Client.AuthorizationMode != "SSWS" {
		t.Error("default mode must stay SSWS")
	}
}

func TestBearerReaderNeverFollowsRedirects(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		writeJSON(w, 200, `[]`)
	}))
	t.Cleanup(other.Close)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/v1/logs", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	// The production default client (no redirects) with a test transport.
	dc := newDefaultHTTPClient()
	dc.Transport = redirectClient(srv).Transport
	r, err := NewBearerSDKReader(testOrgURL, fakeToken, Options{NoRetries: true, HTTPClient: dc})
	if err != nil {
		t.Fatal(err)
	}
	q := SessionFailuresQuery{Actor: "a@example.com", Since: time.Now().Add(-time.Hour).UTC(), Until: time.Now().UTC(), Limit: 5}
	if _, err := r.ListSessionStartFailures(context.Background(), q); err == nil {
		t.Error("a redirect response must be an error, not a success")
	}
	if otherHits.Load() != 0 {
		t.Error("the bearer token was replayed to a redirect target")
	}
}
