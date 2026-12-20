package okta

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fakeToken = "test-token-not-real"

// testOrgURL is what the SDK thinks it talks to. httptest's certificate is
// valid for example.com, so TLS verification stays on, like in production.
const testOrgURL = "https://example.com"

// newTestReader starts a fake Okta server (TLS) with the given handler and
// returns a Reader pointed at it.
func newTestReader(t *testing.T, h http.Handler, opts Options) *SDKReader {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	opts.HTTPClient = redirectClient(srv)
	r, err := NewSDKReader(testOrgURL, fakeToken, opts)
	if err != nil {
		t.Fatalf("NewSDKReader: %v", err)
	}
	return r
}

// redirectClient returns srv's client with every connection dialled to srv.
// Needed because the SDK drops the port from the org URL (it keeps only the
// hostname), so it can't reach httptest's random port by itself.
func redirectClient(srv *httptest.Server) *http.Client {
	c := srv.Client()
	tr := c.Transport.(*http.Transport).Clone()
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	c.Transport = tr
	return c
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprint(w, body)
}

const oktaNotFound = `{"errorCode":"E0000007","errorSummary":"Not found: Resource not found: nobody (User)","errorLink":"E0000007","errorId":"oae1","errorCauses":[]}`

func TestGetUser(t *testing.T) {
	var gotAuth atomic.Value
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotAuth.Store(req.Header.Get("Authorization"))
		if req.URL.Path != "/api/v1/users/alice@example.com" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		writeJSON(w, 200, `{
			"id":"00u1","status":"LOCKED_OUT",
			"profile":{"login":"alice@example.com","email":"alice@example.com","firstName":"Alice","lastName":"Smith"}
		}`)
	}), Options{})

	u, err := r.GetUser(context.Background(), "alice@example.com")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	want := User{ID: "00u1", Login: "alice@example.com", Email: "alice@example.com", DisplayName: "Alice Smith", Status: "LOCKED_OUT"}
	if u != want {
		t.Errorf("got %+v\nwant %+v", u, want)
	}
	if got := gotAuth.Load(); got != "SSWS "+fakeToken {
		t.Errorf("Authorization header = %q", got)
	}
}

func TestErrorMapping(t *testing.T) {
	tests := []struct {
		status   int
		body     string
		wantKind error
		wantCode string
	}{
		{404, oktaNotFound, ErrNotFound, "E0000007"},
		{401, `{"errorCode":"E0000011","errorSummary":"Invalid token provided"}`, ErrUnauthorized, ""},
		{403, `{"errorCode":"E0000006","errorSummary":"You do not have permission"}`, ErrForbidden, "E0000006"},
		{429, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`, ErrRateLimited, ""},
		{500, `{"errorCode":"E0000009","errorSummary":"Internal Server Error"}`, ErrAPI, ""},
	}
	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Unix(), 10))
				writeJSON(w, tt.status, tt.body)
			}), Options{NoRetries: true})

			_, err := r.GetUser(context.Background(), "nobody")
			if !errors.Is(err, tt.wantKind) {
				t.Fatalf("err = %v, want errors.Is %v", err, tt.wantKind)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err %T is not *APIError", err)
			}
			if apiErr.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", apiErr.StatusCode, tt.status)
			}
			if tt.wantCode != "" && apiErr.OktaCode != tt.wantCode {
				t.Errorf("OktaCode = %q, want %q", apiErr.OktaCode, tt.wantCode)
			}
			if strings.Contains(err.Error(), fakeToken) {
				t.Errorf("token leaked in error: %v", err)
			}
		})
	}
}

// The SDK should retry a 429 by itself and then succeed.
func TestRateLimitRetry(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("X-Rate-Limit-Limit", "600")
			w.Header().Set("X-Rate-Limit-Remaining", "0")
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Add(time.Second).Unix(), 10))
			w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
			writeJSON(w, 429, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
			return
		}
		writeJSON(w, 200, `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`)
	}), Options{MaxRetries: 1})

	if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
		t.Fatalf("GetUser after retry: %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("server calls = %d, want 2", n)
	}
}

// Three pages linked by Link: rel="next", like Okta does.
func TestListUserGroupsPagination(t *testing.T) {
	pages := map[string]struct{ body, next string }{
		"":   {`[{"id":"00g3","profile":{"name":"Zeta"}},{"id":"00g1","profile":{"name":"Alpha"}}]`, "c1"},
		"c1": {`[{"id":"00g2","profile":{"name":"Beta"}}]`, "c2"},
		"c2": {`[{"id":"00g4","profile":{"name":"Gamma"}}]`, ""},
	}
	srvURL := testOrgURL
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		after := req.URL.Query().Get("after")
		p, ok := pages[after]
		if !ok {
			writeJSON(w, 400, `{"errorCode":"E0000001","errorSummary":"bad cursor"}`)
			return
		}
		self := fmt.Sprintf("<%s%s>; rel=\"self\"", srvURL, req.URL.RequestURI())
		w.Header().Add("Link", self)
		if p.next != "" {
			w.Header().Add("Link", fmt.Sprintf("<%s/api/v1/users/00u1/groups?after=%s&limit=200>; rel=\"next\"", srvURL, p.next))
		}
		writeJSON(w, 200, p.body)
	})
	r := newTestReader(t, h, Options{})

	gs, err := r.ListUserGroups(context.Background(), "00u1")
	if err != nil {
		t.Fatalf("ListUserGroups: %v", err)
	}
	var names []string
	for _, g := range gs {
		names = append(names, g.Name)
	}
	if got, want := strings.Join(names, ","), "Alpha,Beta,Gamma,Zeta"; got != want {
		t.Errorf("groups = %s, want %s (all pages, sorted)", got, want)
	}
}

func TestPaginateStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("server should not be called with a cancelled context")
	}), Options{})
	if _, err := r.ListUserGroups(ctx, "00u1"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

func TestGetAppAndFactors(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/v1/apps/0oa1":
			writeJSON(w, 200, `{"id":"0oa1","name":"slack","label":"Slack","status":"INACTIVE","signOnMode":"SAML_2_0",
				"settings":{"app":{}},"visibility":{"autoSubmitToolbar":false,"hide":{"iOS":false,"web":false}}}`)
		case "/api/v1/apps/0oa1/users/00u1":
			writeJSON(w, 200, `{"id":"00u1","scope":"GROUP","status":"ACTIVE","credentials":{"userName":"alice"}}`)
		case "/api/v1/users/00u1/factors":
			writeJSON(w, 200, `[
				{"id":"opf2","factorType":"token:software:totp","provider":"GOOGLE","status":"ACTIVE","profile":{"credentialId":"alice"}},
				{"id":"opf1","factorType":"push","provider":"OKTA","status":"ACTIVE","profile":{"name":"iPhone","platform":"IOS","version":"17"}}
			]`)
		default:
			writeJSON(w, 404, oktaNotFound)
		}
	}), Options{})
	ctx := context.Background()

	app, err := r.GetApp(ctx, "0oa1")
	if err != nil {
		t.Fatalf("GetApp: %v", err)
	}
	if want := (App{ID: "0oa1", Label: "Slack", Name: "slack", Status: "INACTIVE", SignOnMode: "SAML_2_0"}); app != want {
		t.Errorf("app = %+v, want %+v", app, want)
	}

	as, err := r.GetAppAssignment(ctx, "0oa1", "00u1")
	if err != nil {
		t.Fatalf("GetAppAssignment: %v", err)
	}
	if as.Scope != ScopeGroup {
		t.Errorf("scope = %q, want GROUP", as.Scope)
	}

	if _, err := r.GetAppAssignment(ctx, "0oa1", "00u9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unassigned user: err = %v, want ErrNotFound", err)
	}

	fs, err := r.ListFactors(ctx, "00u1")
	if err != nil {
		t.Fatalf("ListFactors: %v", err)
	}
	if len(fs) != 2 || fs[0].Type != "push" || fs[1].Provider != "GOOGLE" {
		t.Errorf("factors = %+v", fs)
	}
}
