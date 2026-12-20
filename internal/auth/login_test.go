package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	synthToken = "synthetic-access-token-0001"
	synthCode  = "synthetic-auth-code-0001"
	synthID    = "0oaSYNTHETIC00001"
)

var testNow = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

// fakeOkta is a synthetic org authorization server (token endpoint only).
type fakeOkta struct {
	*httptest.Server
	mu        sync.Mutex
	challenge string // from the authorize URL the fake browser saw
	calls     atomic.Int32
	respond   func(w http.ResponseWriter, r *http.Request)
	problems  []string
}

func newFakeOkta(t *testing.T) *fakeOkta {
	f := &fakeOkta{}
	f.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3600,"access_token":%q,"scope":%q}`, synthToken, Scope)
	}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		f.check(r)
		f.respond(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeOkta) bad(s string) { f.mu.Lock(); f.problems = append(f.problems, s); f.mu.Unlock() }

func (f *fakeOkta) check(r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != TokenPath {
		f.bad("method/path")
	}
	if r.Header.Get("Authorization") != "" {
		f.bad("public client must not authenticate with a header")
	}
	if err := r.ParseForm(); err != nil {
		f.bad("form")
		return
	}
	v := r.PostForm
	if v.Get("grant_type") != "authorization_code" || v.Get("code") != synthCode || v.Get("client_id") != synthID {
		f.bad("grant/code/client")
	}
	if v.Has("client_secret") || v.Has("client_assertion") || v.Has("refresh_token") {
		f.bad("secret material in request")
	}
	sum := sha256.Sum256([]byte(v.Get("code_verifier")))
	f.mu.Lock()
	want := f.challenge
	f.mu.Unlock()
	if v.Get("code_verifier") == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != want {
		f.bad("PKCE verifier does not match the challenge")
	}
	if !strings.HasPrefix(v.Get("redirect_uri"), "http://127.0.0.1:") || !strings.HasSuffix(v.Get("redirect_uri"), CallbackPath) {
		f.bad("redirect_uri")
	}
}

func (f *fakeOkta) profile() Profile { return Profile{OrgURL: f.URL, ClientID: synthID, Scope: Scope} }

// browser fakes the user's browser: validates the authorization request, then
// calls back with whatever mutate chooses.
type browser struct {
	f      *fakeOkta
	t      *testing.T
	mutate func(redirect string, state string) []*http.Request // nil: valid callback
	scope  string                                              // expected requested scope; "" means Scope
	opened atomic.Int32
}

func (b *browser) open(ctx context.Context, authURL string) error {
	b.opened.Add(1)
	u, err := url.Parse(authURL)
	if err != nil {
		b.t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host != b.f.URL || u.Path != AuthorizePath {
		b.t.Errorf("authorize endpoint must be the org server, got %s%s", u.Host, u.Path)
	}
	q := u.Query()
	wantScope := b.scope
	if wantScope == "" {
		wantScope = Scope
	}
	if q.Get("response_type") != "code" || q.Get("client_id") != synthID || q.Get("scope") != wantScope ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || len(q.Get("state")) < 32 {
		b.t.Errorf("bad authorization request parameters: %v", q)
	}
	for _, banned := range []string{"openid", "offline_access", "client_secret"} {
		if strings.Contains(authURL, banned) {
			b.t.Errorf("authorize URL contains %q", banned)
		}
	}
	b.f.mu.Lock()
	b.f.challenge = q.Get("code_challenge")
	b.f.mu.Unlock()
	redirect, state := q.Get("redirect_uri"), q.Get("state")
	reqs := []*http.Request{mustGet(b.t, redirect+"?code="+synthCode+"&state="+url.QueryEscape(state))}
	if b.mutate != nil {
		reqs = b.mutate(redirect, state)
	}
	for _, r := range reqs {
		resp, err := http.DefaultClient.Do(r.WithContext(ctx))
		if err != nil {
			b.t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return nil
}

func mustGet(t *testing.T, u string) *http.Request {
	r, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func listenLoopback() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }

func params(f *fakeOkta, b *browser) LoginParams {
	return LoginParams{Profile: f.profile(), Browser: b.open, HTTPClient: f.Client(), Listen: listenLoopback,
		Now: func() time.Time { return testNow }, Timeout: 10 * time.Second}
}

func TestLoginHappyPath(t *testing.T) {
	f := newFakeOkta(t)
	b := &browser{f: f, t: t}
	s, err := Login(context.Background(), params(f, b))
	if err != nil {
		t.Fatal(err)
	}
	if s.AccessToken != synthToken || !s.Expiry.Equal(testNow.Add(time.Hour)) {
		t.Errorf("session = %v exp %v", s, s.Expiry)
	}
	if len(f.problems) > 0 {
		t.Errorf("token request problems: %v", f.problems)
	}
	if got := fmt.Sprintf("%v %#v %+v", s, s, s); strings.Contains(got, synthToken) {
		t.Error("Session formatting leaks the token")
	}
}

// Callbacks that carry the correct state but a denial or malformed result end
// the flow with a static error and never reach the token endpoint.
func TestLoginRejectsBadCallbacks(t *testing.T) {
	cases := map[string]struct {
		query string
		want  error
	}{
		"duplicate code":   {"code=" + synthCode + "&code=other&STATE", ErrLoginFailed},
		"denied":           {"error=access_denied&error_description=SECRET-DESC&STATE", ErrLoginDenied},
		"error with code":  {"error=x&code=" + synthCode + "&STATE", ErrLoginFailed},
		"missing code":     {"STATE", ErrLoginFailed},
		"oversized code":   {"code=" + strings.Repeat("a", maxCodeLen+1) + "&STATE", ErrLoginFailed},
		"extra duplicates": {"code=" + synthCode + "&x=1&x=2&STATE", ErrLoginFailed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeOkta(t)
			b := &browser{f: f, t: t}
			b.mutate = func(redirect, state string) []*http.Request {
				return []*http.Request{mustGet(t, redirect+"?"+strings.ReplaceAll(c.query, "STATE", "state="+url.QueryEscape(state)))}
			}
			_, err := Login(context.Background(), params(f, b))
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if f.calls.Load() != 0 {
				t.Error("token endpoint must not be called")
			}
			if strings.Contains(err.Error(), "SECRET-DESC") || strings.Contains(err.Error(), synthCode) {
				t.Errorf("error leaks callback data: %v", err)
			}
		})
	}
}

// Requests without exactly one correct state are not part of our flow: they
// are rejected without consuming it, and the real callback still succeeds.
func TestWrongStateDoesNotBurnTheFlow(t *testing.T) {
	for name, q := range map[string]string{
		"wrong state":     "code=" + synthCode + "&state=wrong",
		"missing state":   "code=" + synthCode,
		"denial no state": "error=access_denied",
		"duplicate state": "code=" + synthCode + "&state=a&state=b",
		"bad escape":      "code=%zz&state=x",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOkta(t)
			b := &browser{f: f, t: t}
			b.mutate = func(redirect, state string) []*http.Request {
				return []*http.Request{mustGet(t, redirect+"?"+q), mustGet(t, redirect+"?code="+synthCode+"&state="+url.QueryEscape(state))}
			}
			if _, err := Login(context.Background(), params(f, b)); err != nil {
				t.Fatalf("flow was burned: %v", err)
			}
			if f.calls.Load() != 1 {
				t.Errorf("token calls = %d", f.calls.Load())
			}
		})
	}
	// Only bad requests: bounded by the timeout, nothing exchanged.
	f := newFakeOkta(t)
	b := &browser{f: f, t: t}
	b.mutate = func(redirect, _ string) []*http.Request {
		return []*http.Request{mustGet(t, redirect+"?code=x&state=wrong")}
	}
	p := params(f, b)
	p.Timeout = 100 * time.Millisecond
	if _, err := Login(context.Background(), p); !errors.Is(err, ErrLoginTimeout) || f.calls.Load() != 0 {
		t.Errorf("err = %v", err)
	}
}

func TestSuccessPageDoesNotClaimSignInComplete(t *testing.T) {
	out := make(chan callbackResult, 1)
	h := callbackHandler("127.0.0.1:1", "st", out)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, CallbackPath+"?code=c&state=st", nil)
	req.Host = "127.0.0.1:1"
	h.ServeHTTP(rec, req)
	body := strings.ToLower(rec.Body.String())
	if rec.Code != 200 || strings.Contains(body, "complete") || !strings.Contains(body, "callback received") {
		t.Errorf("%d %s", rec.Code, body)
	}
}

func TestCallbackIgnoresForeignRequestsAndAcceptsOnlyOnce(t *testing.T) {
	f := newFakeOkta(t)
	b := &browser{f: f, t: t}
	b.mutate = func(redirect, state string) []*http.Request {
		good := redirect + "?code=" + synthCode + "&state=" + url.QueryEscape(state)
		rebind := mustGet(t, good)
		rebind.Host = "localhost" + strings.TrimPrefix(rebind.Host, "127.0.0.1") // DNS-rebinding style Host
		post, _ := http.NewRequest(http.MethodPost, good, strings.NewReader("x=1"))
		other := mustGet(t, strings.Replace(good, CallbackPath, "/elsewhere", 1))
		replay := mustGet(t, redirect+"?code=attacker&state="+url.QueryEscape(state))
		return []*http.Request{rebind, post, other, mustGet(t, good), replay}
	}
	s, err := Login(context.Background(), params(f, b))
	if err != nil || s.AccessToken != synthToken {
		t.Fatalf("login: %v", err)
	}
	if f.calls.Load() != 1 {
		t.Errorf("token endpoint calls = %d, want 1", f.calls.Load())
	}
}

func TestLoginTimeoutCancelBrowserAndPortErrors(t *testing.T) {
	f := newFakeOkta(t)
	idle := func(context.Context, string) error { return nil }
	p := params(f, &browser{f: f, t: t})
	p.Browser, p.Timeout = idle, 50*time.Millisecond
	if _, err := Login(context.Background(), p); !errors.Is(err, ErrLoginTimeout) {
		t.Errorf("timeout: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	p.Timeout = time.Minute
	p.Browser = func(context.Context, string) error { cancel(); return nil }
	if _, err := Login(ctx, p); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}

	p.Browser = func(context.Context, string) error { return errors.New("exec: /usr/bin/open https://secret?state=abc") }
	_, err := Login(context.Background(), p)
	if !errors.Is(err, ErrBrowser) || strings.Contains(err.Error(), "secret") {
		t.Errorf("browser failure: %v", err)
	}

	var opened atomic.Int32
	p.Browser = func(context.Context, string) error { opened.Add(1); return nil }
	p.Listen = func() (net.Listener, error) { return nil, errors.New("address in use") }
	if _, err := Login(context.Background(), p); !errors.Is(err, ErrCallbackBusy) || opened.Load() != 0 {
		t.Errorf("busy port: err=%v opened=%d", err, opened.Load())
	}
}

func TestLoginReleasesTheCallbackPort(t *testing.T) {
	f := newFakeOkta(t)
	var addr string
	p := params(f, &browser{f: f, t: t})
	p.Listen = func() (net.Listener, error) {
		l, err := listenLoopback()
		if err == nil {
			addr = l.Addr().String()
		}
		return l, err
	}
	p.Browser = (&browser{f: f, t: t}).open
	if _, err := Login(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("port not released: %v", err)
	}
	l.Close()
}

func TestTokenResponseValidation(t *testing.T) {
	tok := func(extra string) string {
		return fmt.Sprintf(`{"token_type":"Bearer","expires_in":3600,"access_token":%q%s}`, synthToken, extra)
	}
	cases := map[string]string{
		"refresh token":     tok(`,"refresh_token":"SECRET-REFRESH"`),
		"wrong token type":  strings.Replace(tok(""), `"Bearer"`, `"MAC"`, 1),
		"missing type":      strings.Replace(tok(""), `"token_type":"Bearer",`, "", 1),
		"extra scope":       tok(`,"scope":"` + Scope + ` okta.users.manage"`),
		"openid scope":      tok(`,"scope":"okta.logs.read openid"`),
		"other scope":       tok(`,"scope":"okta.users.manage"`),
		"empty scope":       tok(`,"scope":""`),
		"non-string scope":  tok(`,"scope":["okta.logs.read"]`),
		"no expiry":         strings.Replace(tok(""), `"expires_in":3600,`, "", 1),
		"zero expiry":       strings.Replace(tok(""), "3600", "0", 1),
		"negative expiry":   strings.Replace(tok(""), "3600", "-5", 1),
		"too short expiry":  strings.Replace(tok(""), "3600", "20", 1),
		"too long expiry":   strings.Replace(tok(""), "3600", "900000", 1),
		"empty token":       strings.Replace(tok(""), synthToken, "", 1),
		"whitespace token":  strings.Replace(tok(""), synthToken, "a b", 1),
		"oversized token":   strings.Replace(tok(""), synthToken, strings.Repeat("a", maxTokenLen+1), 1),
		"error status body": "",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeOkta(t)
			f.respond = func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if body == "" {
					w.WriteHeader(400)
					fmt.Fprint(w, `{"error":"invalid_grant","error_description":"SECRET-BODY"}`)
					return
				}
				fmt.Fprint(w, body)
			}
			_, err := Login(context.Background(), params(f, &browser{f: f, t: t}))
			if !errors.Is(err, ErrLoginFailed) {
				t.Fatalf("err = %v", err)
			}
			for _, secret := range []string{"SECRET", synthToken, synthCode} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaks %q: %v", secret, err)
				}
			}
		})
	}
}

func TestScopeAbsentIsAcceptedAndTokenExchangeNeverFollowsRedirects(t *testing.T) {
	f := newFakeOkta(t)
	f.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token_type":"bearer","expires_in":120,"access_token":%q}`, synthToken)
	}
	if _, err := Login(context.Background(), params(f, &browser{f: f, t: t})); err != nil {
		t.Errorf("absent scope / lower-case bearer must be accepted: %v", err)
	}

	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3600,"access_token":%q}`, synthToken)
	}))
	t.Cleanup(target.Close)
	f2 := newFakeOkta(t)
	f2.respond = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}
	p := params(f2, &browser{f: f2, t: t})
	client := f2.Client()
	client.CheckRedirect = nil // a permissive caller client must still not follow
	p.HTTPClient = client
	if _, err := Login(context.Background(), p); !errors.Is(err, ErrLoginFailed) {
		t.Errorf("redirected exchange: %v", err)
	}
	if hits.Load() != 0 {
		t.Error("the authorization code was replayed to a redirect target")
	}
	if client.CheckRedirect != nil {
		t.Error("caller's client was mutated")
	}
}

func TestRequestedScopeSetIsFixedAndReadOnly(t *testing.T) {
	if strings.Join(Scopes, " ") != Scope {
		t.Fatalf("Scope %q != Scopes %v", Scope, Scopes)
	}
	want := map[string]bool{"okta.logs.read": true, "okta.users.read": true, "okta.groups.read": true, "okta.apps.read": true, "okta.roles.read": true}
	if len(Scopes) != len(want) {
		t.Fatalf("scopes %v", Scopes)
	}
	for _, sc := range Scopes {
		if !want[sc] || !strings.HasSuffix(sc, ".read") {
			t.Errorf("unexpected scope %q", sc)
		}
	}
}

func TestGrantedSubsetIsRecordedAndFullSetWhenOmitted(t *testing.T) {
	for name, tc := range map[string]struct {
		scope string
		want  []string
	}{
		"subset":  {`,"scope":"okta.users.read okta.logs.read"`, []string{"okta.logs.read", "okta.users.read"}},
		"full":    {`,"scope":"` + Scope + `"`, Scopes},
		"omitted": {``, Scopes},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOkta(t)
			f.respond = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3600,"access_token":%q%s}`, synthToken, tc.scope)
			}
			sess, err := Login(context.Background(), params(f, &browser{f: f, t: t}))
			if err != nil || strings.Join(sess.Scopes, " ") != strings.Join(tc.want, " ") {
				t.Fatalf("scopes %v err %v", sess.Scopes, err)
			}
		})
	}
}

func TestLoginRefusesALegacyProfile(t *testing.T) {
	f := newFakeOkta(t)
	p := params(f, &browser{f: f, t: t})
	p.Profile.Scope = LegacyScope
	if _, err := Login(context.Background(), p); !errors.Is(err, ErrOutdatedProfile) {
		t.Fatalf("err = %v", err)
	}
	if f.calls.Load() != 0 {
		t.Error("token endpoint called")
	}
}
