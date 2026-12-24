package okta

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const osAccountsJSON = `[
 {"id":"dao2","deviceId":"guo1","platform":"MACOS","status":"ACTIVE","profile":{"type":"MACOS","username":"mallory","fullName":"Secret Other"},
  "_embedded":{"users":[{"id":"00uOTHER"}],"accountLinkedEnrollments":[{"id":"ukp2","type":"platform_sso","status":"ACTIVE"}]}},
 {"id":"dao1","deviceId":"guo1","platform":"MACOS","status":"ACTIVE","lastSeenAt":"2026-04-09T17:22:56.000Z",
  "profile":{"type":"MACOS","accountUuid":"secret-uuid","username":"ali\u001b[2Jce","fullName":"Secret Name"},
  "_embedded":{"users":[{"id":"00uALICE","profile":{"email":"secret@example.com"}}],
   "accountLinkedEnrollments":[
    {"id":"dm1","type":"desktop_mfa","status":"ACTIVE"},
    {"id":"ukp1","type":"platform_sso","status":"SUSPENDED","created":"2026-01-19T17:22:30.000Z","profile":{"authenticationMethod":"SECURE_ENCLAVE"},
     "_embedded":{"lastAuthenticatedOn":"2026-04-09T17:22:56.000Z"}}]}}]`

func TestListDeviceAccounts(t *testing.T) {
	var got *http.Request
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got = req.Clone(context.Background())
		writeJSON(w, 200, osAccountsJSON)
	}), Options{NoRetries: true})
	res, err := r.ListDeviceAccounts(context.Background(), "guo1", "00uALICE")
	if err != nil {
		t.Fatal(err)
	}
	if got.Method != "GET" || got.URL.Path != "/api/v1/devices/guo1/os-accounts" || got.URL.Query().Get("expand") != "users,account_linked_enrollments" ||
		got.Header.Get("Authorization") != "SSWS "+fakeToken {
		t.Errorf("request = %s %s", got.Method, got.URL)
	}
	if len(res.Accounts) != 1 || res.OtherAccounts != 1 || res.Truncated {
		t.Fatalf("res = %+v", res)
	}
	a := res.Accounts[0]
	if a.LastSeen != "2026-04-09T17:22:56Z" || len(a.Enrollments) != 2 {
		t.Fatalf("account = %+v", a)
	}
	if e := a.Enrollments[0]; e.Type != "platform_sso" || e.Status != "SUSPENDED" || e.AuthenticationMethod != "SECURE_ENCLAVE" || e.LastAuthenticated != "2026-04-09T17:22:56Z" {
		t.Errorf("enrollment = %+v", e)
	}
	out, _ := json.Marshal(res)
	for _, leak := range []string{"secret", "Secret", "mallory", "\\u001b"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("leaks %q: %s", leak, out)
		}
	}
}

func TestListDeviceAccountsErrors(t *testing.T) {
	for _, tt := range []struct {
		status int
		body   string
		want   error
		text   string
	}{
		{404, `{"errorCode":"E0000007"}`, ErrAPI, "Early Access"},
		{403, `{"errorCode":"E0000006"}`, ErrForbidden, ""},
		{200, `{"not":"a list"}`, ErrAPI, "unreadable"},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, tt.status, tt.body) }), Options{NoRetries: true})
		_, err := r.ListDeviceAccounts(context.Background(), "guo1", "00uALICE")
		if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) {
			t.Errorf("%d: %v", tt.status, err)
		}
	}
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) }), Options{NoRetries: true})
	if _, err := r.ListDeviceAccounts(context.Background(), "guo1/../x", "00uALICE"); err == nil || calls.Load() != 0 {
		t.Errorf("bad ID: err=%v calls=%d", err, calls.Load())
	}
}

// The SDK's retry loop resends the carrier request; every attempt must reach
// os-accounts.
func TestListDeviceAccountsRetryKeepsTheRoute(t *testing.T) {
	var paths []string
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		paths = append(paths, req.URL.Path)
		if len(paths) == 1 {
			w.Header().Set("Date", "Sat, 02 May 2026 10:00:00 GMT")
			w.Header().Set("X-Rate-Limit-Reset", "1777716000")
			writeJSON(w, 429, `{"errorCode":"E0000047"}`)
			return
		}
		writeJSON(w, 200, `[]`)
	}), Options{MaxRetries: 1})
	if _, err := r.ListDeviceAccounts(context.Background(), "guo1", "00uALICE"); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[0] != paths[1] || !strings.HasSuffix(paths[1], "/os-accounts") {
		t.Errorf("paths = %v", paths)
	}
}

func TestOSAccountsOverrideFailsClosed(t *testing.T) {
	ctx := context.WithValue(context.Background(), osAccountsKey{}, "guo1")
	for _, c := range [][2]string{
		{"POST", "https://x.example/api/v1/devices/guo1/users"},
		{"GET", "https://x.example/api/v1/devices/guo2/users"},
		{"GET", "https://x.example/api/v1/devices/guo1"},
		{"GET", "https://x.example/api/v1/devices/guo1/users?x=1"},
	} {
		req, _ := http.NewRequestWithContext(ctx, c[0], c[1], nil)
		if _, err := osAccountsOverride(req); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
	plain, _ := http.NewRequest("GET", "https://x.example/api/v1/devices/guo1/users", nil)
	if got, err := osAccountsOverride(plain); err != nil || got != plain {
		t.Errorf("unmarked request changed: %v %v", got, err)
	}
}
