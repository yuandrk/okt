package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

func pssoReader() *fakeReader {
	r := fdReader()
	r.devices = map[string]okta.UserDevices{changesUserID: {Devices: []okta.UserDevice{
		{ID: "guoMac", DisplayName: "Alice MacBook", Platform: "MACOS", OSVersion: "26.1", Status: "ACTIVE"},
		{ID: "guoPhone", DisplayName: "Alice iPhone", Platform: "IOS"},
		{ID: "guoWin", DisplayName: "Alice PC", Platform: "WINDOWS"},
	}}}
	r.devAccounts = map[string]okta.DeviceAccounts{
		"guoMac": {OtherAccounts: 1, Accounts: []okta.DeviceAccount{{ID: "dao1", Username: "alice", Status: "ACTIVE", Enrollments: []okta.LinkedEnrollment{
			{Type: "platform_sso", Status: "ACTIVE", AuthenticationMethod: "SECURE_ENCLAVE", LastAuthenticated: "2026-04-09T17:22:56Z"}}}}},
	}
	return r
}

func TestUserPSSO(t *testing.T) {
	r := pssoReader()
	code, out := runFD(t, r, "psso", "alice@example.com", "-o", "json")
	var env struct {
		Result userPSSOResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK {
		t.Fatalf("%d %v %s", code, err, out)
	}
	res := env.Result
	if strings.Join(r.devAccCalls, ",") != "guoMac,guoWin" || res.OtherDevices != 1 || res.Truncated || len(res.Devices) != 2 {
		t.Fatalf("calls=%v res=%+v", r.devAccCalls, res)
	}
	if d := res.Devices[0]; d.OtherAccounts != 1 || len(d.Accounts) != 1 || d.Accounts[0].Enrollments[0].AuthenticationMethod != "SECURE_ENCLAVE" {
		t.Errorf("mac = %+v", d)
	}
	if !strings.Contains(compact(out), `"accounts":[]`) {
		t.Errorf("accounts must never be null: %s", out)
	}
	code, out = runFD(t, pssoReader(), "psso", "alice@example.com")
	for _, want := range []string{"Alice MacBook", "platform_sso", "SECURE_ENCLAVE", "none reported", "Not checked: 1 device(s)"} {
		if code != exitOK || !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

func TestUserPSSOBoundsAndErrors(t *testing.T) {
	r := pssoReader()
	var ds []okta.UserDevice
	for i := 0; i < maxPSSODevices+1; i++ {
		ds = append(ds, okta.UserDevice{ID: fmt.Sprintf("guo%d", i), Platform: "MACOS"})
	}
	r.devices = map[string]okta.UserDevices{changesUserID: {Devices: ds}}
	code, out := runFD(t, r, "psso", "alice@example.com", "-o", "json")
	if code != exitOK || len(r.devAccCalls) != maxPSSODevices || !strings.Contains(compact(out), `"truncated":true`) {
		t.Errorf("code=%d calls=%d", code, len(r.devAccCalls))
	}
	r = pssoReader()
	r.devAccErr = errors.Join(okta.ErrAPI, errors.New("Early Access endpoint unavailable"))
	if code, out = runFD(t, r, "psso", "alice@example.com", "-o", "json"); code != exitError || errCode(t, out) != codeOktaAPI {
		t.Errorf("%d %s", code, out)
	}
}

func TestUserPSSONeedsTheOptInScope(t *testing.T) {
	e := newSessionEnv(t, pssoReader(), auth.Scopes)
	code, out, _ := runCLI(t, e.d, "user", "psso", "alice@example.com", "-o", "json")
	env := decodeEnvelope(t, out)
	if code != exitError || env.Error == nil || env.Error.Code != codeInsufficientScope || !strings.Contains(env.Error.Hint, "--add-scope okta.devices.read") || len(e.tokens) != 0 {
		t.Fatalf("%d %s", code, out)
	}
	// Opted in, but Okta did not grant it: a different hint.
	p := *e.profiles.p
	p.Scope = auth.ScopeWithDevices
	e.profiles.p = &p
	if err := auth.SaveSession(t.Context(), e.secrets, p, auth.Session{AccessToken: synthAccess, Expiry: e.d.now().Add(3600e9), Scopes: auth.Scopes}); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runCLI(t, e.d, "user", "psso", "alice@example.com", "-o", "json")
	if env = decodeEnvelope(t, out); env.Error == nil || !strings.Contains(env.Error.Hint, "already opted in to okta.devices.read") {
		t.Errorf("%s", out)
	}
}

func TestLoginAddsTheDevicesScopeNextToPolicies(t *testing.T) {
	w := newWorld(t)
	w.grant(auth.ScopeWithPolicies)
	if code, _, e := runCLI(t, w.deps(nil), append(w.initArgs(), "--add-scope", auth.ScopePolicies)...); code != exitOK {
		t.Fatal(e)
	}
	w.grant(auth.ScopeWithAll)
	if code, _, e := runCLI(t, w.deps(nil), "login", "--add-scope", auth.ScopeDevices); code != exitOK || w.reqScope != auth.ScopeWithAll {
		t.Fatalf("scope=%q %s", w.reqScope, e)
	}
	if code, _, e := runCLI(t, w.deps(nil), "login"); code != exitOK || w.reqScope != auth.ScopeWithAll || w.profiles.p.Scope != auth.ScopeWithAll {
		t.Fatalf("plain login dropped an opt-in: %q %s", w.reqScope, e)
	}
}
