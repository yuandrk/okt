package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/auth"
)

func (w *world) grant(scope string) {
	w.tokenJSON = func() string {
		return fmt.Sprintf(`{"token_type":"Bearer","expires_in":3600,"access_token":%q,"scope":%q}`, synthAccess, scope)
	}
}

func TestInitAndLoginDoNotRequestThePolicyScopeByDefault(t *testing.T) {
	w := newWorld(t)
	if code, _, stderr := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatalf("init: %d %s", code, stderr)
	}
	if w.reqScope != auth.Scope || w.profiles.p.Scope != auth.Scope || w.profiles.p.WithPolicies() {
		t.Fatalf("scope %q profile %+v", w.reqScope, w.profiles.p)
	}
	if code, _, stderr := runCLI(t, w.deps(nil), "login"); code != exitOK || w.reqScope != auth.Scope {
		t.Fatalf("login: %d scope %q %s", code, w.reqScope, stderr)
	}
}

func TestInitAddScopeOptsIn(t *testing.T) {
	w := newWorld(t)
	w.grant(auth.ScopeWithPolicies)
	code, stdout, stderr := runCLI(t, w.deps(nil), append(w.initArgs(), "--add-scope", "okta.policies.read")...)
	if code != exitOK || w.reqScope != auth.ScopeWithPolicies || !w.profiles.p.WithPolicies() || !strings.Contains(stdout, "okta.policies.read") {
		t.Fatalf("code=%d scope=%q profile=%+v\n%s\n%s", code, w.reqScope, w.profiles.p, stdout, stderr)
	}
	assertNoLeak(t, stdout, stderr)
	// A later plain `login` keeps the opt-in; it never drops or re-asks silently.
	if code, _, stderr = runCLI(t, w.deps(nil), "login"); code != exitOK || w.reqScope != auth.ScopeWithPolicies || !w.profiles.p.WithPolicies() {
		t.Fatalf("login: %d scope=%q %s", code, w.reqScope, stderr)
	}
}

func TestLoginAddScopeUpgradesADefaultProfileInPlace(t *testing.T) {
	w := newWorld(t)
	if code, _, stderr := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatalf("init: %d %s", code, stderr)
	}
	oldKey := w.profiles.p.SecretKey()
	if _, ok := w.secrets.m[oldKey]; !ok {
		t.Fatal("no default session")
	}
	w.grant(auth.ScopeWithPolicies)
	if code, _, stderr := runCLI(t, w.deps(nil), "login", "--add-scope", auth.ScopePolicies); code != exitOK {
		t.Fatalf("login: %d %s", code, stderr)
	}
	if !w.profiles.p.WithPolicies() || w.reqScope != auth.ScopeWithPolicies {
		t.Fatalf("profile %+v scope %q", w.profiles.p, w.reqScope)
	}
	if _, ok := w.secrets.m[oldKey]; ok || len(w.secrets.m) != 1 {
		t.Errorf("old default session not replaced: %d entries", len(w.secrets.m))
	}
}

func TestAddScopeRejectsOtherValuesBeforeAnyWork(t *testing.T) {
	for _, v := range []string{"okta.users.manage", "okta.policies.manage", "openid", "okta.policies.read okta.logs.read", "OKTA.POLICIES.READ"} {
		for _, cmd := range [][]string{{"login", "--add-scope", v}, {"init", "--org", "https://dev-1.okta.com", "--client-id", synthClient, "--add-scope", v}} {
			w := newWorld(t)
			w.profiles.p = &auth.Profile{OrgURL: w.srv.URL, ClientID: synthClient, Scope: auth.Scope}
			code, stdout, _ := runCLI(t, w.deps(nil), append(cmd, "-o", "json")...)
			if code != exitError || w.opened.Load() != 0 || w.tokenCalls != 0 || !strings.Contains(stdout, "unsupported --add-scope") {
				t.Errorf("%v: code=%d opened=%d\n%s", cmd, code, w.opened.Load(), stdout)
			}
		}
	}
}

func TestOptInGrantedSubsetAndUnexpectedGrants(t *testing.T) {
	// Okta granted only the default scopes: the session works, and says so.
	w := newWorld(t)
	w.grant(auth.Scope)
	code, _, stderr := runCLI(t, w.deps(nil), append(w.initArgs(), "--add-scope", auth.ScopePolicies)...)
	if code != exitOK || !strings.Contains(stderr, "okta.policies.read was not granted") {
		t.Fatalf("code=%d\n%s", code, stderr)
	}
	// An unrequested scope (policies without opt-in) is rejected; nothing saved.
	w2 := newWorld(t)
	w2.grant(auth.ScopeWithPolicies)
	code, _, _ = runCLI(t, w2.deps(nil), w2.initArgs()...)
	if code != exitError || w2.profiles.p != nil || len(w2.secrets.m) != 0 {
		t.Fatalf("unexpected grant accepted: code=%d profile=%+v", code, w2.profiles.p)
	}
}
