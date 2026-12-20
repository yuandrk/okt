package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func respondScope(f *fakeOkta, scope string) {
	f.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3600,"access_token":%q,"scope":%q}`, synthToken, scope)
	}
}

func TestDefaultScopeSetIsUnchangedByThePolicyOptIn(t *testing.T) {
	if Scope != "okta.logs.read okta.users.read okta.groups.read okta.apps.read okta.roles.read" || strings.Contains(Scope, ScopePolicies) {
		t.Fatalf("default Scope changed: %q", Scope)
	}
	if ScopeWithPolicies != Scope+" okta.policies.read" || len(Scopes) != 5 || len(PolicyScopes) != 6 {
		t.Fatalf("scope sets: %q %v %v", ScopeWithPolicies, Scopes, PolicyScopes)
	}
	p, err := NewProfile("https://dev-1.okta.com", synthID)
	if err != nil || p.WithPolicies() || strings.Join(p.RequestScopes(), " ") != Scope {
		t.Fatalf("%+v %v", p, err)
	}
	if got := p.SecretKey(); got != "v2|https://dev-1.okta.com|"+synthID+"|"+Scope {
		t.Errorf("default SecretKey changed: %q", got)
	}
	// Default session encoding keeps the exact bytes (no 'p').
	enc := encodeSession(Session{AccessToken: synthToken, Expiry: testNow, Scopes: Scopes})
	if !strings.HasPrefix(enc, "v2.1893553445.lugar.") {
		t.Errorf("session encoding changed: %q", enc)
	}
}

func TestPolicyProfileIsSeparateAndOldBytesStayIdentical(t *testing.T) {
	dir := t.TempDir()
	st := FileProfileStore{Path: filepath.Join(dir, "profile.json")}
	base, _ := NewProfile("https://dev-1.okta.com", synthID)
	if err := st.Save(base); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(st.Path)
	if !strings.Contains(string(old), `"version": 2`) || strings.Contains(string(old), ScopePolicies) {
		t.Fatalf("default profile bytes changed:\n%s", old)
	}
	pol := base
	pol.Scope = ScopeWithPolicies
	if pol.SecretKey() == base.SecretKey() || !strings.HasSuffix(pol.SecretKey(), "|"+ScopeWithPolicies) {
		t.Errorf("opted-in key %q vs %q", pol.SecretKey(), base.SecretKey())
	}
	st2 := FileProfileStore{Path: filepath.Join(dir, "p2.json")}
	if err := st2.Save(pol); err != nil {
		t.Fatal(err)
	}
	got, err := st2.Load()
	if err != nil || !got.WithPolicies() || len(got.RequestScopes()) != 6 {
		t.Fatalf("%+v %v", got, err)
	}
	// A v2 file claiming the policies scope (or v3 with the base scope) is invalid.
	for name, body := range map[string]string{
		"v2 with policies": fmt.Sprintf(`{"version":2,"org_url":%q,"client_id":%q,"scope":%q}`, base.OrgURL, synthID, ScopeWithPolicies),
		"v3 with base":     fmt.Sprintf(`{"version":3,"org_url":%q,"client_id":%q,"scope":%q}`, base.OrgURL, synthID, Scope),
	} {
		bad := filepath.Join(dir, "bad.json")
		os.WriteFile(bad, []byte(body), 0o600)
		if _, err := (FileProfileStore{Path: bad}).Load(); !errors.Is(err, ErrInvalidProfile) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// The old profile is untouched when the opted-in one is written elsewhere.
	if again, _ := os.ReadFile(st.Path); string(again) != string(old) {
		t.Error("default profile bytes changed")
	}
}

func TestSessionWithPolicyScopeRoundTripsAndOldSessionsStillDecode(t *testing.T) {
	m := newMem()
	pol, _ := NewProfile("https://dev-1.okta.com", synthID)
	pol.Scope = ScopeWithPolicies
	in := Session{AccessToken: synthToken, Expiry: testNow.Add(3600e9), Scopes: PolicyScopes}
	if err := SaveSession(ctx, m, pol, in); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession(ctx, m, pol, testNow)
	if err != nil || !got.HasScope(ScopePolicies) || len(got.Scopes) != 6 {
		t.Fatalf("%+v %v", got, err)
	}
	// An old-format session (no 'p') still decodes and lacks the policies scope.
	old, ok := decodeSession(encodeSession(Session{AccessToken: synthToken, Expiry: testNow, Scopes: Scopes}))
	if !ok || old.HasScope(ScopePolicies) || len(old.Scopes) != 5 {
		t.Fatalf("%+v %v", old, ok)
	}
	if _, ok := decodeSession("v2.1.pp." + synthToken); ok {
		t.Error("repeated scope letter accepted")
	}
}

func TestLoginOptInRequestsAndRecordsThePolicyScope(t *testing.T) {
	f := newFakeOkta(t)
	respondScope(f, ScopeWithPolicies)
	p := params(f, &browser{f: f, t: t, scope: ScopeWithPolicies})
	p.Profile.Scope = ScopeWithPolicies
	sess, err := Login(context.Background(), p)
	if err != nil || !sess.HasScope(ScopePolicies) || len(sess.Scopes) != 6 {
		t.Fatalf("%+v %v", sess, err)
	}
}

func TestLoginOptInGrantedSubsetAndUnexpectedGrants(t *testing.T) {
	for name, tc := range map[string]struct {
		profile string
		granted string
		wantErr bool
		want    string
	}{
		"policies not granted":      {ScopeWithPolicies, Scope, false, Scope},
		"only policies granted":     {ScopeWithPolicies, ScopePolicies, false, ScopePolicies},
		"unexpected extra":          {ScopeWithPolicies, ScopeWithPolicies + " okta.users.manage", true, ""},
		"policies not requested":    {Scope, ScopeWithPolicies, true, ""},
		"default full is unchanged": {Scope, Scope, false, Scope},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOkta(t)
			respondScope(f, tc.granted)
			p := params(f, &browser{f: f, t: t, scope: tc.profile})
			p.Profile.Scope = tc.profile
			sess, err := Login(context.Background(), p)
			if tc.wantErr {
				if !errors.Is(err, ErrLoginFailed) {
					t.Fatalf("err %v sess %+v", err, sess)
				}
				return
			}
			if err != nil || strings.Join(sess.Scopes, " ") != tc.want {
				t.Fatalf("scopes %v err %v", sess.Scopes, err)
			}
		})
	}
}
