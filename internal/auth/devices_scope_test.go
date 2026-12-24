package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDevicesScopeSets(t *testing.T) {
	base, _ := NewProfile("https://dev-1.okta.com", synthID)
	pol, dev, all := base, base, base
	pol.Scope, dev.Scope, all.Scope = ScopeWithPolicies, ScopeWithDevices, ScopeWithAll
	for _, tc := range []struct {
		p    Profile
		add  string
		want string
	}{
		{base, "", Scope}, {base, ScopeDevices, ScopeWithDevices}, {pol, ScopeDevices, ScopeWithAll},
		{dev, ScopePolicies, ScopeWithAll}, {all, "", ScopeWithAll}, {dev, "okta.users.manage", ScopeWithDevices},
		{Profile{Scope: LegacyScope}, ScopeDevices, ScopeWithDevices},
	} {
		if got := tc.p.ScopeSet(tc.add); got != tc.want {
			t.Errorf("%q + %q = %q", tc.p.Scope, tc.add, got)
		}
	}
	if base.OptedIn(ScopeDevices) || !dev.OptedIn(ScopeDevices) || dev.WithPolicies() || dev.OptedIn("okta.logs.read") {
		t.Error("OptedIn")
	}
}

func TestDevicesProfileAndSessionRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keys := map[string]bool{}
	for i, scope := range []string{Scope, ScopeWithPolicies, ScopeWithDevices, ScopeWithAll} {
		p, _ := NewProfile("https://dev-1.okta.com", synthID)
		p.Scope = scope
		st := FileProfileStore{Path: filepath.Join(dir, fmt.Sprintf("p%d.json", i))}
		if err := st.Save(p); err != nil {
			t.Fatal(err)
		}
		got, err := st.Load()
		if err != nil || got.Scope != scope || strings.Join(got.RequestScopes(), " ") != scope {
			t.Errorf("%q: %+v %v", scope, got, err)
		}
		keys[p.SecretKey()] = true
	}
	if len(keys) != 4 {
		t.Errorf("scope sets share a secure-store key: %v", keys)
	}
	in := Session{AccessToken: synthToken, Expiry: testNow, Scopes: AllScopes}
	if s, ok := decodeSession(encodeSession(in)); !ok || len(s.Scopes) != 7 || !s.HasScope(ScopeDevices) {
		t.Errorf("%+v %v", s, ok)
	}
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(fmt.Sprintf(`{"version":3,"org_url":"https://dev-1.okta.com","client_id":%q,"scope":%q}`, synthID, ScopeWithAll)), 0o600)
	if _, err := (FileProfileStore{Path: bad}).Load(); !errors.Is(err, ErrInvalidProfile) {
		t.Errorf("v3 with devices accepted: %v", err)
	}
}
