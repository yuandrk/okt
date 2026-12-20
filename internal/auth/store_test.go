package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memSecrets struct {
	m      map[string]string
	getErr error
	setErr error
}

func newMem() *memSecrets { return &memSecrets{m: map[string]string{}} }
func (s *memSecrets) Get(_ context.Context, k string) (string, error) {
	if s.getErr != nil {
		return "", s.getErr
	}
	v, ok := s.m[k]
	if !ok {
		return "", ErrSecretNotFound
	}
	return v, nil
}
func (s *memSecrets) Set(_ context.Context, k, v string) error {
	if s.setErr != nil {
		return s.setErr
	}
	s.m[k] = v
	return nil
}
func (s *memSecrets) Delete(_ context.Context, k string) error {
	if _, ok := s.m[k]; !ok {
		return ErrSecretNotFound
	}
	delete(s.m, k)
	return nil
}

var ctx = context.Background()

func TestNewProfileValidation(t *testing.T) {
	p, err := NewProfile("https://dev-1.okta.com/", synthID)
	if err != nil || p.OrgURL != "https://dev-1.okta.com" || p.Scope != Scope {
		t.Fatalf("%+v %v", p, err)
	}
	for _, org := range []string{"", "dev-1.okta.com", "http://dev-1.okta.com", "https://dev-1.okta.com/oauth2/default", "https://u:p@dev-1.okta.com", "https://dev-1.okta.com?x=1"} {
		if _, err := NewProfile(org, synthID); err == nil {
			t.Errorf("org %q accepted", org)
		}
	}
	for _, id := range []string{"", "short", "has space 12345", "a/b/c/d/e/f", strings.Repeat("a", 129)} {
		if _, err := NewProfile("https://dev-1.okta.com", id); !errors.Is(err, ErrInvalidProfile) {
			t.Errorf("client id %q accepted", id)
		}
	}
}

func TestSecretKeyIsNamespaced(t *testing.T) {
	a := Profile{"https://a.okta.com", synthID, Scope, ""}
	b := Profile{"https://b.okta.com", synthID, Scope, ""}
	c := Profile{"https://a.okta.com", "0oaOTHER000001", Scope, ""}
	if a.SecretKey() == b.SecretKey() || a.SecretKey() == c.SecretKey() {
		t.Error("keys must differ by org and client")
	}
}

func TestProfileFileRoundTripAndHardening(t *testing.T) {
	dir := t.TempDir()
	st := FileProfileStore{Path: filepath.Join(dir, "sub", "profile.json")}
	if _, err := st.Load(); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("missing: %v", err)
	}
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load()
	if err != nil || got != p {
		t.Fatalf("%+v %v", got, err)
	}
	fi, _ := os.Stat(st.Path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(st.Path))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", di.Mode().Perm())
	}
	if ents, _ := os.ReadDir(filepath.Dir(st.Path)); len(ents) != 1 {
		t.Errorf("temp files left behind: %v", ents)
	}
	raw, _ := os.ReadFile(st.Path)
	if strings.Contains(strings.ToLower(string(raw)), "token") {
		t.Error("profile file must hold no token field")
	}

	bad := map[string]string{
		"unknown field": `{"version":1,"org_url":"https://dev-1.okta.com","client_id":"` + synthID + `","scope":"okta.logs.read","access_token":"x"}`,
		"bad scope":     `{"version":2,"org_url":"https://dev-1.okta.com","client_id":"` + synthID + `","scope":"okta.users.read"}`,
		"http org":      `{"version":1,"org_url":"http://dev-1.okta.com","client_id":"` + synthID + `","scope":"okta.logs.read"}`,
		"bad version":   `{"version":3,"org_url":"https://dev-1.okta.com","client_id":"` + synthID + `","scope":"okta.logs.read"}`,
		"v2 old scope":  `{"version":2,"org_url":"https://dev-1.okta.com","client_id":"` + synthID + `","scope":"okta.logs.read"}`,
		"v1 new scope":  `{"version":1,"org_url":"https://dev-1.okta.com","client_id":"` + synthID + `","scope":"` + Scope + `"}`,
		"trailing":      `{"version":1} {}`,
		"garbage":       `nope`,
	}
	for name, content := range bad {
		os.WriteFile(st.Path, []byte(content), 0o600)
		if _, err := st.Load(); !errors.Is(err, ErrInvalidProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	os.Remove(st.Path)
	os.Symlink("/etc/hosts", st.Path)
	if _, err := st.Load(); !errors.Is(err, ErrInvalidProfile) {
		t.Errorf("symlink: %v", err)
	}
}

func TestFailedSaveKeepsPreviousProfile(t *testing.T) {
	dir := t.TempDir()
	st := FileProfileStore{Path: filepath.Join(dir, "profile.json")}
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	if err := st.Save(Profile{OrgURL: "http://bad", ClientID: "x"}); err == nil {
		t.Fatal("invalid profile saved")
	}
	if got, err := st.Load(); err != nil || got != p {
		t.Errorf("previous profile damaged: %+v %v", got, err)
	}
}

func TestSessionStore(t *testing.T) {
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	mem := newMem()
	if _, err := LoadSession(ctx, mem, p, testNow); !errors.Is(err, ErrNoSession) {
		t.Fatalf("empty: %v", err)
	}
	if err := SaveSession(ctx, mem, p, Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: Scopes}); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSession(ctx, mem, p, testNow)
	if err != nil || s.AccessToken != synthToken {
		t.Fatalf("%v %v", s, err)
	}
	if _, err := LoadSession(ctx, mem, p, testNow.Add(time.Hour-ExpirySkew/2)); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("within skew: %v", err)
	}
	if _, err := LoadSession(ctx, mem, p, testNow.Add(2*time.Hour)); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("expired: %v", err)
	}
	other, _ := NewProfile("https://dev-2.okta.com", synthID)
	if _, err := LoadSession(ctx, mem, other, testNow); !errors.Is(err, ErrNoSession) {
		t.Errorf("session visible to another org: %v", err)
	}
	mem.m[p.SecretKey()] = "not json"
	if _, err := LoadSession(ctx, mem, p, testNow); !errors.Is(err, ErrNoSession) {
		t.Errorf("corrupt: %v", err)
	}
	mem.getErr = errors.New("dbus: SECRET detail")
	if _, err := LoadSession(ctx, mem, p, testNow); !errors.Is(err, ErrSecureStore) || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("store down: %v", err)
	}
	mem.setErr = errors.New("locked")
	if err := SaveSession(ctx, mem, p, Session{AccessToken: synthToken, Expiry: testNow, Scopes: Scopes}); !errors.Is(err, ErrSecureStore) {
		t.Errorf("save: %v", err)
	}
	if ok, err := DeleteSession(ctx, newMem(), p); err != nil || ok {
		t.Errorf("deleting an absent session must succeed: %v", err)
	}
}

// lyingSecrets reports success but stores something else on its first Set;
// later Sets (the restore) are honest.
type lyingSecrets struct {
	*memSecrets
	lied *bool
}

func (l lyingSecrets) Set(ctx context.Context, k, v string) error {
	if !*l.lied {
		*l.lied = true
		l.m[k] = "different"
		return nil
	}
	return l.memSecrets.Set(ctx, k, v)
}

func TestSaveSessionVerifiesAndRestores(t *testing.T) {
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	mem := newMem()
	if err := SaveSession(ctx, mem, p, Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: Scopes}); err != nil {
		t.Fatal(err)
	}
	before := mem.m[p.SecretKey()]
	if err := SaveSession(ctx, lyingSecrets{mem, new(bool)}, p, Session{AccessToken: "other-token-123", Expiry: testNow.Add(2 * time.Hour), Scopes: Scopes}); !errors.Is(err, ErrSecureStore) {
		t.Fatalf("mismatch accepted: %v", err)
	}
	if mem.m[p.SecretKey()] != before {
		t.Error("previous session not restored after a failed read-back")
	}
	fresh := newMem()
	if err := SaveSession(ctx, lyingSecrets{fresh, new(bool)}, p, Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: Scopes}); err == nil || len(fresh.m) != 0 {
		t.Errorf("failed first save left an entry: %v", fresh.m)
	}
}

func TestLegacyProfileLoadsAsOutdatedWithAnotherKey(t *testing.T) {
	st := FileProfileStore{Path: filepath.Join(t.TempDir(), "oktool", "profile.json")}
	os.MkdirAll(filepath.Dir(st.Path), 0o700)
	os.WriteFile(st.Path, []byte(`{"version":1,"org_url":"https://dev-1.okta.com","client_id":"`+synthID+`","scope":"okta.logs.read"}`), 0o600)
	old, err := st.Load()
	if err != nil || !old.Outdated() {
		t.Fatalf("%+v %v", old, err)
	}
	cur, _ := NewProfile("https://dev-1.okta.com", synthID)
	if cur.Outdated() || old.SecretKey() == cur.SecretKey() {
		t.Fatal("old and new sessions must never share a key")
	}
	if err := st.Save(cur); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Load(); err != nil || got != cur {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestSessionRoundTripKeepsScopesAndRejectsBadEncodings(t *testing.T) {
	mem := newMem()
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	in := Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: []string{"okta.logs.read", "okta.roles.read"}}
	if err := SaveSession(ctx, mem, p, in); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSession(ctx, mem, p, testNow)
	if err != nil || strings.Join(got.Scopes, " ") != "okta.logs.read okta.roles.read" || !got.HasScope("okta.roles.read") || got.HasScope("okta.users.read") {
		t.Fatalf("%+v %v", got, err)
	}
	for _, v := range []string{"v1.4000000000." + synthToken, "v2.4000000000.x." + synthToken, "v2.4000000000.ll." + synthToken, "v2.4000000000." + synthToken} {
		if _, ok := decodeSession(v); ok {
			t.Errorf("%q accepted", v)
		}
	}
}
