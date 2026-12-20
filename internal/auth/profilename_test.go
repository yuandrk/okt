package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidProfileName(t *testing.T) {
	for _, ok := range []string{"a", "prod", "dev-2", "a_b", "0x", strings.Repeat("a", 32)} {
		if !ValidProfileName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "-a", "_a", "A", "a b", "a/b", "../x", "a.json", "é", strings.Repeat("a", 33), "a\n"} {
		if ValidProfileName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

// Pins the default profile's storage so a refactor cannot orphan existing
// sign-ins: same file, same secure-store key as before profiles existed.
func TestDefaultProfilePathAndKeyUnchanged(t *testing.T) {
	if got := ProfilePath("/cfg/oktool", ""); got != "/cfg/oktool/profile.json" {
		t.Errorf("default path = %s", got)
	}
	if got := ProfilePath("/cfg/oktool", DefaultProfileName); got != "/cfg/oktool/profile.json" {
		t.Errorf("explicit default path = %s", got)
	}
	p := Profile{OrgURL: "https://a.okta.com", ClientID: "0oaSYNTH000001", Scope: Scope}
	want := "v2|https://a.okta.com|0oaSYNTH000001|" + Scope
	if p.SecretKey() != want {
		t.Errorf("default key = %q", p.SecretKey())
	}
	p.Name = DefaultProfileName
	if p.SecretKey() != want {
		t.Errorf("explicit default key = %q", p.SecretKey())
	}
	p.Scope = LegacyScope
	p.Name = ""
	if p.SecretKey() != "v1|https://a.okta.com|0oaSYNTH000001|"+LegacyScope {
		t.Errorf("legacy key = %q", p.SecretKey())
	}
}

func TestNamedProfilesHaveSeparateFilesAndKeys(t *testing.T) {
	if got := ProfilePath("/cfg/oktool", "prod"); got != "/cfg/oktool/profiles/prod.json" {
		t.Errorf("path = %s", got)
	}
	base := Profile{OrgURL: "https://a.okta.com", ClientID: "0oaSYNTH000001", Scope: Scope}
	prod, dev := base, base
	prod.Name, dev.Name = "prod", "dev"
	keys := map[string]bool{base.SecretKey(): true, prod.SecretKey(): true, dev.SecretKey(): true}
	if len(keys) != 3 {
		t.Errorf("same org/client must give distinct keys per profile: %v", keys)
	}
	if !strings.HasSuffix(prod.SecretKey(), "|profile=prod") {
		t.Errorf("key = %q", prod.SecretKey())
	}
	bad := base
	bad.Name = "../x"
	if bad.Validate() == nil {
		t.Error("bad name must not validate")
	}
}

func TestNamedProfileFileIsStrict(t *testing.T) {
	dir := t.TempDir()
	st := FileProfileStore{Path: ProfilePath(dir, "prod")}
	p := Profile{OrgURL: "https://a.okta.com", ClientID: "0oaSYNTH000001", Scope: Scope}
	if err := st.Save(p); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(st.Path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", err, fi)
	}
	if fi, _ := os.Stat(filepath.Dir(st.Path)); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", fi.Mode().Perm())
	}
	got, err := st.Load()
	if err != nil || got != p {
		t.Fatalf("%v %+v", err, got)
	}
	// Junk is ignored by the listing.
	_ = os.WriteFile(filepath.Join(dir, "profiles", "Bad Name.json"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "profiles", "default.json"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "profiles", "notes.txt"), nil, 0o600)
	if names := ProfileNames(dir); len(names) != 1 || names[0] != "prod" {
		t.Errorf("names = %v", names)
	}
}
