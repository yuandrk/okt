// Package auth implements the browser sign-in (OAuth authorization code with
// PKCE) used by `okt init` and `okt login`, and the local storage of its
// result: a non-secret profile file and a session in the OS secure store.
//
// The package never reads the environment, the real browser, the keychain or
// the network on its own: every such dependency is injected, so tests run
// offline with fakes.
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/yuandrk/okt/internal/config"
)

// Fixed protocol parameters. Nothing here is configurable on purpose.
const (
	// Scope is the fixed, read-only scope set oktool requests: exactly
	// Scopes joined by a space. No manage scope, no openid, no
	// offline_access: there is no ID token and no refresh token.
	Scope = "okta.logs.read okta.users.read okta.groups.read okta.apps.read okta.roles.read"
	// ScopePolicies is the one extra, opt-in scope (`okt init/login
	// --add-scope okta.policies.read`) that only `okt why --policies` needs.
	// It is never part of Scope and never requested by default.
	ScopePolicies = "okta.policies.read"
	// ScopeWithPolicies is the profile scope of an explicit opt-in: Scope plus ScopePolicies.
	ScopeWithPolicies = Scope + " " + ScopePolicies
	// ScopeDevices is the second opt-in scope (`--add-scope
	// okta.devices.read`): only `okt user psso` needs it.
	ScopeDevices = "okta.devices.read"
	// ScopeWithDevices and ScopeWithAll are the remaining opt-in sets.
	ScopeWithDevices = Scope + " " + ScopeDevices
	ScopeWithAll     = ScopeWithPolicies + " " + ScopeDevices
	// LegacyScope is what releases before the all-commands login requested.
	// A profile or session with it never covers the new commands: it is
	// recognised only so `okt login` can upgrade it in place.
	LegacyScope = "okta.logs.read"
	// CallbackAddr is the only address the login callback ever binds. The
	// native app in Okta must list exactly RedirectURI.
	CallbackAddr  = "127.0.0.1:8765"
	CallbackPath  = "/callback"
	RedirectURI   = "http://" + CallbackAddr + CallbackPath
	AuthorizePath = "/oauth2/v1/authorize" // Okta org authorization server
	TokenPath     = "/oauth2/v1/token"

	profileVersion       = 2
	profileVersionPolicy = 3 // a profile that opted in to ScopePolicies; old releases reject it
	profileVersionDevice = 4 // a profile that opted in to ScopeDevices, with or without ScopePolicies
	legacyProfileVersion = 1
	maxProfileSize       = 8 << 10
)

// Scopes is the requested scope set, in request order. Every command declares
// which of these it needs (see cmd/oktool/scopes.go).
var Scopes = []string{"okta.logs.read", "okta.users.read", "okta.groups.read", "okta.apps.read", "okta.roles.read"}

// PolicyScopes is Scopes plus ScopePolicies: what an opted-in profile requests.
var PolicyScopes = append(append([]string(nil), Scopes...), ScopePolicies)

// AllScopes is every scope a sign-in can ever request, in canonical order.
var AllScopes = append(append([]string(nil), PolicyScopes...), ScopeDevices)

// OptionalScopes are the scopes only an explicit --add-scope requests.
var OptionalScopes = []string{ScopePolicies, ScopeDevices}

// scopeCodes maps each scope to one dot-free letter for the stored session.
var scopeCodes = map[string]byte{
	"okta.logs.read": 'l', "okta.users.read": 'u', "okta.groups.read": 'g', "okta.apps.read": 'a', "okta.roles.read": 'r', ScopePolicies: 'p', ScopeDevices: 'd',
}

// Stable sentinel errors. Their messages are static: they never carry URLs,
// codes, tokens or server payloads. Callers match with errors.Is.
var (
	ErrNoProfile      = errors.New("no saved sign-in profile")
	ErrInvalidProfile = errors.New("invalid sign-in profile")
	ErrNoSession      = errors.New("no saved browser session")
	// ErrOutdatedProfile: the saved sign-in predates the current scope set.
	ErrOutdatedProfile = errors.New("saved sign-in was made for an older, narrower scope set: run `okt login` again")
	ErrSessionExpired  = errors.New("browser session expired")
	ErrProfileWrite    = errors.New("cannot save the sign-in profile")
	ErrSecureStore     = errors.New("OS secure store unavailable or refused the operation")
	ErrLoginDenied     = errors.New("sign-in was denied or cancelled in the browser")
	ErrLoginFailed     = errors.New("sign-in failed")
	ErrLoginTimeout    = errors.New("timed out waiting for the browser sign-in")
	ErrBrowser         = errors.New("could not open a browser")
	ErrCallbackBusy    = errors.New("cannot listen on the fixed callback address " + CallbackAddr + " (in use?)")
)

var clientIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{6,128}$`)

// DefaultProfileName is the profile used when none is selected. It keeps the
// original storage path and secure-store key, so existing sign-ins keep working.
const DefaultProfileName = "default"

var profileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ErrInvalidProfileName never echoes the rejected value.
var ErrInvalidProfileName = errors.New("invalid profile name: want 1-32 characters of a-z, 0-9, '_' or '-', starting with a letter or digit")

// ValidProfileName reports whether name is an acceptable profile name.
func ValidProfileName(name string) bool { return profileNameRe.MatchString(name) }

// ProfilePath is where profile name is stored under the okt config dir
// (<UserConfigDir>/oktool). The default profile keeps the original file.
func ProfilePath(dir, name string) string {
	if name == "" || name == DefaultProfileName {
		return filepath.Join(dir, "profile.json")
	}
	return filepath.Join(dir, "profiles", name+".json")
}

// ProfileNames lists the named (non-default) profile files in dir, sorted.
// Entries that are not regular files with a valid name are ignored.
func ProfileNames(dir string) []string {
	ents, err := os.ReadDir(filepath.Join(dir, "profiles"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || n == DefaultProfileName || !ValidProfileName(n) || !e.Type().IsRegular() {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Profile is the non-secret part of a saved sign-in.
type Profile struct {
	OrgURL   string `json:"org_url"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope"`
	// Name is the profile name ("" is the default profile). It is not stored
	// in the file (the file name carries it); it only namespaces SecretKey.
	Name string `json:"-"`
}

// NewProfile validates user input and returns the canonical profile.
func NewProfile(orgURL, clientID string) (Profile, error) {
	org, err := config.NormalizeOrgURL(orgURL, "org")
	if err != nil {
		return Profile{}, err
	}
	p := Profile{OrgURL: org, ClientID: clientID, Scope: Scope}
	if err := p.Validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// Validate checks every field; it never echoes the values.
func (p Profile) Validate() error {
	if org, err := config.NormalizeOrgURL(p.OrgURL, "org"); err != nil || org != p.OrgURL {
		return fmt.Errorf("%w: org must be a canonical bare https URL", ErrInvalidProfile)
	}
	if !clientIDRe.MatchString(p.ClientID) {
		return fmt.Errorf("%w: client ID must be 6-128 letters, digits, '_', '-' or '.'", ErrInvalidProfile)
	}
	if p.Name != "" && !ValidProfileName(p.Name) {
		return fmt.Errorf("%w: bad profile name", ErrInvalidProfile)
	}
	if p.Scope != LegacyScope && !currentScopeSet(p.Scope) {
		return fmt.Errorf("%w: unexpected scope set", ErrInvalidProfile)
	}
	return nil
}

// currentScopeSet reports the default scope set or one of the opt-in sets.
func currentScopeSet(scope string) bool {
	switch scope {
	case Scope, ScopeWithPolicies, ScopeWithDevices, ScopeWithAll:
		return true
	}
	return false
}

// OptedIn reports whether the profile explicitly opted in to an optional scope.
func (p Profile) OptedIn(scope string) bool {
	if !currentScopeSet(p.Scope) {
		return false
	}
	for _, o := range OptionalScopes {
		if o == scope {
			return strings.Contains(" "+p.Scope+" ", " "+scope+" ")
		}
	}
	return false
}

// WithPolicies reports whether the profile explicitly opted in to ScopePolicies.
func (p Profile) WithPolicies() bool { return p.OptedIn(ScopePolicies) }

// ScopeSet is the current scope set of a profile that keeps its opt-ins and
// adds one more ("" adds nothing).
func (p Profile) ScopeSet(add string) string {
	set := Scope
	for _, o := range OptionalScopes {
		if o == add || p.OptedIn(o) {
			set += " " + o
		}
	}
	return set
}

// RequestScopes is the scope list a sign-in for this profile requests.
func (p Profile) RequestScopes() []string { return strings.Fields(p.ScopeSet("")) }

// Outdated reports a valid profile saved with the legacy scope set.
func (p Profile) Outdated() bool { return p.Scope == LegacyScope }

// SecretKey namespaces the secure-store entry by org, client and scope, so a
// session can never be used for another org or client.
func (p Profile) SecretKey() string {
	v := "v2"
	if p.Scope == LegacyScope {
		v = "v1" // the key the old release used, so the upgrade can delete it
	}
	k := v + "|" + p.OrgURL + "|" + p.ClientID + "|" + p.Scope
	if p.Name != "" && p.Name != DefaultProfileName {
		k += "|profile=" + p.Name // two profiles never share a session
	}
	return k
}

// ProfileStore persists the non-secret profile.
type ProfileStore interface {
	Load() (Profile, error) // ErrNoProfile when absent
	Save(Profile) error
	// Preflight reports, without creating anything, whether Save can work.
	Preflight() error
}

// FileProfileStore keeps the profile in one JSON file (user-only, atomic).
type FileProfileStore struct{ Path string }

type profileFile struct {
	Version int `json:"version"`
	Profile
}

// Preflight finds the nearest existing ancestor of the config directory and
// checks that a file can be created there. It creates nothing that remains.
func (s FileProfileStore) Preflight() error {
	dir := filepath.Dir(s.Path)
	for first := true; ; first = false {
		fi, err := os.Lstat(dir)
		if err == nil {
			if first {
				if !dirSafe(fi) {
					return ErrProfileWrite
				}
			} else if st, serr := os.Stat(dir); serr != nil || !st.IsDir() {
				return ErrProfileWrite
			}
			break
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, os.ErrNotExist) || parent == dir {
			return ErrProfileWrite
		}
		dir = parent
	}
	f, err := os.CreateTemp(dir, ".oktool-preflight-*")
	if err != nil {
		return ErrProfileWrite
	}
	name := f.Name()
	f.Close()
	if os.Remove(name) != nil {
		return ErrProfileWrite
	}
	return nil
}

// checkDir verifies the existing profile directory (final component only).
func (s FileProfileStore) checkDir() error {
	fi, err := os.Lstat(filepath.Dir(s.Path))
	if err != nil {
		return err
	}
	if !dirSafe(fi) {
		return ErrProfileWrite
	}
	return nil
}

func (s FileProfileStore) Load() (Profile, error) {
	if err := s.checkDir(); errors.Is(err, os.ErrNotExist) {
		return Profile{}, ErrNoProfile
	} else if err != nil {
		return Profile{}, ErrProfileWrite
	}
	fi, err := os.Lstat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return Profile{}, ErrNoProfile
	}
	if err != nil {
		return Profile{}, fmt.Errorf("%w: cannot read profile file", ErrInvalidProfile)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxProfileSize {
		return Profile{}, fmt.Errorf("%w: profile file is not a plain small file", ErrInvalidProfile)
	}
	f, err := openProfileFile(s.Path)
	if err != nil {
		return Profile{}, fmt.Errorf("%w: cannot read profile file", ErrInvalidProfile)
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) || !opened.Mode().IsRegular() || opened.Size() > maxProfileSize {
		return Profile{}, fmt.Errorf("%w: profile file is not a plain small file", ErrInvalidProfile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxProfileSize+1))
	if err != nil {
		return Profile{}, fmt.Errorf("%w: cannot read profile file", ErrInvalidProfile)
	}
	var pf profileFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil || dec.More() {
		return Profile{}, fmt.Errorf("%w: unreadable profile file", ErrInvalidProfile)
	}
	// Each file version is tied to its scope set: v1 only ever held the
	// legacy scope, v2 only the default one, v3 only the policies opt-in, v4 only
	// the sets with the devices opt-in.
	if !(pf.Version == profileVersion && pf.Scope == Scope) && !(pf.Version == legacyProfileVersion && pf.Scope == LegacyScope) &&
		!(pf.Version == profileVersionPolicy && pf.Scope == ScopeWithPolicies) &&
		!(pf.Version == profileVersionDevice && (pf.Scope == ScopeWithDevices || pf.Scope == ScopeWithAll)) {
		return Profile{}, fmt.Errorf("%w: unreadable profile file", ErrInvalidProfile)
	}
	if err := pf.Profile.Validate(); err != nil {
		return Profile{}, err
	}
	return pf.Profile, nil
}

// Save writes the profile atomically: temp file (0600) in the same directory,
// fsync, rename. A failure leaves any previous profile untouched.
func (s FileProfileStore) Save(p Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	ver := profileVersion
	switch p.Scope {
	case LegacyScope:
		ver = legacyProfileVersion
	case ScopeWithPolicies:
		ver = profileVersionPolicy
	case ScopeWithDevices, ScopeWithAll:
		ver = profileVersionDevice
	}
	data, err := json.MarshalIndent(profileFile{Version: ver, Profile: p}, "", "  ")
	if err != nil {
		return ErrProfileWrite
	}
	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ErrProfileWrite
	}
	if err := s.checkDir(); err != nil {
		return ErrProfileWrite
	}
	tmp, err := os.CreateTemp(dir, ".profile-*.tmp") // created 0600
	if err != nil {
		return ErrProfileWrite
	}
	tmpName := tmp.Name()
	fail := func() error { tmp.Close(); os.Remove(tmpName); return ErrProfileWrite }
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		return fail()
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail()
	}
	if err := tmp.Sync(); err != nil {
		return fail()
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return ErrProfileWrite
	}
	if err := os.Rename(tmpName, s.Path); err != nil {
		os.Remove(tmpName)
		return ErrProfileWrite
	}
	return nil
}
