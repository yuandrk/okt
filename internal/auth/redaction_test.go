package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Synthetic canaries; they only have to be unmistakable in output.
const (
	sessionCanary = "SYNTH-OAUTH-ACCESS-CANARY-4d2b88e1"
	scopeCanary   = "okta.users.read"
)

// Every formatting verb and wrapper a caller might use on a Session must hide
// the access token (and everything else: the String methods are all-or-nothing).
func TestSessionFormattersNeverPrintToken(t *testing.T) {
	s := Session{AccessToken: sessionCanary, Expiry: time.Unix(1893456000, 0).UTC(), Scopes: []string{scopeCanary}}
	type wrapper struct {
		Name string
		S    Session
		Ptr  *Session
	}
	values := map[string]any{
		"value":   s,
		"pointer": &s,
		"struct":  wrapper{Name: "w", S: s, Ptr: &s},
		"slice":   []Session{s},
		"map":     map[string]Session{"k": s},
		"any":     any(s),
	}
	// Only these verbs are asserted; others (such as %d) are not covered.
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x"}
	for name, v := range values {
		for _, verb := range verbs {
			t.Run(name+"/"+verb, func(t *testing.T) {
				got := fmt.Sprintf(verb, v)
				if strings.Contains(got, sessionCanary) {
					t.Errorf("%s leaks the token: %s", verb, got)
				}
				if strings.Contains(strings.ToLower(got), fmt.Sprintf("%x", sessionCanary)) {
					t.Errorf("%s leaks the hex-encoded token: %s", verb, got)
				}
			})
		}
	}
	for _, got := range []string{
		fmt.Sprint(s), fmt.Sprintln(s), s.String(), s.GoString(),
		fmt.Errorf("wrapped: %v", s).Error(),
		errors.Join(fmt.Errorf("%#v", s)).Error(),
	} {
		if strings.Contains(got, sessionCanary) {
			t.Errorf("leaks the token: %s", got)
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, s); !strings.Contains(got, "redacted") {
			t.Errorf("%s should say the session is redacted: %s", verb, got)
		}
	}
}

// The session as it comes back from the store (decodeSession) is the real
// production value; it must redact too, and the token must still be usable.
func TestDecodedSessionFormattersNeverPrintToken(t *testing.T) {
	want := Session{AccessToken: "synthetic-access-token-0001", Expiry: time.Unix(1893456000, 0).UTC(), Scopes: []string{PolicyScopes[0]}}
	got, ok := decodeSession(encodeSession(want))
	if !ok || got.AccessToken != want.AccessToken {
		t.Fatalf("round trip failed: ok=%v %q", ok, got.AccessToken)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, got); strings.Contains(out, want.AccessToken) {
			t.Errorf("%s leaks the token: %s", verb, out)
		}
	}
}

// Errors from token validation and storage must not carry the token either.
func TestSessionErrorsNeverPrintToken(t *testing.T) {
	bad := Session{AccessToken: sessionCanary + " with space\n", Expiry: time.Now().Add(time.Hour)}
	err := SaveSession(t.Context(), failingStore{}, Profile{OrgURL: "https://dev-1.okta.com", ClientID: "0oaSYNTH"}, bad)
	if err == nil {
		t.Fatal("an invalid token must be rejected")
	}
	if strings.Contains(err.Error(), sessionCanary) {
		t.Errorf("error leaks the token: %v", err)
	}
	good := Session{AccessToken: sessionCanary, Expiry: time.Now().Add(time.Hour)}
	err = SaveSession(t.Context(), failingStore{}, Profile{OrgURL: "https://dev-1.okta.com", ClientID: "0oaSYNTH"}, good)
	if err == nil {
		t.Fatal("a failing store must fail the save")
	}
	if strings.Contains(err.Error(), sessionCanary) || strings.Contains(err.Error(), "backend-detail") {
		t.Errorf("store error leaks the token or backend text: %v", err)
	}
}

// failingStore echoes the value it was given in its error, like a careless backend.
type failingStore struct{}

func (failingStore) Get(context.Context, string) (string, error) { return "", ErrSecretNotFound }
func (failingStore) Set(_ context.Context, _, v string) error {
	return fmt.Errorf("backend-detail: could not store %s", v)
}
func (failingStore) Delete(context.Context, string) error { return nil }
