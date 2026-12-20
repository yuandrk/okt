package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

// legacyCursorValid is the original validation predicate, kept verbatim as an
// oracle that documents which cursors are accepted.
func legacyCursorValid(c appCursor) bool {
	validStream := func(after string) bool { return after == "" || okta.ValidAppAfter(after) }
	validScope := c.Scope == "" || ((c.Scope == okta.ScopeUser || c.Scope == okta.ScopeGroup) && c.Groups == "")
	digest, err := hex.DecodeString(c.Digest)
	validReplay := c.Skip == 0 && c.Digest == "" || c.Scope == "" && c.Limit > 0 && c.Limit < 20 && c.Skip > 0 && c.Skip < 20 && c.Skip%c.Limit == 0 && err == nil && len(digest) == sha256.Size
	return !(c.Version != 1 || len(c.App) > maxAppCursorBytes || !okta.ValidAppPathID(c.App) || c.Limit < 1 || c.Limit > 1000 || !validReplay || !validScope ||
		(c.Users == "" && c.Groups == "" && c.Skip == 0) || !validStream(c.Users) || !validStream(c.Groups))
}

func validDigest() string {
	sum := sha256.Sum256([]byte("page"))
	return hex.EncodeToString(sum[:])
}

func TestAppCursorValidateMatchesLegacy(t *testing.T) {
	good := validDigest()
	apps := []string{"", "0oa1enduser000000001", "bad/id", strings.Repeat("a", maxAppCursorBytes+1)}
	scopes := []string{"", okta.ScopeUser, okta.ScopeGroup, "OTHER"}
	afters := []string{"", "tok123", "bad token"}
	// Valid hex of 16 and 33 bytes pins the exact digest length.
	digests := []string{"", good, good[:63], good[:32], good + "00", strings.Repeat("z", 64), strings.ToUpper(good)}
	versions := []int{0, 1, 2}
	limits := []int{-1, 0, 1, 7, 19, 20, 21, 1000, 1001}
	skips := []int{-1, 0, 1, 7, 14, 19, 20, 21}

	cases, accepted := 0, 0
	for _, v := range versions {
		for _, app := range apps {
			for _, scope := range scopes {
				for _, users := range afters {
					for _, groups := range afters {
						for _, limit := range limits {
							for _, skip := range skips {
								for _, digest := range digests {
									c := appCursor{Version: v, App: app, Scope: scope, Users: users, Groups: groups, Limit: limit, Skip: skip, Digest: digest}
									want := legacyCursorValid(c)
									got := c.validate() == nil
									cases++
									if want {
										accepted++
									}
									if got != want {
										t.Fatalf("validate()==nil is %v, legacy %v for %+v", got, want, c)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if accepted == 0 {
		t.Fatal("grid accepted no cursors")
	}
	t.Logf("grid cases: %d, accepted: %d", cases, accepted)
}

func TestAppCursorValidateNamedCases(t *testing.T) {
	base := appCursor{Version: 1, App: "0oa1enduser000000001", Limit: 5, Users: "tok"}
	replay := appCursor{Version: 1, App: "0oa1enduser000000001", Limit: 5, Skip: 5, Digest: validDigest()}
	groupScope := replay
	groupScope.Scope = okta.ScopeGroup
	badMultiple := replay
	badMultiple.Skip = 7
	zeroLimit := replay
	zeroLimit.Limit = 0

	tests := []struct {
		name string
		c    appCursor
		ok   bool
	}{
		{"fresh first continuation", base, true},
		{"small-limit replay", replay, true},
		{"replay with GROUP scope", groupScope, false},
		{"skip not a multiple of limit", badMultiple, false},
		{"limit 0 with skip > 0", zeroLimit, false},
		{"no continuation state", appCursor{Version: 1, App: base.App, Limit: 5}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.validate()
			if (err == nil) != tc.ok {
				t.Fatalf("validate() = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && err.Error() != "invalid app members continuation" {
				t.Fatalf("unexpected error %v", err)
			}
		})
	}
}
