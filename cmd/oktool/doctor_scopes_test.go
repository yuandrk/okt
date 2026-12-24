package main

import (
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/auth"
)

func TestDoctorScopesOptionalPolicies(t *testing.T) {
	// Baseline only: ok, with --policies reported unavailable.
	r := &probeFake{}
	e := newSessionEnv(t, r, auth.Scopes)
	code, out, stdout := runDoctorJSON(t, e.d)
	sc := out.check(t, "scopes")
	if code != exitOK || sc.Status != checkOK || !strings.Contains(sc.Detail, "all 5 baseline read scopes granted") ||
		!strings.Contains(sc.Detail, "optional okta.policies.read not granted (--policies unavailable)") || len(r.calls) != 5 {
		t.Fatalf("%d %s calls=%v", code, stdout, r.calls)
	}

	// Baseline plus policies: ok, optional scope reported granted, no extra probe.
	r = &probeFake{}
	e = newSessionEnv(t, r, auth.PolicyScopes)
	code, out, stdout = runDoctorJSON(t, e.d)
	sc = out.check(t, "scopes")
	if code != exitOK || sc.Status != checkOK || !strings.Contains(sc.Detail, "optional okta.policies.read granted") ||
		strings.Contains(sc.Detail, "--policies unavailable") || !strings.Contains(sc.Detail, "optional okta.devices.read not granted (user psso unavailable)") || len(r.calls) != 5 || len(out.Checks) != 8 {
		t.Fatalf("%d %s calls=%v", code, stdout, r.calls)
	}
}

func TestDoctorScopesMissingBaselineKeepsOptionalInfo(t *testing.T) {
	for _, withPolicies := range []bool{false, true} {
		var granted []string
		for _, s := range auth.PolicyScopes {
			if s == scopeRoles || (!withPolicies && s == scopePolicies) {
				continue
			}
			granted = append(granted, s)
		}
		r := &probeFake{}
		e := newSessionEnv(t, r, granted)
		code, out, stdout := runDoctorJSON(t, e.d)
		sc := out.check(t, "scopes")
		if code != exitProblem || sc.Status != checkFail || !strings.Contains(sc.Detail, "missing "+scopeRoles) || !strings.Contains(sc.Detail, "blocks: ") ||
			!strings.Contains(sc.Fix, "grant "+scopeRoles) || strings.Contains(sc.Fix, scopePolicies) {
			t.Fatalf("policies=%v: %d %s", withPolicies, code, stdout)
		}
		wantOpt := "optional okta.policies.read not granted (--policies unavailable)"
		if withPolicies {
			wantOpt = "optional okta.policies.read granted"
		}
		if !strings.Contains(sc.Detail, wantOpt) {
			t.Errorf("policies=%v: detail %q lacks %q", withPolicies, sc.Detail, wantOpt)
		}
		if a := out.check(t, "access:roles"); a.Detail != "scope not granted" || len(r.calls) != 4 {
			t.Errorf("policies=%v: %+v calls=%v", withPolicies, a, r.calls)
		}
	}
}

func TestDoctorSSWSScopesDetailUnchangedByPolicies(t *testing.T) {
	_, out, stdout := runDoctorJSON(t, depsWith(validEnv, &probeFake{}))
	if sc := out.check(t, "scopes"); sc.Detail != sswsScopesDetail || strings.Contains(sc.Detail, scopePolicies) {
		t.Errorf("%s", stdout)
	}
}
