package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

func fpEvent(id, area, factor, outcome string) okta.DeviceAccessEvent {
	return okta.DeviceAccessEvent{EventID: id, Published: "2026-05-02T10:00:00Z", EventType: "user.authentication.auth_via_mfa", Area: area, Action: "VERIFY",
		Outcome: outcome, Factor: factor, App: &okta.AppDetails{ID: "0oa1", Name: "Slack"}, Device: &okta.DeviceRef{ID: "guo1", Name: "Mac"}}
}

func runFastPass(t *testing.T, r *fakeReader, args ...string) (int, userFastPassResult, string) {
	t.Helper()
	withFixedClock(t)
	code, out := runFD(t, r, append([]string{"fastpass", "alice@example.com", "-o", "json"}, args...)...)
	var env struct {
		Result userFastPassResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return code, env.Result, out
}

func TestUserFastPassStatus(t *testing.T) {
	ok, bad := fpEvent("e-ok", okta.AreaFastPass, "SIGNED_NONCE", "SUCCESS"), fpEvent("e-bad", okta.AreaFastPass, "SIGNED_NONCE", "FAILURE")
	push := fpEvent("e-push", "MFA", "OKTA_VERIFY_PUSH", "SUCCESS")
	for name, c := range map[string]struct {
		events   []okta.DeviceAccessEvent
		noFactor bool
		want     string
		check    string
	}{
		"newest succeeded":  {[]okta.DeviceAccessEvent{push, ok, bad}, false, fastPassWorking, ""},
		"newest failed":     {[]okta.DeviceAccessEvent{bad, ok}, false, fastPassFailing, "usage.last_problem"},
		"only push":         {[]okta.DeviceAccessEvent{push}, false, fastPassNotUsed, "not used in this window"},
		"nothing":           {nil, true, fastPassNotReported, "no FastPass factor is reported"},
		"events, no factor": {[]okta.DeviceAccessEvent{ok}, true, fastPassWorking, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := fdReader()
			if c.noFactor {
				r.factorDet = nil
			}
			r.deviceEvents = okta.DeviceAccessEvents{Events: c.events}
			code, res, out := runFastPass(t, r)
			if code != exitOK || res.Status != c.want {
				t.Fatalf("%d status %q, want %q: %s", code, res.Status, c.want, out)
			}
			if checks := strings.Join(res.NextChecks, "\n"); (c.check == "") != (checks == "") || !strings.Contains(checks, c.check) {
				t.Errorf("next checks %q, want %q", checks, c.check)
			}
		})
	}
}

func TestUserFastPassFacts(t *testing.T) {
	r := fdReader()
	r.deviceEvents = okta.DeviceAccessEvents{Truncated: true, Events: []okta.DeviceAccessEvent{
		fpEvent("e1", okta.AreaFastPass, "SIGNED_NONCE", "SUCCESS"), fpEvent("e2", okta.AreaFastPass, "SIGNED_NONCE", "SUCCESS"),
		fpEvent("e3", okta.AreaFastPass, "SIGNED_NONCE", "FAILURE"), fpEvent("e4", "MFA", "OKTA_VERIFY_PUSH", "SUCCESS"),
		fpEvent("e5", "MFA", "OKTA_VERIFY_PUSH", "FAILURE"), fpEvent("e6", "MFA", "", "SUCCESS"),
	}}
	_, res, out := runFastPass(t, r)
	q := r.deviceQuery
	if q == nil || !q.MFAOnly || q.Outcome != okta.DeviceOutcomeAll || q.Limit != okta.MaxLogLimit || q.Until.Sub(q.Since) != 7*24*time.Hour {
		t.Fatalf("query = %+v", q)
	}
	u := res.Usage
	if u.Successes != 2 || u.Problems != 1 || u.LastSuccess.EventID != "e1" || u.LastProblem.EventID != "e3" || !u.Truncated {
		t.Errorf("usage: %+v", u)
	}
	if len(u.OtherFactors) != 2 || u.OtherFactors[0] != (fastPassFactorUse{"OKTA_VERIFY_PUSH", 1}) || u.OtherFactors[1] != (fastPassFactorUse{"unknown", 1}) {
		t.Errorf("other factors: %+v", u.OtherFactors)
	}
	if len(res.Factors) != 1 || res.Factors[0].ID != "ufs2" || len(res.Devices) != 3 || !res.DevicesTruncated {
		t.Errorf("only FastPass factors, every device: %s", out)
	}
	if !strings.Contains(strings.Join(res.NextChecks, "\n"), "smaller --since") {
		t.Errorf("truncation needs a next check: %v", res.NextChecks)
	}

	code, text := runFD(t, r, "fastpass", "alice@example.com")
	for _, want := range []string{"FastPass: working", "2 succeeded, 1 did not (lower bounds", "Last problem: ", "app=Slack", "device=Mac", "OKTA_VERIFY_PUSH 1", "Truncated:"} {
		if code != exitOK || !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestUserFastPassInactive(t *testing.T) {
	id := "00u1abcd2EFGH3ij4k5L"
	r := fdReader()
	r.factorDet = map[string]okta.FactorDetails{id: {Factors: []okta.FactorDetail{{ID: "f", Type: "signed_nonce", Status: "INACTIVE", FastPass: true}}}}
	r.devices = map[string]okta.UserDevices{id: {Devices: []okta.UserDevice{{ID: "guo1", Status: "SUSPENDED"}}}}
	_, res, _ := runFastPass(t, r)
	checks := strings.Join(res.NextChecks, "\n")
	if !strings.Contains(checks, "is ACTIVE. Check its status") || !strings.Contains(checks, "device is not ACTIVE") {
		t.Errorf("%v", res.NextChecks)
	}
	r.factorDet, r.devices = nil, nil
	if _, res, out := runFastPass(t, r); len(res.NextChecks) != 1 || !strings.Contains(res.NextChecks[0], "No device is enrolled") || !strings.Contains(compact(out), `"factors":[],`) {
		t.Errorf("%s", out)
	}
}

func TestUserFastPassUsage(t *testing.T) {
	withFixedClock(t)
	for _, args := range [][]string{{"fastpass"}, {"fastpass", "alice@example.com", "--since", "8d"}, {"fastpass", "a/b"}} {
		r := fdReader()
		code, out := runFD(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || r.deviceQuery != nil {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}
