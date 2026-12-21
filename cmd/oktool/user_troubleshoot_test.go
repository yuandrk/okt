package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

func troubleshootWorld() *fakeReader {
	r := changesWorld()
	r.users["alice@example.com"] = okta.User{ID: changesUserID, Login: "alice@example.com", Status: "LOCKED_OUT",
		Dates: okta.UserDates{LastLogin: "2026-04-30T10:00:00Z", PasswordChanged: "2026-04-01T10:00:00Z"}}
	r.users[changesUserID] = r.users["alice@example.com"]
	r.factorDet = map[string]okta.FactorDetails{changesUserID: {Factors: []okta.FactorDetail{
		{ID: "fSECRET1", Type: "push", Status: "ACTIVE", DeviceName: "Alice's phone", Platform: "IOS"},
		{ID: "fSECRET2", Type: "sms", Status: "PENDING_ACTIVATION"},
		{ID: "fSECRET3", Type: "push", Status: "ACTIVE"},
	}}}
	r.logs = okta.SessionFailures{Events: []okta.SessionFailureEvent{
		{Published: "2026-05-02T09:00:00Z", EventType: "policy.evaluate_sign_on", Outcome: "DENY"},
		{Published: "2026-05-02T10:00:00Z", EventType: "user.session.start", Outcome: "FAILURE", Reason: "INVALID_CREDENTIALS", Hint: "h",
			ID: "event-private", Details: &okta.EventDetails{Client: &okta.ClientDetails{IP: "192.0.2.13"}}},
		{Published: "2026-05-02T08:00:00Z", EventType: "user.session.start", Outcome: "FAILURE"},
	}}
	return r
}

func troubleshootRun(t *testing.T, r *fakeReader, args ...string) (int, string, output.Envelope) {
	t.Helper()
	withFixedClock(t)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "troubleshoot"}, args...)...)
	return code, stdout, decodeEnvelope(t, stdout)
}

func TestUserTroubleshootJSONShape(t *testing.T) {
	r := troubleshootWorld()
	code, stdout, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
	if code != exitOK || !env.OK || env.Command != "user troubleshoot" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	res := env.Result.(map[string]any)
	if len(res) != 12 || res["user_id"] != changesUserID || res["status"] != "LOCKED_OUT" || res["last_login"] != "2026-04-30T10:00:00Z" ||
		res["password_changed"] != "2026-04-01T10:00:00Z" || res["truncated"] != false || res["since"] != "2026-05-01T11:00:00.123Z" || res["evidence"] == "" {
		t.Errorf("result = %v", res)
	}
	f := res["factors"].(map[string]any)
	if f["observed"] != 3.0 || f["active"] != 2.0 || f["truncated"] != false || len(f["counts"].([]any)) != 2 {
		t.Errorf("factors = %v", f)
	}
	c0 := f["counts"].([]any)[0].(map[string]any)
	if c0["type"] != "push" || c0["status"] != "ACTIVE" || c0["count"] != 2.0 {
		t.Errorf("counts = %v", f["counts"])
	}
	s := res["sign_ins"].(map[string]any)
	l := s["latest"].(map[string]any)
	if s["failures"] != 2.0 || s["denials"] != 1.0 || s["truncated"] != false || l["time"] != "2026-05-02T10:00:00Z" || l["reason"] != "INVALID_CREDENTIALS" || l["hint"] != "h" || len(l) != 5 {
		t.Errorf("sign_ins = %v", s)
	}
	if len(res["next_checks"].([]any)) < 3 {
		t.Errorf("next_checks = %v", res["next_checks"])
	}
	for _, bad := range []string{"fSECRET", "Alice's phone", "IOS", "event-private", "192.0.2.13"} {
		if strings.Contains(stdout, bad) {
			t.Errorf("leaked %q", bad)
		}
	}
}

func TestUserTroubleshootQueries(t *testing.T) {
	r := troubleshootWorld()
	code, _, _ := troubleshootRun(t, r, changesUserID, "--since", "7d", "--limit", "9", "-o", "json")
	q := r.logQuery
	if code != exitOK || q == nil || r.changesQuery != nil {
		t.Fatalf("code=%d q=%v", code, q)
	}
	if q.Actor != changesUserID || q.ActorLogin != "alice@example.com" || q.Outcome != okta.OutcomeAll || q.Details || q.Limit != 9 || q.Until.Sub(q.Since) != 7*24*time.Hour {
		t.Errorf("query = %+v", q)
	}
	r = troubleshootWorld()
	troubleshootRun(t, r, "alice@example.com", "-o", "json")
	if r.logQuery.Limit != 10 {
		t.Errorf("default limit = %d", r.logQuery.Limit)
	}
}

func TestUserTroubleshootNoObservedIssues(t *testing.T) {
	r := troubleshootWorld()
	u := r.users[changesUserID]
	u.Status = "ACTIVE"
	r.users["alice@example.com"], r.users[changesUserID] = u, u
	r.logs = okta.SessionFailures{}
	code, _, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
	res := env.Result.(map[string]any)
	checks := res["next_checks"].([]any)
	if code != exitOK || len(checks) != 1 || res["sign_ins"].(map[string]any)["latest"] != nil {
		t.Fatalf("code=%d res=%v", code, res)
	}
	if got := checks[0].(string); !strings.Contains(got, "`okt access check <user> <app>`") || strings.Contains(got, "alice") || strings.Contains(got, changesUserID) {
		t.Errorf("check = %q", got)
	}
}

func TestUserTroubleshootNextCheckCommands(t *testing.T) {
	const logs, factors, access = "okt logs failures --user <user> --details", "okt user factors <user>", "okt access check <user> <app>"
	cases := []struct {
		name               string
		mod                func(*fakeReader)
		logs, factors, acc int
	}{
		{"failures and denials, active factors", func(r *fakeReader) {}, 1, 0, 0},
		{"no factors with failures", func(r *fakeReader) { r.factorDet = nil }, 1, 1, 0},
		{"denial only", func(r *fakeReader) {
			r.logs = okta.SessionFailures{Events: []okta.SessionFailureEvent{{Published: "2026-05-02T09:00:00Z", EventType: "policy.evaluate_sign_on", Outcome: "DENY"}}}
		}, 1, 0, 0},
		{"no factors, no events", func(r *fakeReader) { r.factorDet = nil; r.logs = okta.SessionFailures{} }, 0, 1, 0},
		{"locked out, active factors, no events", func(r *fakeReader) { r.logs = okta.SessionFailures{} }, 0, 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := troubleshootWorld()
			c.mod(r)
			code, _, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
			if code != exitOK {
				t.Fatalf("code=%d", code)
			}
			checks := fmt.Sprint(env.Result.(map[string]any)["next_checks"])
			if !strings.Contains(checks, "lockout events") {
				t.Errorf("missing lockout guidance: %s", checks)
			}
			if got := strings.Count(checks, logs); got != c.logs {
				t.Errorf("logs command count = %d, checks=%v", got, checks)
			}
			if got := strings.Count(checks, factors); got != c.factors {
				t.Errorf("factors command count = %d, checks=%v", got, checks)
			}
			if got := strings.Count(checks, access); got != c.acc {
				t.Errorf("access command count = %d, checks=%v", got, checks)
			}
			if strings.Contains(checks, "alice") || strings.Contains(checks, changesUserID) {
				t.Errorf("tenant data interpolated: %s", checks)
			}
		})
	}
}

func TestUserTroubleshootTextNextChecks(t *testing.T) {
	r := troubleshootWorld()
	r.logs = okta.SessionFailures{}
	u := r.users[changesUserID]
	u.Status = "ACTIVE"
	r.users["alice@example.com"], r.users[changesUserID] = u, u
	withFixedClock(t)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "user", "troubleshoot", "alice@example.com")
	if code != exitOK || !strings.Contains(stdout, "NEXT CHECKS") || !strings.Contains(stdout, "okt access check <user> <app>") {
		t.Errorf("code=%d out=%s", code, stdout)
	}
}

func TestUserTroubleshootNoActiveFactorsNoFindingExit(t *testing.T) {
	r := troubleshootWorld()
	r.factorDet = nil
	code, out, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
	if code != exitOK || !env.OK || !strings.Contains(out, "No ACTIVE factors") || !strings.Contains(out, "does not show that MFA is absent") {
		t.Errorf("code=%d out=%s", code, out)
	}
	if strings.Contains(out, `"counts":null`) || !strings.Contains(compact(out), `"counts":[]`) {
		t.Errorf("counts must be []: %s", out)
	}
}

func TestUserTroubleshootTruncation(t *testing.T) {
	r := troubleshootWorld()
	r.logs.Truncated = true
	_, _, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
	res := env.Result.(map[string]any)
	if res["truncated"] != true || res["sign_ins"].(map[string]any)["truncated"] != true || res["factors"].(map[string]any)["truncated"] != false {
		t.Errorf("result = %v", res)
	}
	r = troubleshootWorld()
	fd := r.factorDet[changesUserID]
	fd.Truncated = true
	r.factorDet[changesUserID] = fd
	_, _, env = troubleshootRun(t, r, "alice@example.com", "-o", "json")
	res = env.Result.(map[string]any)
	if strings.Contains(fmt.Sprint(res["next_checks"]), "--limit") {
		t.Error("event limit cannot fix factor truncation")
	}
	if res["truncated"] != true || res["factors"].(map[string]any)["truncated"] != true || res["sign_ins"].(map[string]any)["truncated"] != false {
		t.Errorf("result = %v", res)
	}
}

func TestUserTroubleshootErrorsGiveNoPartialReport(t *testing.T) {
	for name, mod := range map[string]func(*fakeReader){
		"factors":  func(r *fakeReader) { r.factorDetErr = fmt.Errorf("x: %w", okta.ErrForbidden) },
		"failures": func(r *fakeReader) { r.logsErr = fmt.Errorf("x: %w", okta.ErrLogPageBudget) },
		"timeout":  func(r *fakeReader) { r.logsErr = fmt.Errorf("x: %w", context.DeadlineExceeded) },
	} {
		r := troubleshootWorld()
		mod(r)
		code, stdout, env := troubleshootRun(t, r, "alice@example.com", "-o", "json")
		if code != exitError || env.OK || env.Error == nil || env.Result != nil || strings.Contains(stdout, "LOCKED_OUT") || strings.Contains(stdout, "INVALID_CREDENTIALS") {
			t.Errorf("%s: code=%d env=%+v", name, code, env)
		}
	}
}

func TestUserTroubleshootIdentityValidation(t *testing.T) {
	r := troubleshootWorld()
	code, _, env := troubleshootRun(t, r, "nobody@example.com", "-o", "json")
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound || r.logQuery != nil {
		t.Errorf("unknown: code=%d env=%+v", code, env)
	}
	r = troubleshootWorld()
	code, _, env = troubleshootRun(t, r, "weird", "-o", "json")
	if code != exitError || env.OK || r.logQuery != nil {
		t.Errorf("bad returned ID: code=%d env=%+v", code, env)
	}
	// A direct ID lookup that returns a different user must be rejected.
	other := "00u9zzzzzzzzzzzzzzzz"
	r = troubleshootWorld()
	r.users[other] = r.users[changesUserID]
	code, _, env = troubleshootRun(t, r, other, "-o", "json")
	if code != exitError || env.OK || r.logQuery != nil {
		t.Errorf("mismatch: code=%d env=%+v", code, env)
	}
}

func TestUserTroubleshootUsageErrorsNeedNoOkta(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a", "b"}, {"a", "--since", "8d"}, {"a", "--since", "0s"}, {"a", "--limit", "0"}, {"a", "--limit", "101"}, {"a", "--bogus"}, {" "},
	} {
		r := troubleshootWorld()
		code, _, env := troubleshootRun(t, r, append(args, "-o", "json")...)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.logQuery != nil {
			t.Errorf("%v: code=%d env=%+v", args, code, env)
		}
	}
}

func TestUserTroubleshootText(t *testing.T) {
	withFixedClock(t)
	r := troubleshootWorld()
	r.logs.Truncated = true
	code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "troubleshoot", "alice@example.com")
	if code != exitOK {
		t.Fatalf("code=%d out=%q", code, out)
	}
	for _, want := range []string{"USER", "alice@example.com (" + changesUserID + ")", "LOCKED_OUT", "LAST LOGIN", "PASSWORD CHANGED", "WINDOW (UTC)",
		"OBSERVATION       VALUE", "COVERAGE", "FACTORS", "TYPE", "COUNT", "Failed sign-ins", "Sign-on denials", "LATEST FAILURE OR DENIAL", "INVALID_CREDENTIALS",
		"truncated: lower bound, the System Log sample", "complete for the Factors API result", "PARTIAL", "lower bounds", "NEXT CHECKS", "EVIDENCE", "Limited evidence"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "fSECRET") || strings.Contains(out, "Alice's phone") {
		t.Errorf("leaked factor data:\n%s", out)
	}
}

func TestBuildTroubleshootIgnoresUnexpectedEvents(t *testing.T) {
	res := buildTroubleshoot(okta.User{ID: changesUserID, Status: "ACTIVE"}, okta.FactorDetails{Factors: []okta.FactorDetail{{Type: "", Status: ""}}},
		okta.SessionFailures{Events: []okta.SessionFailureEvent{{Published: "2026-05-02T10:00:00Z", EventType: "other", Outcome: "FAILURE"}}})
	if res.SignIns.Failures != 0 || res.SignIns.Latest != nil || res.Factors.Counts[0].Type != "unknown" || res.Factors.Active != 0 {
		t.Errorf("res = %+v", res)
	}
}

func TestUserTroubleshootTextPlainAndStyled(t *testing.T) {
	const esc = "\x1b["
	withFixedClock(t)
	run := func(d deps) string {
		_, out, _ := runCLI(t, d, "user", "troubleshoot", "alice@example.com")
		return out
	}
	r := troubleshootWorld()
	r.logs.Truncated = true
	plain := run(depsWith(validEnv, r))
	r2 := troubleshootWorld()
	r2.logs.Truncated = true
	styled := run(styledDeps(r2, nil))
	if stripSGR(styled) != plain {
		t.Errorf("styled minus SGR differs from plain:\n%q\n%q", stripSGR(styled), plain)
	}
	if strings.Contains(plain, "RESULT") || strings.Contains(plain, "\x1b") {
		t.Errorf("observation report must have no verdict row or SGR in plain:\n%s", plain)
	}
	for _, want := range []string{esc + "1mUSER" + esc + "0m", esc + "1mOBSERVATION" + esc + "0m", esc + "1mNEXT CHECKS" + esc + "0m", esc + "31mLOCKED_OUT" + esc + "0m"} {
		if !strings.Contains(styled, want) {
			t.Errorf("styled lacks %q:\n%q", want, styled)
		}
	}
}
