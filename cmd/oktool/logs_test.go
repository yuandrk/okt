package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

var fixedNow = time.Date(2026, 5, 2, 12, 0, 0, 123_456_789, time.FixedZone("X", 3600))

func withFixedClock(t *testing.T) {
	t.Helper()
	old := logsNow
	logsNow = func() time.Time { return fixedNow }
	t.Cleanup(func() { logsNow = old })
}

func failureEvent(ts, reason string) okta.SessionFailureEvent {
	return okta.SessionFailureEvent{Published: ts, EventType: "user.session.start", Outcome: "FAILURE", Reason: reason}
}

func TestLogsFailuresJSONDefaults(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{logs: okta.SessionFailures{
		Events:    []okta.SessionFailureEvent{failureEvent("2026-05-02T10:00:00Z", "INVALID_CREDENTIALS"), failureEvent("2026-05-02T09:00:00Z", "")},
		Truncated: true,
	}}
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	q := r.logQuery
	if q == nil || q.Actor != "alice@example.com" || q.Limit != 20 ||
		!q.Until.Equal(time.Date(2026, 5, 2, 11, 0, 0, 123_000_000, time.UTC)) || q.Until.Sub(q.Since) != 24*time.Hour {
		t.Fatalf("query = %+v", q)
	}
	env := decodeEnvelope(t, stdout)
	if !env.OK || env.Command != "logs failures" {
		t.Fatalf("envelope = %+v", env)
	}
	res, _ := env.Result.(map[string]any)
	if len(res) != 4 || res["since"] != "2026-05-01T11:00:00.123Z" || res["until"] != "2026-05-02T11:00:00.123Z" || res["truncated"] != true {
		t.Errorf("result = %v", res)
	}
	events, _ := res["events"].([]any)
	if len(events) != 2 {
		t.Fatalf("events = %v", res["events"])
	}
	first, _ := events[0].(map[string]any)
	if len(first) != 4 || first["reason"] != "INVALID_CREDENTIALS" || first["event_type"] != "user.session.start" || first["outcome"] != "FAILURE" || first["published"] != "2026-05-02T10:00:00Z" {
		t.Errorf("event = %v", first)
	}
	second, _ := events[1].(map[string]any)
	if _, ok := second["reason"]; ok || len(second) != 3 {
		t.Errorf("empty reason must be omitted: %v", second)
	}
	if strings.Contains(stdout, fakeToken) {
		t.Error("leaked token")
	}
}

func TestLogsFailuresEmptyIsArrayAndExitZero(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "00u1abcd2EFGH3ij4k5L", "--since", "90m", "--limit", "100", "-o", "json")
	if code != exitOK {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(stdout, `"events": []`) || !strings.Contains(stdout, `"truncated": false`) {
		t.Errorf("stdout:\n%s", stdout)
	}
	if r.logQuery.Limit != 100 || r.logQuery.Until.Sub(r.logQuery.Since) != 90*time.Minute {
		t.Errorf("query = %+v", r.logQuery)
	}
}

func TestLogsFailuresText(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{failureEvent("2026-05-02T10:00:00Z", "LOCKED_OUT")}, Truncated: true}}
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"2026-05-02T10:00:00Z", "FAILURE", "LOCKED_OUT", "More matching events exist"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in:\n%s", want, stdout)
		}
	}
	_, stdout, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "logs", "failures", "--user", "alice@example.com")
	if !strings.Contains(stdout, "None recorded") || !strings.Contains(stdout, "user.session.start FAILURE") || !strings.Contains(stdout, "policy.evaluate_sign_on DENY") {
		t.Errorf("empty text:\n%s", stdout)
	}
}

func denyEvent(ts string) okta.SessionFailureEvent {
	return okta.SessionFailureEvent{Published: ts, EventType: "policy.evaluate_sign_on", Outcome: "DENY", Reason: "Sign-on policy evaluation resulted in DENY"}
}

func TestLogsFailuresOutcomeFlag(t *testing.T) {
	withFixedClock(t)
	// Default is "all" and keeps the old output shape.
	r := &fakeReader{}
	if code, _, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "a", "-o", "json"); code != exitOK || r.logQuery.Outcome != okta.OutcomeAll {
		t.Errorf("default: code=%d q=%+v", code, r.logQuery)
	}
	for _, v := range []string{"all", "failure", "deny"} {
		r := &fakeReader{}
		if code, _, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "a", "--outcome", v, "-o", "json"); code != exitOK || r.logQuery.Outcome != v {
			t.Errorf("%s: code=%d q=%+v", v, code, r.logQuery)
		}
	}
	// Anything else is a usage error that never reaches Okta nor echoes input.
	r = &fakeReader{}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "a", "--outcome", "ALLOW-secret", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.logQuery != nil || strings.Contains(stdout, "secret") {
		t.Errorf("code=%d env=%+v q=%v", code, env, r.logQuery)
	}
}

func TestLogsFailuresMixedEventsJSONAndText(t *testing.T) {
	withFixedClock(t)
	d := denyEvent("2026-05-02T10:00:00Z")
	d.Details = &okta.EventDetails{Policies: []okta.PolicyDetails{{Type: "PolicyEntity", Name: "Corp policy"}, {Type: "PolicyRule", Name: "Block unknown networks"}}}
	r := &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{d, failureEvent("2026-05-02T09:00:00Z", "INVALID_CREDENTIALS")}}}
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "--details", "-o", "json")
	for _, want := range []string{`"event_type": "policy.evaluate_sign_on"`, `"outcome": "DENY"`, `"event_type": "user.session.start"`, `"outcome": "FAILURE"`, `"policies"`, `"name": "Corp policy"`, `"type": "PolicyRule"`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("json lacks %s:\n%s", want, stdout)
		}
	}
	_, stdout, _ = runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "--details")
	for _, want := range []string{
		"policy.evaluate_sign_on  DENY",
		"user.session.start  FAILURE",
		"    policy=\"Corp policy\" policy=\"Block unknown networks\"\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q:\n%s", want, stdout)
		}
	}
}

func TestDescribeListsOutcomeFlag(t *testing.T) {
	_, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	for _, want := range []string{`"name": "outcome"`, `"default": "all"`, "policy.evaluate_sign_on", "application.policy.sign_on.deny_access", "app.generic.unauth_app_access_attempt"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
	if strings.Contains(stdout, "one exact actor") {
		t.Error("describe still says \"one exact actor\"")
	}
}

func TestLogsFailuresUsageErrors(t *testing.T) {
	withFixedClock(t)
	secret := "secret-value"
	cases := map[string][]string{
		"no user":              {"logs", "failures"},
		"empty user":           {"logs", "failures", "--user", ""},
		"blank user":           {"logs", "failures", "--user", "   "},
		"control char user":    {"logs", "failures", "--user", "a\x1b[31m" + secret},
		"newline user":         {"logs", "failures", "--user", "a\n" + secret},
		"long user":            {"logs", "failures", "--user", strings.Repeat("x", 300) + secret},
		"bad since":            {"logs", "failures", "--user", "a", "--since", "7d" + secret},
		"zero since":           {"logs", "failures", "--user", "a", "--since", "0s"},
		"negative since":       {"logs", "failures", "--user", "a", "--since", "-1h"},
		"too long since":       {"logs", "failures", "--user", "a", "--since", "168h1s"},
		"too many days":        {"logs", "failures", "--user", "a", "--since", "8d"},
		"zero days":            {"logs", "failures", "--user", "a", "--since", "0d"},
		"bare d":               {"logs", "failures", "--user", "a", "--since", "d"},
		"negative days":        {"logs", "failures", "--user", "a", "--since", "-1d"},
		"huge days":            {"logs", "failures", "--user", "a", "--since", "99999999999999999999d"},
		"mixed days":           {"logs", "failures", "--user", "a", "--since", "1d12h"},
		"sub-millisecond":      {"logs", "failures", "--user", "a", "--since", "1us"},
		"zero limit":           {"logs", "failures", "--user", "a", "--limit", "0"},
		"big limit":            {"logs", "failures", "--user", "a", "--limit", "101"},
		"non-numeric limit":    {"logs", "failures", "--user", "a", "--limit", "x" + secret},
		"unknown flag value":   {"logs", "failures", "--user", "a", "--" + secret, "1"},
		"positional arg":       {"logs", "failures", secret},
		"unknown flag":         {"logs", "failures", "--user", "a", "--filter", "x"},
		"bare logs positional": {"logs", secret},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			r := &fakeReader{}
			code, stdout, stderr := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
			if code != exitError || stderr != "" {
				t.Fatalf("code=%d stderr=%q", code, stderr)
			}
			env := decodeEnvelope(t, stdout)
			if env.OK || env.Error == nil || env.Error.Code != codeUsage {
				t.Errorf("envelope = %+v", env)
			}
			if r.logQuery != nil {
				t.Errorf("Okta was queried: %+v", r.logQuery)
			}
			if strings.Contains(stdout, secret) || strings.Contains(stdout, "\x1b") {
				t.Errorf("error echoes input:\n%s", stdout)
			}
		})
	}
}

func TestBareLogsFetchesNothing(t *testing.T) {
	r := &fakeReader{}
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, r), "logs")
	if code != exitOK || r.logQuery != nil || !strings.Contains(stdout, "failures") {
		t.Errorf("code=%d query=%v stdout=%s", code, r.logQuery, stdout)
	}
}

func TestLogsFailuresMissingConfigNeedsNoOkta(t *testing.T) {
	withFixedClock(t)
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "logs", "failures", "--user", "a", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeMissingConfig {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestLogsFailuresErrorsAreStableAndEmpty(t *testing.T) {
	withFixedClock(t)
	for _, tt := range []struct {
		err  error
		want string
	}{
		{okta.ErrUnauthorized, codeUnauthorized},
		{okta.ErrForbidden, codeForbidden},
		{okta.ErrRateLimited, codeRateLimited},
		{okta.ErrNotFound, codeNotFound},
		{okta.ErrAPI, codeOktaAPI},
		{okta.ErrLogPageBudget, codeLogPageLimit},
		{context.DeadlineExceeded, codeCancelled},
	} {
		r := &fakeReader{
			logs:    okta.SessionFailures{Events: []okta.SessionFailureEvent{failureEvent("2026-05-02T10:00:00Z", "")}},
			logsErr: fmt.Errorf("list session start failures: %w", tt.err),
		}
		code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "a", "-o", "json")
		if code != exitError || stderr != "" {
			t.Fatalf("%v: code=%d stderr=%q", tt.err, code, stderr)
		}
		env := decodeEnvelope(t, stdout)
		if env.OK || env.Error == nil || env.Error.Code != tt.want || env.Result != nil {
			t.Errorf("%v: envelope = %+v", tt.err, env)
		}
		if strings.Contains(stdout, "events") || strings.Contains(stdout, "2026-05-02T10") {
			t.Errorf("%v: partial results in error:\n%s", tt.err, stdout)
		}
	}
}

func TestDescribeListsLogsFailures(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatal(code)
	}
	for _, want := range []string{`"command": "logs failures"`, `"name": "user"`, `"name": "since"`, `"default": "24h"`, "max 168h", `"name": "limit"`, `"default": "20"`, "user.session.start"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
}

func TestLogPageLimitAndForbiddenHints(t *testing.T) {
	if h := hintFor(codeLogPageLimit); !strings.Contains(h, "--since") {
		t.Errorf("LOG_PAGE_LIMIT hint = %q", h)
	}
	if h := hintFor(codeForbidden); !strings.Contains(h, "System Log") || !strings.Contains(h, "SSWS") || !strings.Contains(h, "okta.*.read") || strings.Contains(h, "does not use OAuth") {
		t.Errorf("FORBIDDEN hint = %q", h)
	}
}

func detailedEvent() okta.SessionFailureEvent {
	e := failureEvent("2026-05-02T10:00:00Z", "INVALID_CREDENTIALS")
	e.Details = &okta.EventDetails{
		TransactionID: "tx-1", TransactionType: "WEB",
		Authenticators: []string{"Okta Verify", "Password"},
		App:            &okta.AppDetails{Name: "Okta Dashboard", ID: "0oaAPP"},
		Client:         &okta.ClientDetails{Browser: "SAFARI", OS: "Mac OS X", IP: "203.0.113.9", City: "Leeds", Country: "United Kingdom"},
	}
	return e
}

func TestLogsFailuresDetailsFlag(t *testing.T) {
	withFixedClock(t)
	// Without the flag the reader is asked for no details and none are printed.
	r := &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{failureEvent("2026-05-02T10:00:00Z", "X")}}}
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "-o", "json")
	if r.logQuery.Details || strings.Contains(stdout, "details") {
		t.Errorf("default must not carry details: %v %s", r.logQuery, stdout)
	}
	// With the flag the query asks for details and JSON carries them.
	r = &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{detailedEvent(), withEmptyDetails()}}}
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "--details", "-o", "json")
	if code != exitOK || stderr != "" || !r.logQuery.Details {
		t.Fatalf("code=%d stderr=%q q=%+v", code, stderr, r.logQuery)
	}
	for _, want := range []string{`"details"`, `"transaction_id": "tx-1"`, `"authenticators"`, `"Okta Dashboard"`, `"ip": "203.0.113.9"`, `"details": {}`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("json lacks %s:\n%s", want, stdout)
		}
	}
	// Text.
	_, stdout, _ = runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "alice@example.com", "--details")
	for _, want := range []string{
		"    authenticator=\"Okta Verify|Password\" app=\"Okta Dashboard\" client=\"SAFARI/Mac OS X\" ip=203.0.113.9 location=\"Leeds, United Kingdom\" tx=tx-1 tx_type=WEB\n",
		"    details: none\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q:\n%s", want, stdout)
		}
	}
}

func withEmptyDetails() okta.SessionFailureEvent {
	e := failureEvent("2026-05-02T09:00:00Z", "")
	e.Details = &okta.EventDetails{}
	return e
}

func TestDescribeListsDetailsFlag(t *testing.T) {
	_, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	for _, want := range []string{`"name": "details"`, "personal data"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
}

func TestDetailsLineCannotFakeFields(t *testing.T) {
	line := detailsLine(&okta.EventDetails{
		Authenticators: []string{"Password ip=10.0.0.1"},
		Client:         &okta.ClientDetails{City: "X tx=fake", IP: "203.0.113.9"},
		TransactionID:  "tx-1",
	})
	// Outside quoted values, each key must appear exactly once.
	bare := regexp.MustCompile(`"(?:[^"\\]|\\.)*"`).ReplaceAllString(line, `""`)
	if strings.Count(bare, " ip=") != 1 || strings.Count(bare, " tx=") != 1 {
		t.Errorf("tenant text forged a field: %s", line)
	}
	if !strings.Contains(line, `authenticator="Password ip=10.0.0.1"`) {
		t.Errorf("value not quoted: %s", line)
	}
}

func TestSinceAcceptsWholeDays(t *testing.T) {
	now := time.Date(2026, 1, 8, 12, 0, 0, 0, time.UTC)
	for since, want := range map[string]time.Duration{"1d": 24 * time.Hour, "7d": 168 * time.Hour, "007d": 168 * time.Hour, "168h": 168 * time.Hour, "90m": 90 * time.Minute} {
		q, err := buildSessionFailuresQuery("a", since, 20, now)
		if err != nil {
			t.Fatalf("%s: %v", since, err)
		}
		if got := q.Until.Sub(q.Since); got != want {
			t.Errorf("%s: window %v, want %v", since, got, want)
		}
	}
}

const testAppIDArg = "0oa1abcd2EFGH3ij4k5L"

func TestLogsFailuresAppQueries(t *testing.T) {
	withFixedClock(t)
	for name, tc := range map[string]struct {
		args    []string
		actor   string
		outcome string
	}{
		"app only":     {[]string{"--app", testAppIDArg}, "", okta.OutcomeAll},
		"app and user": {[]string{"--app", testAppIDArg, "--user", "alice@example.com"}, "alice@example.com", okta.OutcomeAll},
		"app deny":     {[]string{"--app", testAppIDArg, "--outcome", "deny"}, "", okta.OutcomeDeny},
	} {
		r := &fakeReader{}
		code, _, stderr := runCLI(t, depsWith(validEnv, r), append([]string{"logs", "failures"}, append(tc.args, "-o", "json")...)...)
		if code != exitOK || stderr != "" || r.logQuery == nil || r.logQuery.AppID != testAppIDArg || r.logQuery.Actor != tc.actor || r.logQuery.Outcome != tc.outcome {
			t.Errorf("%s: code=%d stderr=%q query=%+v", name, code, stderr, r.logQuery)
		}
	}
}

func TestLogsFailuresAppUsageErrors(t *testing.T) {
	withFixedClock(t)
	for name, args := range map[string][]string{
		"neither":         {"logs", "failures"},
		"label":           {"logs", "failures", "--app", "Payroll App"},
		"label with user": {"logs", "failures", "--app", "payroll", "--user", "a"},
		"short id":        {"logs", "failures", "--app", "0oa123"},
		"failure outcome": {"logs", "failures", "--app", testAppIDArg, "--outcome", "failure"},
		"bad user":        {"logs", "failures", "--app", testAppIDArg, "--user", "a\nb"},
	} {
		r := &fakeReader{}
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.logQuery != nil {
			t.Errorf("%s: code=%d env=%+v query=%v", name, code, env, r.logQuery)
		}
	}
	_, stdout, _ := runCLI(t, depsWith(validEnv, &fakeReader{}), "logs", "failures", "--app", "Payroll", "-o", "json")
	if !strings.Contains(stdout, "okt app get \\u003clabel") {
		t.Errorf("no hint: %s", stdout)
	}
}

func TestLogsFailuresAppOutput(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{{
		Published: "2026-05-02T10:00:00Z", EventType: "app.generic.unauth_app_access_attempt",
		Hint: "not assigned to the app (or the assignment is not effective)",
		App:  &okta.AppDetails{ID: testAppIDArg, Name: "Payroll"},
	}}}}
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--app", testAppIDArg, "-o", "json")
	env := decodeEnvelope(t, stdout)
	res, _ := env.Result.(map[string]any)
	ev, _ := res["events"].([]any)[0].(map[string]any)
	app, _ := ev["app"].(map[string]any)
	if res["app_id"] != testAppIDArg || app["id"] != testAppIDArg || app["name"] != "Payroll" || ev["hint"] == nil {
		t.Errorf("result = %v", res)
	}
	_, stdout, _ = runCLI(t, depsWith(validEnv, r), "logs", "failures", "--app", testAppIDArg)
	if !strings.Contains(stdout, "SSO denials for app "+testAppIDArg) || !strings.Contains(stdout, "not assigned to the app") {
		t.Errorf("text:\n%s", stdout)
	}
	// Without --app the result has no app_id.
	_, stdout, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "logs", "failures", "--user", "a", "-o", "json")
	if strings.Contains(stdout, "app_id") {
		t.Errorf("app_id leaked without --app: %s", stdout)
	}
}
