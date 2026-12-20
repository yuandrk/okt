package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

const eventTestUUID = "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d"

func eventWorld() *fakeReader {
	step := int32(1)
	proxy := true
	asn := int32(64496)
	return &fakeReader{event: okta.LogEventDetail{
		UUID: eventTestUUID, Published: "2026-05-01T10:00:00.123Z", EventType: "user.session.start",
		DisplayMessage: "User login to Okta", Severity: "WARN",
		Outcome: okta.EventOutcome{Result: "FAILURE", Reason: "INVALID_CREDENTIALS"},
		Actor:   okta.EventParty{ID: "00uA", Type: "User", AlternateID: "alice@example.com", DisplayName: "Alice A"},
		Targets: []okta.EventParty{{ID: "0oaX", Type: "AppInstance", DisplayName: "Slack"}}, TransactionID: "tx-1",
		Auth: &okta.EventAuth{Provider: "FACTOR_PROVIDER", Step: &step},
		Details: &okta.EventPersonal{ClientIP: "203.0.113.9", City: "Leeds", Country: "United Kingdom", UserAgent: "Mozilla/5.0",
			Browser: "CHROME", OS: "Mac OS X", Device: "Computer", ASNumber: &asn, ASOrg: "Example AS", ISP: "Example ISP", IsProxy: &proxy},
	}}
}

func TestEventJSONNormalizesUUIDAndWindow(t *testing.T) {
	withFixedClock(t)
	r := eventWorld()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "event", strings.ToUpper(eventTestUUID), "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q out=%s", code, stderr, stdout)
	}
	c := r.eventCall
	if c == nil || c.uuid != eventTestUUID || c.details || c.until.Sub(c.since) != okta.MaxEventWindow ||
		!c.until.Equal(time.Date(2026, 5, 2, 11, 0, 0, 123_000_000, time.UTC)) {
		t.Fatalf("call = %+v", c)
	}
	env := decodeEnvelope(t, stdout)
	if !env.OK || env.Command != "event" {
		t.Fatalf("envelope = %+v", env)
	}
	res, _ := env.Result.(map[string]any)
	ev, _ := res["event"].(map[string]any)
	if len(res) != 3 || res["since"] != "2026-02-01T11:00:00.123Z" || ev["uuid"] != eventTestUUID || ev["event_type"] != "user.session.start" {
		t.Errorf("result = %v", res)
	}
}

func TestEventFlagsPassThrough(t *testing.T) {
	withFixedClock(t)
	r := eventWorld()
	code, _, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID, "--since", "30d", "--details", "-o", "json")
	if code != exitOK || r.eventCall == nil || !r.eventCall.details || r.eventCall.until.Sub(r.eventCall.since) != 30*24*time.Hour {
		t.Errorf("code=%d call=%+v", code, r.eventCall)
	}
	// 90d is accepted here although logs commands stop at 7d.
	r = eventWorld()
	if code, _, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID, "--since", "90d", "-o", "json"); code != exitOK {
		t.Errorf("90d: code=%d", code)
	}
}

func TestEventUsageErrorsNeedNoOktaAndDoNotEcho(t *testing.T) {
	withFixedClock(t)
	for _, args := range [][]string{
		{"event"},
		{"event", "secret-not-a-uuid"},
		{"event", eventTestUUID + "x"},
		{"event", eventTestUUID, "extra"},
		{"event", eventTestUUID, "--since", "91d"},
		{"event", eventTestUUID, "--since", "2161h"},
		{"event", eventTestUUID, "--since", "0d"},
		{"event", eventTestUUID, "--since", "bogus-secret"},
		{"event", eventTestUUID, "--bogus"},
	} {
		r := eventWorld()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.eventCall != nil || strings.Contains(stdout, "secret") {
			t.Errorf("%v: code=%d env=%+v call=%v", args, code, env, r.eventCall)
		}
	}
}

func TestEventErrorsAreStableAndEmpty(t *testing.T) {
	withFixedClock(t)
	for _, tt := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("get log event: %w within the window (very recent events may not be indexed yet; retention may be shorter)", okta.ErrNotFound), codeNotFound},
		{okta.ErrUnauthorized, codeUnauthorized},
		{okta.ErrForbidden, codeForbidden},
		{okta.ErrRateLimited, codeRateLimited},
		{okta.ErrAPI, codeOktaAPI},
		{okta.ErrLogPageBudget, codeLogPageLimit},
	} {
		r := eventWorld()
		r.eventErr = tt.err
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID, "-o", "json")
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.OK || env.Error == nil || env.Error.Code != tt.want || env.Result != nil || strings.Contains(stdout, "Alice") {
			t.Errorf("%v: code=%d env=%+v", tt.err, code, env)
		}
	}
	r := eventWorld()
	r.eventErr = fmt.Errorf("get log event: %w within the window (very recent events may not be indexed yet; retention may be shorter)", okta.ErrNotFound)
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID, "-o", "json")
	if !strings.Contains(stdout, "retention may be shorter") {
		t.Errorf("not-found message: %s", stdout)
	}
}

func TestEventText(t *testing.T) {
	withFixedClock(t)
	r := eventWorld()
	r.event.Details = nil
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID)
	if code != exitOK {
		t.Fatalf("code=%d", code)
	}
	for _, want := range []string{eventTestUUID, "user.session.start", "User login to Okta", "FAILURE (INVALID_CREDENTIALS)",
		"Alice A <alice@example.com> [User 00uA]", "Slack [AppInstance 0oaX]", "tx-1", "FACTOR_PROVIDER (step 1)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q:\n%s", want, stdout)
		}
	}
	for _, no := range []string{"203.0.113.9", "Leeds", "personal data"} {
		if strings.Contains(stdout, no) {
			t.Errorf("text without --details shows %q:\n%s", no, stdout)
		}
	}
	_, stdout, _ = runCLI(t, depsWith(validEnv, eventWorld()), "event", eventTestUUID, "--details")
	for _, want := range []string{"Details (personal data)", "203.0.113.9", "Leeds, United Kingdom", "Mozilla/5.0", "CHROME/Mac OS X", "Computer", "64496", "Example AS", "Example ISP", "Proxy:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("details text lacks %q:\n%s", want, stdout)
		}
	}
}

func TestEventDescribeAdditive(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	found := false
	for _, c := range d.Commands {
		if c.Command == "event" {
			found = true
			names := ""
			for _, f := range c.Flags {
				names += f.Name + ","
			}
			if !c.ReadOnly || strings.Join(c.RequiredScopes, ",") != "okta.logs.read" || names != "details,since," || !strings.Contains(c.Summary, "System Log event") {
				t.Errorf("event spec = %+v flags=%s", c, names)
			}
		}
	}
	if !found {
		t.Error("describe lacks event")
	}
}

func TestEventNotFoundHintIsEventSpecific(t *testing.T) {
	withFixedClock(t)
	r := eventWorld()
	r.eventErr = fmt.Errorf("get log event: %w within the window (very recent events may not be indexed yet; retention may be shorter)", okta.ErrNotFound)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "event", eventTestUUID, "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	h := env.Error.Hint
	if strings.Contains(h, "logins are exact") || !strings.Contains(h, "No System Log event with this UUID") || !strings.Contains(h, "retention may be shorter") {
		t.Errorf("hint = %q", h)
	}
	if !strings.Contains(env.Error.Message, "very recent events may not be indexed yet") {
		t.Errorf("message = %q", env.Error.Message)
	}
	// Other commands keep the generic hint.
	r2 := changesWorld()
	_, stdout, _ = runCLI(t, depsWith(validEnv, r2), "logs", "changes", "--user", "nobody@example.com", "-o", "json")
	if h := decodeEnvelope(t, stdout).Error.Hint; !strings.Contains(h, "logins are exact") {
		t.Errorf("generic hint changed: %q", h)
	}
}

func TestEventForbiddenHintListsEvent(t *testing.T) {
	if !strings.Contains(hintFor(codeForbidden), "logs changes and event") {
		t.Error("FORBIDDEN hint does not list event")
	}
}

func TestEventDefaultOutputPinsIdentityNotNetwork(t *testing.T) {
	withFixedClock(t)
	r := eventWorld()
	r.event.Details = nil
	for _, args := range [][]string{{"event", eventTestUUID, "-o", "json"}, {"event", eventTestUUID}} {
		_, stdout, _ := runCLI(t, depsWith(validEnv, r), args...)
		if !strings.Contains(stdout, "alice@example.com") || !strings.Contains(stdout, "User login to Okta") || strings.Contains(stdout, "203.0.113.9") {
			t.Errorf("%v:\n%s", args, stdout)
		}
	}
}
