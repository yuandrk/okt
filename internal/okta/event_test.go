package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const testEventUUID = "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d"

func TestParseEventUUID(t *testing.T) {
	for in, want := range map[string]string{
		testEventUUID:                          testEventUUID,
		strings.ToUpper(testEventUUID):         testEventUUID,
		"5B8A1c2e-0d3f-4a6b-9c7d-1e2f3a4b5C6D": testEventUUID,
	} {
		if got, ok := ParseEventUUID(in); !ok || got != want {
			t.Errorf("ParseEventUUID(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{
		"", " " + testEventUUID, testEventUUID + " ", testEventUUID + "\n",
		"5b8a1c2e0d3f4a6b9c7d1e2f3a4b5c6d", "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6", "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6dd",
		"5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6g", `5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6"`, "5b8a1c2e_0d3f-4a6b-9c7d-1e2f3a4b5c6d",
		"{5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d}",
	} {
		if got, ok := ParseEventUUID(bad); ok {
			t.Errorf("ParseEventUUID(%q) accepted as %q", bad, got)
		}
	}
}

var (
	eventUntil = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	eventSince = eventUntil.Add(-MaxEventWindow)
)

// rawEvent is a synthetic event full of fields that must never be exposed.
func rawEvent(uuid string) string {
	return fmt.Sprintf(`{"uuid":%q,"eventType":"user.session.start","displayMessage":"User login to Okta",
		"published":"2026-05-01T10:00:00.123Z","severity":"WARN","legacyEventType":"core.user_auth.login_failed","version":"0",
		"actor":{"id":"00uACTOR0000000001","type":"User","alternateId":"alice@example.com","displayName":"Alice A","detailEntry":{"secret":"actor-detail-secret"}},
		"client":{"ipAddress":"203.0.113.9","device":"Computer","id":"client-id-secret","zone":"zone-secret",
			"userAgent":{"rawUserAgent":"Mozilla/5.0 \u001b[31mevil","browser":"CHROME","os":"Mac OS X"},
			"geographicalContext":{"city":"Leeds","state":"England","country":"United Kingdom","postalCode":"LS1 1AA","geolocation":{"lat":53.8,"lon":-1.5}}},
		"request":{"ipChain":[{"ip":"198.51.100.7"}]},
		"securityContext":{"asNumber":64496,"asOrg":"Example AS","isp":"Example ISP","isProxy":true,"domain":"domain-secret.example","risk":{"level":"HIGH"}},
		"authenticationContext":{"authenticationProvider":"FACTOR_PROVIDER","authenticationStep":0,"credentialType":"PASSWORD","externalSessionId":"session-secret","issuer":{"id":"issuer-secret"}},
		"debugContext":{"debugData":{"requestUri":"/api/v1/authn?token=debug-secret","authorization":"SSWS debug-secret-token","threatSuspected":"true"}},
		"transaction":{"id":"tx-123","type":"WEB","detail":{"secret":"tx-detail-secret"}},
		"outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"},
		"target":[{"id":"0oaAPP","type":"AppInstance","alternateId":"app-alt","displayName":"Slack","detailEntry":{"s":"target-detail-secret"},"changeDetails":{"to":{"k":"change-secret"}}},
			{"id":"00uT","type":"User","displayName":"Bob\u202eB"}]}`, uuid)
}

func eventServer(t *testing.T, srv *logServer, events ...string) *SDKReader {
	t.Helper()
	return newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", events...)
	}), Options{NoRetries: true})
}

func TestGetLogEventRequestAndAllowlist(t *testing.T) {
	var srv logServer
	r := eventServer(t, &srv, rawEvent(testEventUUID))
	// Upper-case input is normalized by the caller; the reader also accepts it.
	ev, err := r.GetLogEvent(context.Background(), strings.ToUpper(testEventUUID), eventSince, eventUntil, false)
	if err != nil {
		t.Fatal(err)
	}
	q := srv.reqs[0].URL.Query()
	want := map[string]string{
		"filter": `uuid eq "` + testEventUUID + `"`, "since": FormatLogTime(eventSince), "until": FormatLogTime(eventUntil),
		"limit": "2", "sortOrder": "DESCENDING",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if srv.reqs[0].Method != http.MethodGet || srv.reqs[0].URL.Path != "/api/v1/logs" || len(srv.reqs) != 1 {
		t.Errorf("requests = %v", srv.reqs)
	}
	if ev.UUID != testEventUUID || ev.Published != "2026-05-01T10:00:00.123Z" || ev.EventType != "user.session.start" ||
		ev.DisplayMessage != "User login to Okta" || ev.Severity != "WARN" ||
		ev.Outcome != (EventOutcome{Result: "FAILURE", Reason: "INVALID_CREDENTIALS"}) ||
		ev.Actor != (EventParty{ID: "00uACTOR0000000001", Type: "User", AlternateID: "alice@example.com", DisplayName: "Alice A"}) ||
		ev.TransactionID != "tx-123" || ev.Auth == nil || ev.Auth.Provider != "FACTOR_PROVIDER" || ev.Auth.Step == nil || *ev.Auth.Step != 0 {
		t.Errorf("event = %+v", ev)
	}
	if len(ev.Targets) != 2 || ev.Targets[0] != (EventParty{ID: "0oaAPP", Type: "AppInstance", AlternateID: "app-alt", DisplayName: "Slack"}) ||
		ev.Targets[1].DisplayName != "Bob?B" {
		t.Errorf("targets = %+v", ev.Targets)
	}
	if ev.Details != nil {
		t.Errorf("details without request: %+v", ev.Details)
	}
	out, _ := json.Marshal(ev)
	for _, leak := range []string{"203.0.113.9", "198.51.100.7", "Leeds", "Mozilla", "debug", "secret", "authorization", "ipChain",
		"LS1", "53.8", "Computer", "64496", "Example", "session-secret", "PASSWORD", "legacy", "core.user_auth", "HIGH", "domain"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("result leaks %q: %s", leak, out)
		}
	}
}

func TestGetLogEventDetailsGated(t *testing.T) {
	var srv logServer
	r := eventServer(t, &srv, rawEvent(testEventUUID))
	ev, err := r.GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, true)
	if err != nil {
		t.Fatal(err)
	}
	p := ev.Details
	if p == nil || p.ClientIP != "203.0.113.9" || p.City != "Leeds" || p.State != "England" || p.Country != "United Kingdom" ||
		p.UserAgent != "Mozilla/5.0 ?[31mevil" || p.Browser != "CHROME" || p.OS != "Mac OS X" || p.Device != "Computer" ||
		p.ASNumber == nil || *p.ASNumber != 64496 || p.ASOrg != "Example AS" || p.ISP != "Example ISP" || p.IsProxy == nil || !*p.IsProxy {
		t.Fatalf("details = %+v", p)
	}
	out, _ := json.Marshal(ev)
	for _, leak := range []string{"debug", "secret", "198.51.100.7", "LS1", "53.8", "client-id", "zone-secret", "domain", "HIGH", "\u001b"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("details result leaks %q: %s", leak, out)
		}
	}
}

func TestGetLogEventSanitizesAndCaps(t *testing.T) {
	var srv logServer
	long := strings.Repeat("x", 5000)
	ev0 := fmt.Sprintf(`{"uuid":%q,"eventType":"a.b","displayMessage":%q,"published":"2026-05-01T10:00:00Z",
		"actor":{"displayName":"A\u0007B"},"client":{"ipAddress":"not an ip","userAgent":{"rawUserAgent":%q}},"outcome":{"reason":%q}}`,
		testEventUUID, long, long, long)
	r := eventServer(t, &srv, ev0)
	ev, err := r.GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(ev.DisplayMessage)) != maxReasonRunes || len([]rune(ev.Outcome.Reason)) != maxReasonRunes ||
		len([]rune(ev.Details.UserAgent)) != maxUserAgentLen || ev.Actor.DisplayName != "A?B" || ev.Details.ClientIP != "" {
		t.Errorf("not sanitized/capped: %+v", ev)
	}
}

func TestGetLogEventTargetCap(t *testing.T) {
	var targets []string
	for i := 0; i < 25; i++ {
		targets = append(targets, fmt.Sprintf(`{"id":"t%d","type":"User"}`, i))
	}
	ev0 := fmt.Sprintf(`{"uuid":%q,"eventType":"a.b","published":"2026-05-01T10:00:00Z","target":[%s]}`, testEventUUID, strings.Join(targets, ","))
	var srv logServer
	ev, err := eventServer(t, &srv, ev0).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Targets) != 20 || !ev.TargetsTruncated || ev.Targets[19].ID != "t19" {
		t.Errorf("targets = %d truncated=%v", len(ev.Targets), ev.TargetsTruncated)
	}
}

func TestGetLogEventZeroIsNotFound(t *testing.T) {
	var srv logServer
	_, err := eventServer(t, &srv).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "not found within the window (very recent events may not be indexed yet; retention may be shorter)") {
		t.Errorf("err = %v", err)
	}
}

func TestGetLogEventSeveralFailsClosed(t *testing.T) {
	var srv logServer
	a := rawEvent(testEventUUID)
	b := strings.Replace(rawEvent(testEventUUID), "10:00:00.123Z", "09:00:00.123Z", 1)
	_, err := eventServer(t, &srv, a, b).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}

func TestGetLogEventRejectsWrongRows(t *testing.T) {
	for name, ev := range map[string]string{
		"other uuid":     rawEvent("11111111-1111-1111-1111-111111111111"),
		"no uuid":        `{"eventType":"a.b","published":"2026-05-01T10:00:00Z"}`,
		"no published":   fmt.Sprintf(`{"uuid":%q,"eventType":"a.b"}`, testEventUUID),
		"outside window": strings.Replace(rawEvent(testEventUUID), "2026-05-01T10:00:00.123Z", "2025-01-01T10:00:00Z", 1),
		"no type":        fmt.Sprintf(`{"uuid":%q,"published":"2026-05-01T10:00:00Z"}`, testEventUUID),
	} {
		var srv logServer
		_, err := eventServer(t, &srv, ev).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, true)
		if !errors.Is(err, ErrAPI) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestGetLogEventWindowBounds(t *testing.T) {
	var srv logServer
	r := eventServer(t, &srv, rawEvent(testEventUUID))
	ctx := context.Background()
	for name, w := range map[string][2]time.Time{
		"zero":     {{}, eventUntil},
		"reversed": {eventUntil, eventSince},
		"too long": {eventUntil.Add(-MaxEventWindow - time.Millisecond), eventUntil},
	} {
		if _, err := r.GetLogEvent(ctx, testEventUUID, w[0], w[1], false); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := r.GetLogEvent(ctx, "nope", eventSince, eventUntil, false); !errors.Is(err, ErrInvalidLogQuery) || strings.Contains(err.Error(), "nope") {
		t.Errorf("bad uuid: %v", err)
	}
	if len(srv.reqs) != 0 {
		t.Errorf("invalid queries sent %d requests", len(srv.reqs))
	}
	// Exactly the maximum is fine, and 7d logs bound does not apply.
	if _, err := r.GetLogEvent(ctx, testEventUUID, eventUntil.Add(-MaxEventWindow), eventUntil, false); err != nil {
		t.Errorf("max window: %v", err)
	}
	if MaxEventWindow != 90*24*time.Hour || MaxLogWindow != 7*24*time.Hour {
		t.Error("window constants changed")
	}
}

func TestGetLogEventErrorsDoNotEchoUUID(t *testing.T) {
	for _, status := range []int{400, 401, 403, 429, 500} {
		var srv logServer
		r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, status, `{"errorCode":"E0000001","errorSummary":"leak `+testEventUUID+`"}`)
		}), Options{NoRetries: true})
		_, err := r.GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
		if err == nil || strings.Contains(err.Error(), testEventUUID) || strings.Contains(err.Error(), "leak") {
			t.Errorf("status %d: err = %v", status, err)
		}
	}
}

func TestGetLogEventIgnoredFilterFailsClosed(t *testing.T) {
	var srv logServer
	other1 := rawEvent("11111111-1111-1111-1111-111111111111")
	other2 := strings.Replace(rawEvent("22222222-2222-2222-2222-222222222222"), "10:00:00.123Z", "09:00:00.123Z", 1)
	ev, err := eventServer(t, &srv, other1, other2).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, true)
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrNotFound) || ev.UUID != "" || ev.Actor != (EventParty{}) || ev.Details != nil {
		t.Errorf("ev=%+v err=%v", ev, err)
	}
}

func TestGetLogEventBadRequestDoesNotEchoBody(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 400, `{"errorCode":"E0000031","errorSummary":"Invalid filter secret-body-text"}`)
	}), Options{NoRetries: true})
	_, err := r.GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "secret-body-text") || strings.Contains(err.Error(), "E0000031") {
		t.Errorf("err = %v", err)
	}
}

func TestGetLogEventDefaultShowsIdentityNotNetwork(t *testing.T) {
	var srv logServer
	ev, err := eventServer(t, &srv, rawEvent(testEventUUID)).GetLogEvent(context.Background(), testEventUUID, eventSince, eventUntil, false)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(ev)
	for _, want := range []string{"alice@example.com", "Alice A", "User login to Okta", "app-alt"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("default output lacks %q: %s", want, out)
		}
	}
	for _, no := range []string{"203.0.113.9", "Leeds", "Mozilla", "Example AS", "Example ISP"} {
		if strings.Contains(string(out), no) {
			t.Errorf("default output has %q: %s", no, out)
		}
	}
}
