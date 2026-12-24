package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func testDeviceAccessQuery(outcome string) DeviceAccessQuery {
	return DeviceAccessQuery{UserID: testUserID, Outcome: outcome, Since: logSince, Until: logUntil, Limit: 20}
}

// deviceEventJSON is a synthetic event with fields that must not be exposed.
func deviceEventJSON(n int, eventType, actorID, result, factor, targets string) string {
	return fmt.Sprintf(`{"uuid":"dev-uuid-%[1]d","eventType":%[2]q,"displayMessage":"secret-display",
		"published":"2026-05-02T10:%02[1]d:00.123Z",
		"actor":{"id":%[3]q,"alternateId":"secret@example.com","type":"User"},
		"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"secret-ua"}},
		"debugContext":{"debugData":{"factor":%[5]q,"requestUri":"/secret-uri"}},
		"outcome":{"result":%[4]q,"reason":"why"},"target":[%[6]s]}`,
		n, eventType, actorID, result, factor, targets)
}

const (
	macTarget  = `{"id":"guoMAC","type":"UDDevice","displayName":"Alice MacBook"}`
	dmfaTarget = `{"id":"0oaDMFA","type":"AppInstance","displayName":"Desktop MFA"}`
)

func TestDeviceAccessRequestShapeAndOutput(t *testing.T) {
	var srv logServer
	userTarget := `{"id":"` + testUserID + `","type":"User"}`
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "",
			deviceEventJSON(5, "user.authentication.auth_via_mfa", testUserID, "FAILURE", "signed_nonce", macTarget),
			deviceEventJSON(4, "user.authentication.auth_via_mfa", testUserID, "UNANSWERED", "OKTA_VERIFY_PUSH", dmfaTarget),
			deviceEventJSON(3, "device.platform_sso.authentication", "system", "FAILURE", "", userTarget+","+macTarget))
	}), Options{NoRetries: true})
	res, err := r.ListDeviceAccessEvents(context.Background(), testDeviceAccessQuery(DeviceOutcomeProblem))
	if err != nil {
		t.Fatal(err)
	}
	filter := srv.reqs[0].URL.Query().Get("filter")
	var terms []string
	for _, k := range deviceAccessKinds {
		terms = append(terms, `eventType eq "`+k.eventType+`"`)
	}
	want := "(" + strings.Join(terms, " or ") + `) and (actor.id eq "` + testUserID + `" or target.id eq "` + testUserID + `") and outcome.result ne "SUCCESS"`
	if len(srv.reqs) != 1 || filter != want {
		t.Fatalf("requests=%d filter=%s", len(srv.reqs), filter)
	}
	if len(res.Events) != 3 || res.Truncated {
		t.Fatalf("res = %+v", res)
	}
	fp, push, psso := res.Events[0], res.Events[1], res.Events[2]
	if fp.Area != "FASTPASS" || fp.Factor != "signed_nonce" || fp.Outcome != "FAILURE" || fp.Reason != "why" || fp.EventID != "dev-uuid-5" ||
		fp.Device == nil || *fp.Device != (DeviceRef{ID: "guoMAC", Name: "Alice MacBook"}) {
		t.Errorf("fastpass = %+v", fp)
	}
	if push.Area != "MFA" || push.App == nil || push.App.Name != "Desktop MFA" || push.Device != nil {
		t.Errorf("push = %+v", push)
	}
	if psso.Area != "PLATFORM_SSO" || psso.Action != "AUTHENTICATE" || psso.Factor != "" || psso.Device == nil {
		t.Errorf("psso = %+v", psso)
	}
	out, _ := json.Marshal(res)
	for _, leak := range []string{"secret", "203.0.113.9"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("result leaks %q: %s", leak, out)
		}
	}
}

func TestDeviceAccessAllOutcomes(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", deviceEventJSON(5, "user.device_session.start", testUserID, "SUCCESS", "", ""))
	}), Options{NoRetries: true})
	res, err := r.ListDeviceAccessEvents(context.Background(), testDeviceAccessQuery(DeviceOutcomeAll))
	if err != nil || len(res.Events) != 1 || res.Events[0].Area != "DEVICE_SESSION" || res.Events[0].Outcome != "SUCCESS" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if f := srv.reqs[0].URL.Query().Get("filter"); strings.Contains(f, "outcome.result") {
		t.Errorf("filter = %s", f)
	}
}

func TestDeviceAccessRejectedRows(t *testing.T) {
	for name, ev := range map[string]string{
		"type not in allowlist": deviceEventJSON(5, "user.session.start", testUserID, "FAILURE", "", ""),
		"another user":          deviceEventJSON(5, "device.user.add", "00uOTHER000000000001", "FAILURE", "", macTarget),
		"success not asked for": deviceEventJSON(5, "device.user.add", testUserID, "SUCCESS", "", ""),
		"outside window": strings.Replace(deviceEventJSON(5, "device.user.add", testUserID, "FAILURE", "", ""),
			"2026-05-02T10:05", "2026-04-02T10:05", 1),
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev) }), Options{NoRetries: true})
			res, err := r.ListDeviceAccessEvents(context.Background(), testDeviceAccessQuery(DeviceOutcomeProblem))
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestDeviceAccessHostileStrings(t *testing.T) {
	ev := deviceEventJSON(5, "user.authentication.auth_via_mfa", testUserID, "FAILURE", "X", `{"id":"guo1","type":"Device","displayName":"Mac\u001b[2J\u202e"}`)
	ev = strings.Replace(ev, `"factor":"X"`, `"factor":"push\u001b[31m"`, 1)
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev) }), Options{NoRetries: true})
	res, err := r.ListDeviceAccessEvents(context.Background(), testDeviceAccessQuery(DeviceOutcomeProblem))
	if err != nil {
		t.Fatal(err)
	}
	if e := res.Events[0]; strings.ContainsAny(e.Factor+e.Device.Name, "\x1b\u202e") {
		t.Errorf("unsanitized: %+v", e)
	}
}

func TestDeviceAccessInvalidQueriesSendNothing(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	for _, mutate := range []func(*DeviceAccessQuery){
		func(q *DeviceAccessQuery) { q.UserID = "alice@example.com" },
		func(q *DeviceAccessQuery) { q.Outcome = "" },
		func(q *DeviceAccessQuery) { q.Limit = MaxLogLimit + 1 },
		func(q *DeviceAccessQuery) { q.Since = q.Until },
	} {
		q := testDeviceAccessQuery(DeviceOutcomeAll)
		mutate(&q)
		if _, err := r.ListDeviceAccessEvents(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%+v: err = %v", q, err)
		}
	}
	if len(srv.reqs) != 0 {
		t.Errorf("requests = %d", len(srv.reqs))
	}
}

func TestDeviceAccessMFAOnly(t *testing.T) {
	q := testDeviceAccessQuery(DeviceOutcomeAll)
	q.MFAOnly = true
	if f, want := deviceAccessFilter(q), `(eventType eq "user.authentication.auth_via_mfa") and (actor.id eq `; !strings.HasPrefix(f, want) || strings.Contains(f, "platform_sso") {
		t.Errorf("filter = %s", f)
	}
	ev := deviceEventJSON(5, "device.platform_sso.authentication", testUserID, "SUCCESS", "", "")
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev) }), Options{NoRetries: true})
	if res, err := r.ListDeviceAccessEvents(context.Background(), q); !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
		t.Errorf("an event outside the filter must fail closed: %+v %v", res, err)
	}
}
