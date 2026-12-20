package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testChangesQuery(limit int) UserChangesQuery {
	return UserChangesQuery{UserID: testUserID, Since: logSince, Until: logUntil, Limit: limit}
}

// changeEventJSON is a synthetic admin change with fields we must not expose.
func changeEventJSON(n int, eventType, extraTargets string) string {
	return fmt.Sprintf(`{"uuid":"chg-uuid-%[1]d","eventType":%[2]q,"displayMessage":"secret-display",
		"published":"2026-05-02T10:%02[1]d:00.123Z",
		"actor":{"id":"00uADMIN000000000001","alternateId":"admin@example.com","displayName":"Secret Name","type":"User"},
		"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"secret-ua"}},
		"debugContext":{"debugData":{"requestUri":"/secret-uri"}},
		"outcome":{"result":"SUCCESS"},
		"target":[{"id":%[3]q,"type":"User","alternateId":"alice@example.com","displayName":"Alice"}%[4]s]}`,
		n, eventType, testUserID, extraTargets)
}

const groupTarget = `,{"id":"00gGROUP0000000001","type":"UserGroup","displayName":"Engineering"}`

func TestUserChangesRequestShapeAndOutput(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", changeEventJSON(5, "group.user_membership.remove", groupTarget), changeEventJSON(4, "user.mfa.factor.reset_all", ""))
	}), Options{NoRetries: true})
	res, err := r.ListUserChanges(context.Background(), testChangesQuery(20))
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 1 {
		t.Fatalf("requests = %d", len(srv.reqs))
	}
	q := srv.reqs[0].URL.Query()
	var terms []string
	for _, et := range ChangeEventTypes() {
		terms = append(terms, `eventType eq "`+et+`"`)
	}
	wantFilter := "(" + strings.Join(terms, " or ") + `) and outcome.result eq "SUCCESS" and target.id eq "` + testUserID + `"`
	want := map[string]string{"filter": wantFilter, "since": "2026-05-01T12:00:00.000Z", "until": "2026-05-02T12:00:00.000Z", "sortOrder": "DESCENDING", "limit": "21"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if len(res.Events) != 2 || res.Truncated {
		t.Fatalf("res = %+v", res)
	}
	e := res.Events[0]
	wantActor := ChangeActor{ID: "00uADMIN000000000001", Login: "admin@example.com", Type: "User"}
	if e.EventType != "group.user_membership.remove" || e.Change != "GROUP_REMOVED" || e.Published != "2026-05-02T10:05:00.123Z" ||
		e.Actor != wantActor || e.Object == nil || *e.Object != (ChangeObject{Type: "UserGroup", ID: "00gGROUP0000000001", Name: "Engineering"}) {
		t.Errorf("event = %+v", e)
	}
	if res.Events[1].Change != "MFA_RESET" || res.Events[1].Object != nil {
		t.Errorf("event = %+v", res.Events[1])
	}
	out, _ := json.Marshal(res)
	for _, leak := range []string{"secret", "203.0.113.9", "uuid", "Alice"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("result leaks %q: %s", leak, out)
		}
	}
}

func TestUserChangesCategoryMapping(t *testing.T) {
	want := map[string]string{
		"group.user_membership.add":       "GROUP_ADDED",
		"group.user_membership.remove":    "GROUP_REMOVED",
		"application.user_membership.add": "APP_ASSIGNED", "application.user_membership.remove": "APP_UNASSIGNED",
		"user.account.privilege.grant": "ROLE_GRANTED", "user.account.privilege.revoke": "ROLE_REVOKED",
		"user.mfa.factor.reset_all": "MFA_RESET", "user.mfa.factor.deactivate": "MFA_DEACTIVATED",
		"user.account.reset_password": "PASSWORD_RESET", "user.account.expire_password": "PASSWORD_EXPIRED",
		"user.account.lock": "LOCKED", "user.account.unlock_by_admin": "UNLOCKED",
		"user.lifecycle.suspend": "SUSPENDED", "user.lifecycle.unsuspend": "UNSUSPENDED", "user.lifecycle.deactivate": "DEACTIVATED",
		"user.lifecycle.activate": "ACTIVATED", "user.lifecycle.reactivate": "REACTIVATED",
	}
	if len(want) != len(changeKinds) {
		t.Fatalf("allowlist has %d entries, test %d", len(changeKinds), len(want))
	}
	for et, change := range want {
		k, ok := changeKindFor(et)
		if !ok || k.change != change {
			t.Errorf("%s -> %+v", et, k)
		}
	}
	// App assignments carry the app as object.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", changeEventJSON(1, "application.user_membership.add", `,{"id":"0oaAPP00000000000001","type":"AppInstance","displayName":"Jira"},{"id":"00gGROUP0000000001","type":"UserGroup","displayName":"Ignored"}`))
	}), Options{NoRetries: true})
	res, err := r.ListUserChanges(context.Background(), testChangesQuery(5))
	if err != nil || res.Events[0].Object == nil || *res.Events[0].Object != (ChangeObject{Type: "AppInstance", ID: "0oaAPP00000000000001", Name: "Jira"}) {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestUserChangesSystemActorAndMissingActor(t *testing.T) {
	ev := `{"uuid":"u1","eventType":"group.user_membership.add","published":"2026-05-02T10:01:00.000Z",
		"actor":{"id":"pcr1","alternateId":"unknown","type":"SystemPrincipal"},"outcome":{"result":"SUCCESS"},
		"target":[{"id":"` + testUserID + `","type":"User"}` + groupTarget + `]}`
	noActor := `{"uuid":"u2","eventType":"user.account.lock","published":"2026-05-02T10:00:00.000Z",
		"outcome":{"result":"SUCCESS"},"target":[{"id":"` + testUserID + `","type":"User"}]}`
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev, noActor) }), Options{NoRetries: true})
	res, err := r.ListUserChanges(context.Background(), testChangesQuery(5))
	if err != nil || len(res.Events) != 2 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if a := res.Events[0].Actor; a.Type != "SystemPrincipal" || a.Login != "unknown" || a.ID != "pcr1" {
		t.Errorf("actor = %+v", a)
	}
	if res.Events[1].Actor != (ChangeActor{}) || res.Events[1].Change != "LOCKED" {
		t.Errorf("event = %+v", res.Events[1])
	}
	out, _ := json.Marshal(res.Events[1])
	if !strings.Contains(string(out), `"actor":{}`) {
		t.Errorf("actor must stay present: %s", out)
	}
}

func TestUserChangesHostileStrings(t *testing.T) {
	ev := `{"uuid":"u1","eventType":"group.user_membership.add","published":"2026-05-02T10:01:00.000Z",
		"actor":{"id":"bad id\u001b[2J","alternateId":"ev\u001b[31mil\u202e@x","type":"Us\u0007er"},"outcome":{"result":"SUCCESS"},
		"target":[{"id":"` + testUserID + `","type":"User"},
		{"id":"00gEVIL","type":"UserGroup","displayName":"Admins\u001b]0;pwn\u0007\u202e` + strings.Repeat("x", 300) + `"}]}`
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev) }), Options{NoRetries: true})
	res, err := r.ListUserChanges(context.Background(), testChangesQuery(5))
	if err != nil {
		t.Fatal(err)
	}
	e := res.Events[0]
	if e.Actor.ID != "" {
		t.Errorf("invalid actor id must be dropped: %q", e.Actor.ID)
	}
	out, _ := json.Marshal(e)
	for _, c := range []string{"\x1b", "\u202e", "\x07", "\u001b"} {
		if strings.Contains(string(e.Actor.Login+e.Actor.Type+e.Object.Name), c) {
			t.Errorf("unsanitized %q in %s", c, out)
		}
	}
	if len([]rune(e.Object.Name)) > maxDetailRunes {
		t.Errorf("name not capped: %d", len([]rune(e.Object.Name)))
	}
	// A hostile object id drops the object, never shows it.
	bad := strings.Replace(ev, `"00gEVIL"`, `"00g\u001b[0m"`, 1)
	r2 := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", bad) }), Options{NoRetries: true})
	res, err = r2.ListUserChanges(context.Background(), testChangesQuery(5))
	if err != nil || res.Events[0].Object != nil {
		t.Errorf("res=%+v err=%v", res, err)
	}
}

func TestUserChangesRejectedRows(t *testing.T) {
	mut := func(from, to string) string {
		return strings.Replace(changeEventJSON(5, "group.user_membership.add", groupTarget), from, to, 1)
	}
	cases := map[string]string{
		"type not in allowlist": mut(`"group.user_membership.add"`, `"user.session.start"`),
		"failure outcome":       mut(`"result":"SUCCESS"`, `"result":"FAILURE"`),
		"missing outcome":       mut(`"outcome":{"result":"SUCCESS"},`, ``),
		"other user target":     mut(`"id":"`+testUserID+`"`, `"id":"00uOTHER00000000001"`),
		"no targets":            mut(`"target":[`, `"x":[`),
		"before window":         mut(`2026-05-02T10:05:00.123Z`, `2026-05-01T11:59:59.999Z`),
		"after window":          mut(`2026-05-02T10:05:00.123Z`, `2026-05-02T12:00:00.001Z`),
		"no uuid":               mut(`"uuid":"chg-uuid-5",`, ``),
		"no published":          mut(`"published":"2026-05-02T10:05:00.123Z",`, ``),
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				logPage(w, "", changeEventJSON(6, "user.account.lock", ""), ev)
			}), Options{NoRetries: true})
			res, err := r.ListUserChanges(context.Background(), testChangesQuery(5))
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 || res.Truncated {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if strings.Contains(err.Error(), testUserID) || strings.Contains(err.Error(), "chg-uuid") {
				t.Errorf("error leaks event data: %v", err)
			}
		})
	}
	// order and duplicates
	for name, evs := range map[string][]string{
		"ascending": {changeEventJSON(4, "user.account.lock", ""), changeEventJSON(5, "user.account.lock", "")},
		"duplicate": {changeEventJSON(5, "user.account.lock", ""), changeEventJSON(5, "user.account.lock", "")},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			if res, err := r.ListUserChanges(context.Background(), testChangesQuery(5)); !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestUserChangesTruncationAndBudget(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", changeEventJSON(9, "user.account.lock", ""), changeEventJSON(8, "user.account.lock", ""), changeEventJSON(7, "user.account.lock", ""))
	}), Options{NoRetries: true})
	res, err := r.ListUserChanges(context.Background(), testChangesQuery(2))
	if err != nil || !res.Truncated || len(res.Events) != 2 || srv.reqs[0].URL.Query().Get("limit") != "3" {
		t.Fatalf("res=%+v err=%v", res, err)
	}

	var srv2 logServer
	r = newTestReader(t, srv2.handler(func(i int, w http.ResponseWriter, _ *http.Request) { logPage(w, "c"+strconv.Itoa(i)) }), Options{NoRetries: true})
	res, err = r.ListUserChanges(context.Background(), testChangesQuery(100))
	if !errors.Is(err, ErrLogPageBudget) || len(res.Events) != 0 || len(srv2.reqs) != maxLogPages {
		t.Fatalf("res=%+v err=%v reqs=%d", res, err, len(srv2.reqs))
	}
	if q := srv2.reqs[1].URL.Query(); q.Get("after") == "" || q.Get("since") != "" {
		t.Errorf("continuation must use after without since: %v", q)
	}
}

func TestUserChangesInvalidQueriesSendNothing(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	bad := []UserChangesQuery{
		{UserID: "alice@example.com", Since: logSince, Until: logUntil, Limit: 5},
		{UserID: testUserID, Since: logSince, Until: logUntil, Limit: 0},
		{UserID: testUserID, Since: logSince, Until: logUntil, Limit: 101},
		{UserID: testUserID, Since: logUntil, Until: logSince, Limit: 5},
		{UserID: testUserID, Since: logUntil.Add(-MaxLogWindow - 1), Until: logUntil, Limit: 5},
	}
	for _, q := range bad {
		if _, err := r.ListUserChanges(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%+v: err=%v", q, err)
		}
	}
	if len(srv.reqs) != 0 {
		t.Errorf("requests = %d", len(srv.reqs))
	}
}

func TestUserChangesHTTPErrorsAreSanitized(t *testing.T) {
	for status, want := range map[int]error{401: ErrUnauthorized, 403: ErrForbidden, 429: ErrRateLimited, 500: ErrAPI} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Unix(), 10))
			writeJSON(w, status, `{"errorCode":"E1","errorSummary":"secret-body"}`)
		}), Options{NoRetries: true})
		_, err := r.ListUserChanges(context.Background(), testChangesQuery(5))
		if !errors.Is(err, want) || strings.Contains(err.Error(), "secret-body") || !strings.Contains(err.Error(), userChangesOp) {
			t.Errorf("%d: %v", status, err)
		}
	}
}
