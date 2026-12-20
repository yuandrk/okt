package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const testAppID = "0oaAbCdEfGhIjKlMnOp1"

const (
	appDenyTerm   = `eventType eq "policy.evaluate_sign_on" and outcome.result eq "DENY"`
	appSignOnTerm = `eventType eq "application.policy.sign_on.deny_access"`
	appUnauthTerm = `eventType eq "app.generic.unauth_app_access_attempt"`
)

func appEventJSON(n int, eventType, result, appID, actorLogin string) string {
	outcome := ""
	if result != "" {
		outcome = fmt.Sprintf(`,"outcome":{"result":%q,"reason":"r\u001b[31m"}`, result)
	}
	return fmt.Sprintf(`{"uuid":"app-uuid-%[1]d-%[2]s","eventType":%[2]q,"published":"2026-05-02T10:%02[1]d:00.123Z",
		"actor":{"id":"`+testUserID+`","alternateId":%[5]q},
		"target":[{"id":%[4]q,"type":"AppInstance","displayName":"Payroll\u0007"}]%[3]s}`, n, eventType, outcome, appID, actorLogin)
}

func appFilterFor(t *testing.T, q SessionFailuresQuery) string {
	t.Helper()
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	if _, err := r.ListSessionStartFailures(context.Background(), q); err != nil {
		t.Fatal(err)
	}
	return srv.reqs[0].URL.Query().Get("filter")
}

func TestAppFilters(t *testing.T) {
	app := `target.id eq "` + testAppID + `"`
	all := `(((` + appDenyTerm + `) or (` + appSignOnTerm + `) or (` + appUnauthTerm + `)))`
	_ = all
	all = `((` + appDenyTerm + `) or (` + appSignOnTerm + `) or (` + appUnauthTerm + `))`
	pol := `((` + appDenyTerm + `) or (` + appSignOnTerm + `))`
	for name, tc := range map[string]struct {
		outcome, actor, want string
	}{
		"all":        {"", "", app + ` and ` + all},
		"all+user":   {OutcomeAll, "alice@example.com", app + ` and ` + all + ` and actor.alternateId eq "alice@example.com"`},
		"all+userid": {OutcomeAll, testUserID, app + ` and ` + all + ` and actor.id eq "` + testUserID + `"`},
		"deny":       {OutcomeDeny, "", app + ` and ` + pol},
	} {
		q := testLogQuery(tc.actor, 5)
		q.AppID, q.Outcome = testAppID, tc.outcome
		if got := appFilterFor(t, q); got != tc.want {
			t.Errorf("%s: filter = %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestAppQueryValidation(t *testing.T) {
	for name, mod := range map[string]func(*SessionFailuresQuery){
		"failure with app": func(q *SessionFailuresQuery) { q.AppID, q.Outcome = testAppID, OutcomeFailure },
		"bad app id":       func(q *SessionFailuresQuery) { q.AppID = "a/b" },
		"no actor no app":  func(q *SessionFailuresQuery) { q.Actor = "" },
		"bad actor w/ app": func(q *SessionFailuresQuery) { q.AppID, q.Actor = testAppID, "a\nb" },
	} {
		var srv logServer
		r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
		q := testLogQuery("alice@example.com", 5)
		mod(&q)
		if _, err := r.ListSessionStartFailures(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) || len(srv.reqs) != 0 {
			t.Errorf("%s: err=%v requests=%d", name, err, len(srv.reqs))
		}
	}
}

func TestNoAppFilterUnchanged(t *testing.T) {
	for outcome, sel := range map[string]string{
		OutcomeAll:     `((` + failurePairFilter + `) or (` + denyPairFilter + `))`,
		OutcomeFailure: failurePairFilter,
		OutcomeDeny:    denyPairFilter,
	} {
		q := testLogQuery("alice@example.com", 5)
		q.Outcome = outcome
		want := sel + ` and actor.alternateId eq "alice@example.com"`
		if got := appFilterFor(t, q); got != want {
			t.Errorf("%s: filter = %s", outcome, got)
		}
	}
}

func TestAppHintOnlyWithConsistentOutcome(t *testing.T) {
	for result, wantHint := range map[string]bool{"": true, "DENY": true, "FAILURE": true, "ALLOW": false, "CHALLENGE": false} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			logPage(w, "", appEventJSON(5, EventTypeAppSignOnDeny, result, testAppID, "a@example.com"))
		}), Options{NoRetries: true})
		q := testLogQuery("", 2)
		q.AppID = testAppID
		res, err := r.ListSessionStartFailures(context.Background(), q)
		if err != nil || len(res.Events) != 1 {
			t.Fatalf("%q: res=%+v err=%v", result, res, err)
		}
		if got := res.Events[0].Hint != ""; got != wantHint {
			t.Errorf("outcome %q: hint=%q", result, res.Events[0].Hint)
		}
		if result == "ALLOW" && res.Events[0].Outcome != "ALLOW" {
			t.Errorf("outcome not reported as received: %+v", res.Events[0])
		}
	}
}

func TestAppTargetPositionAndType(t *testing.T) {
	ev := func(targets string) string {
		return `{"uuid":"u1","eventType":"application.policy.sign_on.deny_access","published":"2026-05-02T10:05:00.123Z",
			"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"DENY"},"target":[` + targets + `]}`
	}
	pol := `{"id":"p1","type":"PolicyEntity","displayName":"P"},{"id":"r1","type":"PolicyRule","displayName":"R"}`
	for name, tc := range map[string]struct {
		targets string
		ok      bool
	}{
		"third target":   {pol + `,{"id":"` + testAppID + `","type":"AppInstance","displayName":"Payroll"}`, true},
		"missing type":   {`{"id":"` + testAppID + `","displayName":"Payroll"}`, true},
		"other type":     {`{"id":"` + testAppID + `","type":"Application"}`, true},
		"no matching id": {pol + `,{"id":"0oaOther","type":"AppInstance"}`, false},
		"no targets":     {``, false},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev(tc.targets)) }), Options{NoRetries: true})
		q := testLogQuery("", 2)
		q.AppID = testAppID
		res, err := r.ListSessionStartFailures(context.Background(), q)
		if tc.ok && (err != nil || len(res.Events) != 1 || res.Events[0].App == nil || res.Events[0].App.ID != testAppID) {
			t.Errorf("%s: res=%+v err=%v", name, res, err)
		}
		if !tc.ok && (!errors.Is(err, ErrAPI) || len(res.Events) != 0) {
			t.Errorf("%s: res=%+v err=%v", name, res, err)
		}
	}
}

func TestAppEventsAcceptedAndShaped(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "",
			appEventJSON(7, EventTypeAppUnauthAccess, "", testAppID, "bob@example.com"),
			appEventJSON(6, EventTypeAppSignOnDeny, "DENY", testAppID, "alice@example.com"),
			appEventJSON(5, EventTypePolicySignOn, "DENY", testAppID, "alice@example.com"))
	}), Options{NoRetries: true})
	q := testLogQuery("", 5)
	q.AppID = testAppID
	res, err := r.ListSessionStartFailures(context.Background(), q)
	if err != nil || len(res.Events) != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	u, s, p := res.Events[0], res.Events[1], res.Events[2]
	if u.Outcome != "" || !strings.Contains(u.Hint, "event type indicates access to an app") || u.App == nil || u.App.ID != testAppID || u.App.Name != "Payroll?" {
		t.Errorf("unauth = %+v", u)
	}
	if s.Outcome != "DENY" || !strings.Contains(s.Hint, "event type indicates a denial by the app") || s.Reason != "r?[31m" {
		t.Errorf("sign-on = %+v", s)
	}
	if p.Hint != "" || p.App == nil {
		t.Errorf("policy = %+v", p)
	}
}

func TestAppRowValidation(t *testing.T) {
	good := func() string { return appEventJSON(5, EventTypeAppSignOnDeny, "DENY", testAppID, "alice@example.com") }
	cases := map[string][]string{
		"other app":     {appEventJSON(5, EventTypeAppSignOnDeny, "DENY", "0oaOther", "alice@example.com")},
		"no app target": {strings.Replace(good(), `"id":"`+testAppID+`"`, `"id":"0oaElse"`, 1)},
		"no target":     {strings.Replace(good(), `"target"`, `"targetx"`, 1)},
		"other type":    {appEventJSON(5, "user.session.start", "FAILURE", testAppID, "alice@example.com")},
		"sso success":   {appEventJSON(5, "user.authentication.sso", "SUCCESS", testAppID, "alice@example.com")},
		"policy ALLOW":  {appEventJSON(5, EventTypePolicySignOn, "ALLOW", testAppID, "alice@example.com")},
		"other actor":   {appEventJSON(5, EventTypeAppSignOnDeny, "DENY", testAppID, "mallory@example.com")},
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			q := testLogQuery("alice@example.com", 2) // actor check applies when given
			q.AppID = testAppID
			res, err := r.ListSessionStartFailures(context.Background(), q)
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if strings.Contains(err.Error(), "0oa") || strings.Contains(err.Error(), "mallory") {
				t.Errorf("leaks: %v", err)
			}
		})
	}
	// An app-only query does not check the actor.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", appEventJSON(5, EventTypeAppSignOnDeny, "DENY", testAppID, "anyone@example.com"))
	}), Options{NoRetries: true})
	q := testLogQuery("", 2)
	q.AppID = testAppID
	if res, err := r.ListSessionStartFailures(context.Background(), q); err != nil || len(res.Events) != 1 {
		t.Errorf("res=%+v err=%v", res, err)
	}
}

func TestAppQueryKeepsLimitsAndPageBudget(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, fmt.Sprintf("c%d", i))
	}), Options{NoRetries: true})
	q := testLogQuery("", 3)
	q.AppID = testAppID
	res, err := r.ListSessionStartFailures(context.Background(), q)
	if !errors.Is(err, ErrLogPageBudget) || len(res.Events) != 0 || len(srv.reqs) != maxLogPages {
		t.Fatalf("res=%+v err=%v requests=%d", res, err, len(srv.reqs))
	}
	srv = logServer{}
	r = newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", appEventJSON(9, EventTypeAppSignOnDeny, "DENY", testAppID, "a@example.com"),
			appEventJSON(8, EventTypeAppSignOnDeny, "DENY", testAppID, "a@example.com"),
			appEventJSON(7, EventTypeAppSignOnDeny, "DENY", testAppID, "a@example.com"))
	}), Options{NoRetries: true})
	q.Limit = 2
	res, err = r.ListSessionStartFailures(context.Background(), q)
	if err != nil || len(res.Events) != 2 || !res.Truncated || srv.reqs[0].URL.Query().Get("limit") != "3" {
		t.Errorf("res=%+v err=%v", res, err)
	}
}
