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

const (
	srcGroupID = "00gGROUP0000000001"
	srcRuleID  = "0prRULE0000000001"
)

var groupSrcUntil = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)

func testGroupQuery() GroupMembershipQuery {
	return GroupMembershipQuery{UserID: testUserID, GroupID: srcGroupID, Since: groupSrcUntil.Add(-90 * 24 * time.Hour), Until: groupSrcUntil}
}

// membershipEvent is a synthetic add/remove event with fields that must not leak.
func membershipEvent(uuid, eventType, published, actorType, targets string) string {
	return fmt.Sprintf(`{"uuid":%q,"eventType":%q,"displayMessage":"secret-display","published":%q,
		"actor":{"id":"00uADMIN000000000001","alternateId":"admin@example.com","displayName":"Secret Name","type":%q},
		"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"secret-ua"}},
		"debugContext":{"debugData":{"requestUri":"/secret-uri"}},
		"outcome":{"result":"SUCCESS"},"target":[%s]}`, uuid, eventType, published, actorType, targets)
}

func tUser(id string) string {
	return fmt.Sprintf(`{"id":%q,"type":"User","alternateId":"alice@example.com","displayName":"Alice"}`, id)
}
func tGroup(id string) string {
	return fmt.Sprintf(`{"id":%q,"type":"UserGroup","displayName":"Eng"}`, id)
}
func tRule(id string) string {
	return fmt.Sprintf(`{"id":%q,"type":"GroupRule","displayName":"Eng rule"}`, id)
}

func pairTargets(extra ...string) string {
	return strings.Join(append([]string{tUser(testUserID), tGroup(srcGroupID)}, extra...), ",")
}

func TestGroupMembershipRequestShapeAndRuleEvidence(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "",
			membershipEvent("u3", EventGroupMembershipAdd, "2026-04-01T10:00:00.500Z", "SystemPrincipal", pairTargets(tRule(srcRuleID))),
			membershipEvent("u2", EventGroupMembershipRemove, "2026-03-01T10:00:00.000Z", "User", pairTargets()))
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 1 || srv.reqs[0].Method != "GET" || srv.reqs[0].URL.Path != "/api/v1/logs" {
		t.Fatalf("requests = %v", srv.reqs)
	}
	q := srv.reqs[0].URL.Query()
	want := map[string]string{
		"filter":    `(eventType eq "group.user_membership.add" or eventType eq "group.user_membership.remove") and outcome.result eq "SUCCESS" and target.id eq "` + testUserID + `"`,
		"since":     "2026-02-01T12:00:00.000Z",
		"until":     "2026-05-02T12:00:00.000Z",
		"sortOrder": "DESCENDING",
		"limit":     "100",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	l := res.Latest
	if l == nil || l.EventType != EventGroupMembershipAdd || l.RuleID != srcRuleID || l.Ambiguous || l.Published != "2026-04-01T10:00:00.5Z" ||
		l.Actor != (ChangeActor{ID: "00uADMIN000000000001", Login: "admin@example.com", Type: "SystemPrincipal"}) {
		t.Fatalf("latest = %+v", l)
	}
	if res.Exhausted || res.Scanned != 2 {
		t.Errorf("early return after passing the newest match must not be exhausted: %+v", res)
	}
	out, _ := json.Marshal(res)
	for _, leak := range []string{"secret", "203.0.113.9", "uuid", "Alice", "u3"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("leaks %q: %s", leak, out)
		}
	}
}

func TestGroupMembershipSkipsOtherGroupsAndFindsNewestExactPair(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "",
			membershipEvent("a", EventGroupMembershipRemove, "2026-04-05T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")),
			membershipEvent("b", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets()),
			membershipEvent("c", EventGroupMembershipRemove, "2026-04-03T10:00:00.000Z", "User", pairTargets()))
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest == nil || res.Latest.EventType != EventGroupMembershipAdd || res.Latest.RuleID != "" || res.Latest.Ambiguous || res.Scanned != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestGroupMembershipNoMatchIsExhaustedOnlyWhenWindowRead(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", membershipEvent("a", EventGroupMembershipAdd, "2026-04-05T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")))
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest != nil || !res.Exhausted || res.Scanned != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// Endless unrelated pages: the page budget ends the scan, never "exhausted".
	var srv logServer
	r = newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, fmt.Sprintf("c%d", i), membershipEvent(fmt.Sprintf("n%d", i), EventGroupMembershipAdd, fmt.Sprintf("2026-04-%02dT10:00:00.000Z", 20-i), "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")))
	}), Options{NoRetries: true})
	res, err = r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest != nil || res.Exhausted || len(srv.reqs) != maxLogPages {
		t.Fatalf("res=%+v err=%v reqs=%d", res, err, len(srv.reqs))
	}
}

func TestGroupMembershipPagingUsesAfterCursorAndStopsAfterNewestMatch(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		switch i {
		case 0:
			logPage(w, "cur1", membershipEvent("a", EventGroupMembershipAdd, "2026-04-05T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")))
		case 1:
			logPage(w, "cur2", membershipEvent("b", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets()),
				membershipEvent("c", EventGroupMembershipRemove, "2026-04-03T10:00:00.000Z", "User", pairTargets()))
		default:
			t.Error("must stop after the page that passed the newest match")
			logPage(w, "", "")
		}
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest == nil || res.Latest.EventType != EventGroupMembershipAdd {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(srv.reqs) != 2 {
		t.Fatalf("requests = %d", len(srv.reqs))
	}
	q := srv.reqs[1].URL.Query()
	if q.Get("after") != "cur1" || q.Get("since") != "" || q.Get("until") != "2026-05-02T12:00:00.000Z" || q.Get("filter") == "" || q.Get("limit") != "100" {
		t.Errorf("second request = %v", q)
	}
}

func TestGroupMembershipAmbiguousEvidence(t *testing.T) {
	cases := map[string][]string{
		"same timestamp, add and remove": {
			membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(tRule(srcRuleID))),
			membershipEvent("b", EventGroupMembershipRemove, "2026-04-04T10:00:00.000Z", "User", pairTargets()),
		},
		"two rules":            {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(tRule(srcRuleID), tRule("0prRULE0000000002")))},
		"invalid rule id":      {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(tRule("bad id")))},
		"another user target":  {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(tUser("00uOTHER0000000001")))},
		"another group target": {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(tGroup("00gOTHER00000000009")))},
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
			if err != nil || res.Latest == nil || !res.Latest.Ambiguous || res.Latest.RuleID != "" {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestGroupMembershipTieAtBudgetEdgeIsAmbiguous(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Every page repeats the same newest timestamp, never passing it.
		logPage(w, "cur"+fmt.Sprint(time.Now().UnixNano()), membershipEvent(fmt.Sprint(time.Now().UnixNano()), EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets()))
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest == nil || !res.Latest.Ambiguous || res.Exhausted {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestGroupMembershipRejectsUnexpectedRows(t *testing.T) {
	ev := func(mod func(string) string) string {
		return mod(membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets()))
	}
	cases := map[string][]string{
		"wrong event type":     {ev(func(s string) string { return strings.Replace(s, "group.user_membership.add", "user.account.lock", 1) })},
		"failure outcome":      {ev(func(s string) string { return strings.Replace(s, `"SUCCESS"`, `"FAILURE"`, 1) })},
		"missing uuid":         {ev(func(s string) string { return strings.Replace(s, `"uuid":"a",`, "", 1) })},
		"before the window":    {membershipEvent("a", EventGroupMembershipAdd, "2026-01-01T10:00:00.000Z", "User", pairTargets())},
		"after the window":     {membershipEvent("a", EventGroupMembershipAdd, "2026-05-03T10:00:00.000Z", "User", pairTargets())},
		"no published":         {ev(func(s string) string { return strings.Replace(s, `"published":"2026-04-04T10:00:00.000Z",`, "", 1) })},
		"user is not a target": {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", tGroup(srcGroupID))},
		"user id under wrong type": {membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User",
			`{"id":"`+testUserID+`","type":"AppInstance"},`+tGroup(srcGroupID))},
		"ascending order": {
			membershipEvent("a", EventGroupMembershipAdd, "2026-04-01T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")),
			membershipEvent("b", EventGroupMembershipAdd, "2026-04-02T10:00:00.000Z", "User", pairTargets()),
		},
		"duplicate uuid": {
			membershipEvent("a", EventGroupMembershipAdd, "2026-04-02T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")),
			membershipEvent("a", EventGroupMembershipAdd, "2026-04-01T10:00:00.000Z", "User", pairTargets()),
		},
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
			if !errors.Is(err, ErrAPI) || res.Latest != nil || res.Scanned != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestGroupMembershipOversizedPageAndCursorErrors(t *testing.T) {
	var many []string
	for i := 0; i <= groupSourcePageSize; i++ {
		many = append(many, membershipEvent(fmt.Sprint("o", i), EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", tUser(testUserID)+","+tGroup("00gOTHER00000000009")))
	}
	for name, h := range map[string]http.HandlerFunc{
		"oversized page":  func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", many...) },
		"repeated cursor": func(w http.ResponseWriter, _ *http.Request) { logPage(w, "same") },
		"bad link": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Add("Link", `<https://evil.example/x>; rel="next"`)
			writeJSON(w, 200, "[]")
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, h, Options{NoRetries: true})
			res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
			if !errors.Is(err, ErrAPI) || res.Latest != nil {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestGroupMembershipHTTPErrorsAreStableAndSecretFree(t *testing.T) {
	for status, want := range map[int]error{401: ErrUnauthorized, 403: ErrForbidden, 429: ErrRateLimited, 500: ErrAPI} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Rate-Limit-Reset", fmt.Sprint(time.Now().Unix()))
			writeJSON(w, status, `{"errorCode":"E0000009","errorSummary":"secret-summary `+testUserID+`"}`)
		}), Options{NoRetries: true})
		_, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
		if !errors.Is(err, want) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), testUserID) {
			t.Errorf("%d: err = %v", status, err)
		}
	}
}

func TestGroupMembershipQueryValidation(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("request sent for an invalid query") }), Options{NoRetries: true})
	for name, mod := range map[string]func(*GroupMembershipQuery){
		"login as user":   func(q *GroupMembershipQuery) { q.UserID = "alice@example.com" },
		"bad group":       func(q *GroupMembershipQuery) { q.GroupID = `a"b` },
		"empty group":     func(q *GroupMembershipQuery) { q.GroupID = "" },
		"window over 90d": func(q *GroupMembershipQuery) { q.Since = q.Until.Add(-91 * 24 * time.Hour) },
		"since after":     func(q *GroupMembershipQuery) { q.Since = q.Until.Add(time.Hour) },
		"zero":            func(q *GroupMembershipQuery) { q.Since = time.Time{} },
	} {
		q := testGroupQuery()
		mod(&q)
		if _, err := r.ListGroupMembershipEvents(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func ruleJSON(id string, groupIDs string) string {
	return `{"id":"` + id + `","type":"group_rule","name":"Eng rule","status":"ACTIVE",
		"conditions":{"expression":{"type":"urn:okta:expression:1.0","value":"user.department==\"Eng\""}},
		"actions":{"assignUserToGroups":{"groupIds":[` + groupIDs + `]}}}`
}

func TestGetGroupRule(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, ruleJSON(srcRuleID, `"00gOTHER00000000009","`+srcGroupID+`"`))
	}), Options{NoRetries: true})
	got, err := r.GetGroupRule(context.Background(), srcRuleID, srcGroupID)
	if err != nil {
		t.Fatal(err)
	}
	if srv.reqs[0].Method != "GET" || srv.reqs[0].URL.Path != "/api/v1/groups/rules/"+srcRuleID {
		t.Errorf("request = %s %s", srv.reqs[0].Method, srv.reqs[0].URL.Path)
	}
	want := GroupRule{ID: srcRuleID, Name: "Eng rule", Status: "ACTIVE", Expression: `user.department=="Eng"`, TargetsGroup: true}
	if got != want {
		t.Errorf("got %+v", got)
	}
	out, _ := json.Marshal(got)
	if strings.Contains(string(out), "00gOTHER") {
		t.Errorf("leaks other target groups: %s", out)
	}

	// The rule no longer assigns this group; other fields stay.
	r = newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, ruleJSON(srcRuleID, `"00gOTHER00000000009"`))
	}), Options{NoRetries: true})
	if got, err = r.GetGroupRule(context.Background(), srcRuleID, srcGroupID); err != nil || got.TargetsGroup || got.Name == "" {
		t.Errorf("got %+v err %v", got, err)
	}
}

func TestGetGroupRuleSanitizesAndBoundsText(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, _ := json.Marshal(map[string]any{
			"id": srcRuleID, "name": "n\u001b[31m", "status": "ACTIVE",
			"conditions": map[string]any{"expression": map[string]any{"value": strings.Repeat("x", 5000)}},
		})
		writeJSON(w, 200, string(b))
	}), Options{NoRetries: true})
	got, err := r.GetGroupRule(context.Background(), srcRuleID, srcGroupID)
	if err != nil || strings.Contains(got.Name, "\x1b") || len([]rune(got.Expression)) != maxRuleTextRunes {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestGetGroupRuleErrors(t *testing.T) {
	notFound := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 404, oktaNotFound) }), Options{NoRetries: true})
	if _, err := notFound.GetGroupRule(context.Background(), srcRuleID, srcGroupID); !errors.Is(err, ErrNotFound) {
		t.Errorf("404: %v", err)
	}
	other := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, ruleJSON("0prOTHER00000000001", "")) }), Options{NoRetries: true})
	if _, err := other.GetGroupRule(context.Background(), srcRuleID, srcGroupID); !errors.Is(err, ErrAPI) {
		t.Errorf("id mismatch: %v", err)
	}
	noID := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, `{"name":"x"}`) }), Options{NoRetries: true})
	if _, err := noID.GetGroupRule(context.Background(), srcRuleID, srcGroupID); !errors.Is(err, ErrAPI) {
		t.Errorf("no id: %v", err)
	}
	denied := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 403, `{"errorCode":"E0000006","errorSummary":"secret"}`)
	}), Options{NoRetries: true})
	if _, err := denied.GetGroupRule(context.Background(), srcRuleID, srcGroupID); !errors.Is(err, ErrForbidden) || strings.Contains(err.Error(), "secret") {
		t.Errorf("403: %v", err)
	}
	for _, bad := range []string{"", "../x", "a b", "a/b"} {
		if _, err := denied.GetGroupRule(context.Background(), bad, srcGroupID); !errors.Is(err, ErrAPI) {
			t.Errorf("rule id %q accepted: %v", bad, err)
		}
	}
}

func TestGroupMembershipExhaustedOnlyOnFullTraversal(t *testing.T) {
	// One page, no next link, match present: the whole window was read.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets()))
	}), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest == nil || res.Latest.Ambiguous || !res.Exhausted {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestGroupMembershipMalformedNewerEventNeverHidesOlderMatch(t *testing.T) {
	older := membershipEvent("old", EventGroupMembershipAdd, "2026-04-01T10:00:00.000Z", "User", pairTargets(tRule(srcRuleID)))
	user := tUser(testUserID)
	cases := map[string]string{
		"no group target":                    user,
		"group without id":                   user + `,{"type":"UserGroup"}`,
		"group with bad id":                  user + `,{"id":"bad id","type":"UserGroup"}`,
		"target without type":                user + `,{"id":"` + srcGroupID + `"}`,
		"target without id":                  user + `,{"type":"GroupRule"}`,
		"group id under other":               user + `,{"id":"` + srcGroupID + `","type":"AppInstance"},{"id":"00gOTHER00000000009","type":"UserGroup"}`,
		"malformed beside valid other group": user + `,{"id":"00gOTHER00000000009","type":"UserGroup"},{"type":"UserGroup"}`,
	}
	for name, targets := range cases {
		t.Run(name, func(t *testing.T) {
			newer := membershipEvent("new", EventGroupMembershipRemove, "2026-04-05T10:00:00.000Z", "User", targets)
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", newer, older) }), Options{NoRetries: true})
			res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
			if err != nil {
				// failing closed is acceptable too
				if !errors.Is(err, ErrAPI) || res.Latest != nil {
					t.Fatalf("res=%+v err=%v", res, err)
				}
				return
			}
			if res.Latest == nil || !res.Latest.Ambiguous || res.Latest.RuleID != "" || res.Latest.EventType != EventGroupMembershipRemove {
				t.Fatalf("stale older evidence exposed or hidden: %+v", res.Latest)
			}
		})
	}
	// A newer event naming only valid unrelated groups is skipped.
	newer := membershipEvent("new", EventGroupMembershipRemove, "2026-04-05T10:00:00.000Z", "User", user+","+tGroup("00gOTHER00000000009")+","+`{"id":"0oaAPP","type":"AppInstance"}`)
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", newer, older) }), Options{NoRetries: true})
	res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
	if err != nil || res.Latest == nil || res.Latest.Ambiguous || res.Latest.RuleID != srcRuleID {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestGroupMembershipMalformedRuleBesideValidIsAmbiguous(t *testing.T) {
	for name, extra := range map[string][]string{
		"invalid rule id": {tRule(srcRuleID), tRule("bad id")},
		"rule no id":      {tRule(srcRuleID), `{"type":"GroupRule"}`},
	} {
		t.Run(name, func(t *testing.T) {
			ev := membershipEvent("a", EventGroupMembershipAdd, "2026-04-04T10:00:00.000Z", "User", pairTargets(extra...))
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", ev) }), Options{NoRetries: true})
			res, err := r.ListGroupMembershipEvents(context.Background(), testGroupQuery())
			if err != nil || res.Latest == nil || !res.Latest.Ambiguous || res.Latest.RuleID != "" {
				t.Fatalf("res=%+v err=%v", res, err)
			}
		})
	}
}
