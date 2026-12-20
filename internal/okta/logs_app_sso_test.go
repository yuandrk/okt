package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	ssoApp   = "0oaSsoApp0000000001"
	ssoUserA = "00uAAAAAAAAAAAAAAAAA"
	ssoUserB = "00uBBBBBBBBBBBBBBBBB"
	ssoOther = "00uOOOOOOOOOOOOOOOOO"
)

var ssoNow = time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

// ssoEvent builds one event published at ssoNow - age.
func ssoEvent(uuid, eventType, appID, actor string, age time.Duration) string {
	return fmt.Sprintf(`{"uuid":%q,"eventType":%q,"published":%q,
		"actor":{"id":%q,"alternateId":"secret@example.com","displayName":"Secret"},
		"client":{"ipAddress":"203.0.113.9"},
		"target":[{"id":%q,"type":"AppInstance","displayName":"App"}]}`,
		uuid, eventType, ssoNow.Add(-age).Format("2006-01-02T15:04:05.000Z"), actor, appID)
}

func ssoQuery(days int, users ...string) AppSSOQuery {
	set := map[string]struct{}{}
	for _, u := range users {
		set[u] = struct{}{}
	}
	return AppSSOQuery{AppID: ssoApp, Since: ssoNow.AddDate(0, 0, -days), Until: ssoNow, Users: set}
}

func TestScanAppSSOFilterWindowAndRetention(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		if i == 0 {
			logPage(w, "c1", ssoEvent("e1", EventTypeSSO, ssoApp, ssoUserA, time.Hour), ssoEvent("e2", EventTypeSSO, ssoApp, ssoOther, 2*time.Hour))
			return
		}
		logPage(w, "", ssoEvent("e3", EventTypeSSO, ssoApp, ssoUserA, 48*time.Hour), ssoEvent("e4", EventTypeSSO, ssoApp, ssoUserB, 49*time.Hour))
	}), Options{NoRetries: true})
	got, err := r.ScanAppSSO(context.Background(), ssoQuery(30, ssoUserA, ssoUserB))
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 2 {
		t.Fatalf("requests: %d", len(srv.reqs))
	}
	q0, q1 := srv.reqs[0].URL.Query(), srv.reqs[1].URL.Query()
	if want := `eventType eq "user.authentication.sso" and target.id eq "` + ssoApp + `"`; q0.Get("filter") != want || q1.Get("filter") != want {
		t.Errorf("filter: %q / %q", q0.Get("filter"), q1.Get("filter"))
	}
	if q0.Get("since") != "2026-04-10T12:00:00.000Z" || q0.Get("until") != "2026-05-10T12:00:00.000Z" || q0.Get("sortOrder") != "DESCENDING" || q0.Get("limit") != "1000" || q0.Get("after") != "" {
		t.Errorf("first page query: %v", q0)
	}
	if q1.Get("after") != "c1" || q1.Get("since") != "" || q1.Get("until") != q0.Get("until") || q1.Get("sortOrder") != "DESCENDING" {
		t.Errorf("second page query: %v", q1)
	}
	if !got.Complete || !got.EffectiveSince.Equal(ssoNow.AddDate(0, 0, -30)) || got.Events != 4 {
		t.Errorf("scan: %+v", got)
	}
	// Only assigned actors are kept, with their latest time.
	if len(got.LastSSO) != 2 || !got.LastSSO[ssoUserA].Equal(ssoNow.Add(-time.Hour)) || !got.LastSSO[ssoUserB].Equal(ssoNow.Add(-49*time.Hour)) {
		t.Errorf("last sso: %v", got.LastSSO)
	}
	if _, ok := got.LastSSO[ssoOther]; ok {
		t.Error("retained a user outside the assignment set")
	}
}

func TestScanAppSSOPageCapIsIncompleteNotAnError(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, fmt.Sprintf("c%d", i+1), ssoEvent(fmt.Sprintf("e%d", i), EventTypeSSO, ssoApp, ssoUserA, time.Duration(i+1)*time.Hour))
	}), Options{NoRetries: true})
	got, err := r.ScanAppSSO(context.Background(), ssoQuery(30, ssoUserA, ssoUserB))
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != MaxAppSSOPages || got.Complete || got.Events != MaxAppSSOPages {
		t.Fatalf("requests=%d scan=%+v", len(srv.reqs), got)
	}
	if want := ssoNow.Add(-time.Duration(MaxAppSSOPages) * time.Hour); !got.EffectiveSince.Equal(want) {
		t.Errorf("effective_since = %v, want %v", got.EffectiveSince, want)
	}
	if _, ok := got.LastSSO[ssoUserB]; ok || !got.LastSSO[ssoUserA].Equal(ssoNow.Add(-time.Hour)) {
		t.Errorf("last sso: %v", got.LastSSO)
	}
}

func TestScanAppSSORejectsBadEvents(t *testing.T) {
	good := ssoEvent("g", EventTypeSSO, ssoApp, ssoUserA, time.Hour)
	for name, events := range map[string][]string{
		"foreign event type": {ssoEvent("e", "user.session.start", ssoApp, ssoUserA, time.Hour)},
		"wrong target":       {ssoEvent("e", EventTypeSSO, "0oaOtherApp00000001", ssoUserA, time.Hour)},
		"before window":      {ssoEvent("e", EventTypeSSO, ssoApp, ssoUserA, 31*24*time.Hour)},
		"after window":       {ssoEvent("e", EventTypeSSO, ssoApp, ssoUserA, -time.Hour)},
		"wrong order":        {good, ssoEvent("e", EventTypeSSO, ssoApp, ssoUserA, 2*time.Hour), ssoEvent("f", EventTypeSSO, ssoApp, ssoUserA, time.Hour+time.Minute)},
		"duplicate uuid":     {good, ssoEvent("g", EventTypeSSO, ssoApp, ssoUserA, 2*time.Hour)},
		"no uuid":            {strings.Replace(good, `"uuid":"g"`, `"uuid":""`, 1)},
		"no published":       {strings.Replace(good, `"published"`, `"x"`, 1)},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", events...) }), Options{NoRetries: true})
		got, err := r.ScanAppSSO(context.Background(), ssoQuery(30, ssoUserA))
		if !errors.Is(err, ErrAPI) || got.LastSSO != nil {
			t.Errorf("%s: scan=%+v err=%v", name, got, err)
		}
	}
}

func TestScanAppSSOCursorAndQueryValidation(t *testing.T) {
	// A repeated cursor fails closed.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "same") }), Options{NoRetries: true})
	if _, err := r.ScanAppSSO(context.Background(), ssoQuery(30, ssoUserA)); !errors.Is(err, ErrAPI) {
		t.Errorf("repeated cursor: %v", err)
	}
	// A server error returns no data.
	r = newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 500, `{}`) }), Options{NoRetries: true})
	if got, err := r.ScanAppSSO(context.Background(), ssoQuery(30, ssoUserA)); !errors.Is(err, ErrAPI) || got.LastSSO != nil {
		t.Errorf("500: %+v %v", got, err)
	}
	var srv logServer
	r = newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	for name, mod := range map[string]func(*AppSSOQuery){
		"bad app":   func(q *AppSSOQuery) { q.AppID = "a/b" },
		"empty app": func(q *AppSSOQuery) { q.AppID = "" },
		"too long":  func(q *AppSSOQuery) { q.Since = q.Until.AddDate(0, 0, -91) },
		"reversed":  func(q *AppSSOQuery) { q.Since = q.Until.Add(time.Hour) },
		"too many user": func(q *AppSSOQuery) {
			q.Users = map[string]struct{}{}
			for i := 0; i <= MaxAppSSOUsers; i++ {
				q.Users[fmt.Sprint(i)] = struct{}{}
			}
		},
	} {
		q := ssoQuery(30, ssoUserA)
		mod(&q)
		if _, err := r.ScanAppSSO(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(srv.reqs) != 0 {
		t.Errorf("invalid queries sent %d requests", len(srv.reqs))
	}
	// An app ID with a quote is escaped in the filter, never ends the literal.
	if got := appSSOFilter(`0oa"x`); !strings.HasSuffix(got, `target.id eq "0oa\"x"`) {
		t.Errorf("filter: %s", got)
	}
}

func TestScanAppSSOEmptyWindowIsComplete(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	got, err := r.ScanAppSSO(context.Background(), ssoQuery(90, ssoUserA))
	if err != nil || !got.Complete || len(got.LastSSO) != 0 || got.LastSSO == nil {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListAppUsersAssignedAt(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, `[{"id":"00u1","scope":"USER","created":"2026-05-01T10:00:00.000Z","_embedded":{"user":{"status":"ACTIVE","profile":{"login":"a@example.com"}}}},
		{"id":"00u2","scope":"GROUP","_embedded":{"user":{"status":"ACTIVE","profile":{"login":"b@example.com"}}}}]`)
	}), Options{NoRetries: true})
	got, err := r.ListAppUsers(context.Background(), "0oa1", "", 5)
	if err != nil || len(got.Users) != 2 || !got.Users[0].AssignedAt.Equal(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)) || !got.Users[1].AssignedAt.IsZero() {
		t.Fatalf("%+v %v", got, err)
	}
}
