package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testUserID = "00uAbCdEfGhIjKlMnOp1" // 20 chars, case-sensitive

var (
	logUntil = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	logSince = logUntil.Add(-24 * time.Hour)
)

const (
	failurePairFilter = `eventType eq "user.session.start" and outcome.result eq "FAILURE"`
	denyPairFilter    = `eventType eq "policy.evaluate_sign_on" and outcome.result eq "DENY"`
	bothPairsFilter   = `((` + failurePairFilter + `) or (` + denyPairFilter + `))`
)

func testLogQuery(actor string, limit int) SessionFailuresQuery {
	return SessionFailuresQuery{Actor: actor, Since: logSince, Until: logUntil, Limit: limit}
}

// logServer records every request of a fake System Log and answers with
// respond(callIndex, request).
type logServer struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *logServer) handler(respond func(i int, w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r)
		i := len(s.reqs) - 1
		s.mu.Unlock()
		respond(i, w, r)
	})
}

// logEventJSON is one synthetic event with plenty of fields we must NOT expose.
func logEventJSON(n int, reason string) string {
	r, _ := json.Marshal(reason)
	return fmt.Sprintf(`{"uuid":"secret-uuid-%[1]d","eventType":"user.session.start","displayMessage":"secret-display",
		"published":"2026-05-02T10:%02[1]d:00.123Z","severity":"WARN",
		"actor":{"id":"`+testUserID+`","alternateId":"alice@example.com","displayName":"Secret Name"},
		"client":{"ipAddress":"203.0.113.9","userAgent":{"rawUserAgent":"secret-ua"}},
		"request":{"ipChain":[{"ip":"203.0.113.9"}]},
		"debugContext":{"debugData":{"requestUri":"/secret-uri"}},
		"outcome":{"result":"FAILURE","reason":%[2]s}}`, n, string(r))
}

func logPage(w http.ResponseWriter, next string, events ...string) {
	if next != "" {
		w.Header().Add("Link", `</api/v1/logs?after=`+next+`&limit=1>; rel="next"`)
	}
	writeJSON(w, 200, "["+strings.Join(events, ",")+"]")
}

func TestSessionFailuresRequestShape(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", logEventJSON(5, "INVALID_CREDENTIALS"), logEventJSON(4, ""))
	}), Options{NoRetries: true})

	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 20))
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != 1 {
		t.Fatalf("requests = %d", len(srv.reqs))
	}
	req := srv.reqs[0]
	q := req.URL.Query()
	if req.Method != "GET" || req.URL.Path != "/api/v1/logs" {
		t.Errorf("request = %s %s", req.Method, req.URL.Path)
	}
	wantFilter := bothPairsFilter + ` and actor.alternateId eq "alice@example.com"`
	want := map[string]string{
		"filter":    wantFilter,
		"since":     "2026-05-01T12:00:00.000Z",
		"until":     "2026-05-02T12:00:00.000Z",
		"sortOrder": "DESCENDING",
		"limit":     "21", // limit + lookahead
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	for _, k := range []string{"q", "after"} {
		if _, ok := q[k]; ok {
			t.Errorf("unexpected param %s", k)
		}
	}
	wantEvents := []SessionFailureEvent{
		{ID: "secret-uuid-5", Published: "2026-05-02T10:05:00.123Z", EventType: "user.session.start", Outcome: "FAILURE", Reason: "INVALID_CREDENTIALS"},
		{ID: "secret-uuid-4", Published: "2026-05-02T10:04:00.123Z", EventType: "user.session.start", Outcome: "FAILURE"},
	}
	if res.Truncated || len(res.Events) != 2 || res.Events[0] != wantEvents[0] || res.Events[1] != wantEvents[1] {
		t.Errorf("result = %+v", res)
	}
	out, _ := json.Marshal(res)
	for _, leak := range []string{"secret", "203.0.113.9", "uuid"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("result leaks %q: %s", leak, out)
		}
	}
}

func TestSessionFailuresTrickyActorIsQuoted(t *testing.T) {
	actor := `a"b\c") or actor.id pr or (eventType eq "x`
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	if _, err := r.ListSessionStartFailures(context.Background(), testLogQuery(actor, 5)); err != nil {
		t.Fatal(err)
	}
	quoted := `"a\"b\\c\") or actor.id pr or (eventType eq \"x"`
	want := bothPairsFilter + ` and actor.alternateId eq ` + quoted
	if got := srv.reqs[0].URL.Query().Get("filter"); got != want {
		t.Errorf("filter = %s\nwant     %s", got, want)
	}
}

func TestValidateActor(t *testing.T) {
	for _, bad := range []string{"", "  ", " a", "a ", "a\nb", "a\x00b", "a\x1b[31m", "a\u202eb", "a\u0085b", "a\xffb", "a\tb", strings.Repeat("x", MaxActorLen+1)} {
		if err := ValidateActor(bad); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	if err := ValidateActor("secret\n-actor"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error echoes actor: %v", err)
	}
	for _, ok := range []string{"alice@example.com", "00u1abcd2EFGH3ij4k5", "o'brien+x@example.com", "ünïcode@example.com", `q"uote`} {
		if err := ValidateActor(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
}

func TestSessionFailuresInvalidQueriesSendNothing(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	bad := []SessionFailuresQuery{
		testLogQuery("", 5),
		testLogQuery("a\nb", 5),
		testLogQuery("alice@example.com", 0),
		testLogQuery("alice@example.com", MaxLogLimit+1),
		{Actor: "a", Since: logUntil, Until: logUntil, Limit: 5},
		{Actor: "a", Since: logUntil.Add(time.Hour), Until: logUntil, Limit: 5},
		{Actor: "a", Since: logUntil.Add(-MaxLogWindow - time.Second), Until: logUntil, Limit: 5},
		{Actor: "a", Limit: 5},
	}
	for i, q := range bad {
		if _, err := r.ListSessionStartFailures(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("case %d: err = %v", i, err)
		}
	}
	if len(srv.reqs) != 0 {
		t.Errorf("requests sent: %d", len(srv.reqs))
	}
	// The maximum window and limit are accepted.
	q := SessionFailuresQuery{Actor: "alice@example.com", Since: logUntil.Add(-MaxLogWindow), Until: logUntil, Limit: MaxLogLimit}
	if _, err := r.ListSessionStartFailures(context.Background(), q); err != nil {
		t.Errorf("max bounds: %v", err)
	}
}

func TestSessionFailuresBoundedPagination(t *testing.T) {
	// limit 3 => want 4. Page 1 has 1 event, page 2 has 1, page 3 has 3
	// (the server could give more): requests must shrink to what is missing
	// and stop as soon as the lookahead exists.
	var srv logServer
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		switch i {
		case 0:
			logPage(w, "c1", logEventJSON(9, ""))
		case 1:
			logPage(w, "c2", logEventJSON(8, ""))
		case 2:
			logPage(w, "c3", logEventJSON(7, ""), logEventJSON(6, "LOCKED_OUT"))
		default:
			t.Errorf("unexpected request %d", i)
			logPage(w, "")
		}
	}), Options{NoRetries: true})

	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 3))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Events) != 3 || res.Events[2].Published != "2026-05-02T10:07:00.123Z" {
		t.Errorf("result = %+v", res)
	}
	if len(srv.reqs) != 3 {
		t.Fatalf("requests = %d, want 3", len(srv.reqs))
	}
	wantLimit := []string{"4", "3", "2"}
	wantAfter := []string{"", "c1", "c2"}
	first := srv.reqs[0].URL.Query()
	for i, req := range srv.reqs {
		q := req.URL.Query()
		if q.Get("limit") != wantLimit[i] || q.Get("after") != wantAfter[i] {
			t.Errorf("request %d: limit=%q after=%q", i, q.Get("limit"), q.Get("after"))
		}
		// since and after are mutually exclusive: since only on page one.
		_, hasSince := q["since"]
		if hasSince != (i == 0) {
			t.Errorf("request %d: since present = %v", i, hasSince)
		}
		if first.Get("since") != "2026-05-01T12:00:00.000Z" {
			t.Errorf("first since = %q", first.Get("since"))
		}
		for _, k := range []string{"filter", "until", "sortOrder"} {
			if q.Get(k) != first.Get(k) {
				t.Errorf("request %d: %s changed", i, k)
			}
		}
	}
}

func TestSessionFailuresExactLimitVersusOver(t *testing.T) {
	serve := func(n int) *SDKReader {
		return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			lim, _ := strconv.Atoi(req.URL.Query().Get("limit"))
			var evs []string
			for i := 0; i < n && i < lim; i++ {
				evs = append(evs, logEventJSON(50-i, ""))
			}
			// A next link is advertised even though the data ended: open-ended
			// Okta queries do this.
			logPage(w, "more", evs...)
		}), Options{NoRetries: true})
	}
	// Exactly limit events, then an empty page without link: not truncated.
	var n atomicInt
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if n.inc() == 1 {
			logPage(w, "c1", logEventJSON(3, ""), logEventJSON(2, ""))
			return
		}
		logPage(w, "")
	}), Options{NoRetries: true})
	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 2))
	if err != nil || res.Truncated || len(res.Events) != 2 {
		t.Errorf("exact: %+v %v", res, err)
	}
	// More than limit: truncated, exactly limit returned.
	res, err = serve(30).ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 2))
	if err != nil || !res.Truncated || len(res.Events) != 2 {
		t.Errorf("over: %+v %v", res, err)
	}
	// Nothing at all: empty, never nil.
	r = newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	res, err = r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 2))
	if err != nil || res.Truncated || len(res.Events) != 0 {
		t.Errorf("empty: %+v %v", res, err)
	}
}

type atomicInt struct {
	mu sync.Mutex
	n  int
}

func (a *atomicInt) inc() int { a.mu.Lock(); defer a.mu.Unlock(); a.n++; return a.n }

func TestSessionFailuresPaginationFailsClosed(t *testing.T) {
	cases := map[string]func(i int, w http.ResponseWriter){
		"repeated cursor": func(i int, w http.ResponseWriter) { logPage(w, "same", logEventJSON(50-i, "")) },
		"malformed link": func(i int, w http.ResponseWriter) {
			w.Header().Add("Link", `</api/v1/logs?limit=1>; rel="next"`)
			writeJSON(w, 200, "["+logEventJSON(1, "")+"]")
		},
		"page failure after data": func(i int, w http.ResponseWriter) {
			if i == 0 {
				logPage(w, "c1", logEventJSON(1, ""))
				return
			}
			writeJSON(w, 500, `{"errorCode":"E0000009"}`)
		},
		"duplicate id in lookahead": func(i int, w http.ResponseWriter) {
			logPage(w, "", logEventJSON(5, ""), logEventJSON(4, ""), strings.Replace(logEventJSON(3, ""), "secret-uuid-3", "secret-uuid-5", 1))
		},
		"duplicate id across pages": func(i int, w http.ResponseWriter) {
			if i == 0 {
				logPage(w, "c1", logEventJSON(5, ""))
				return
			}
			logPage(w, "", strings.Replace(logEventJSON(4, ""), "secret-uuid-4", "secret-uuid-5", 1))
		},
		"missing id": func(i int, w http.ResponseWriter) {
			logPage(w, "", strings.Replace(logEventJSON(5, ""), `"uuid"`, `"x"`, 1))
		},
		"empty id": func(i int, w http.ResponseWriter) {
			logPage(w, "", strings.Replace(logEventJSON(5, ""), "secret-uuid-5", "", 1))
		},
		"oversized page": func(i int, w http.ResponseWriter) {
			logPage(w, "", logEventJSON(5, ""), logEventJSON(4, ""), logEventJSON(3, ""), logEventJSON(2, ""), logEventJSON(1, ""))
		},
		"event of another type": func(i int, w http.ResponseWriter) {
			logPage(w, "", logEventJSON(2, ""), strings.Replace(logEventJSON(1, ""), "user.session.start", "user.session.end", 1))
		},
		"event not a failure": func(i int, w http.ResponseWriter) {
			logPage(w, "", strings.Replace(logEventJSON(2, ""), `"FAILURE"`, `"SUCCESS"`, 1))
		},
		"event without published": func(i int, w http.ResponseWriter) {
			logPage(w, "", strings.Replace(logEventJSON(2, ""), `"published"`, `"x"`, 1))
		},
	}
	for name, respond := range cases {
		t.Run(name, func(t *testing.T) {
			var srv logServer
			r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) { respond(i, w) }), Options{NoRetries: true})
			res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 3))
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 || res.Truncated {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if len(srv.reqs) > maxLogPages {
				t.Errorf("requests = %d", len(srv.reqs))
			}
			for _, leak := range []string{"same", "after=", "c1"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestSessionFailuresHTTPErrors(t *testing.T) {
	cases := []struct {
		status int
		want   error
	}{
		{401, ErrUnauthorized}, {403, ErrForbidden}, {404, ErrNotFound}, {429, ErrRateLimited},
		{400, ErrAPI}, {500, ErrAPI},
	}
	for _, c := range cases {
		t.Run(strconv.Itoa(c.status), func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Unix(), 10))
				writeJSON(w, c.status, `{"errorCode":"E0000031","errorSummary":"Invalid filter secret-actor@example.com"}`)
			}), Options{NoRetries: true})
			res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("secret-actor@example.com", 3))
			if !errors.Is(err, c.want) || len(res.Events) != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			var ae *APIError
			if !errors.As(err, &ae) || ae.OktaCode != "" || ae.StatusCode != c.status {
				t.Errorf("err = %#v", err)
			}
			for _, leak := range []string{"secret-actor", "filter", "example.com", "Invalid", "E0000031"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestSessionFailuresTransportErrorIsSanitized(t *testing.T) {
	// A transport whose errors echo the full request URL, like net/http's.
	r, err0 := NewSDKReader(testOrgURL, fakeToken, Options{NoRetries: true, HTTPClient: &http.Client{Transport: urlEchoTransport{}}})
	if err0 != nil {
		t.Fatal(err0)
	}
	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("secret-actor@example.com", 3))
	if !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	for _, leak := range []string{"secret-actor", "filter", "api/v1", "example.com", "https", "since", "EOF"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestSessionFailuresContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	_, err := r.ListSessionStartFailures(ctx, testLogQuery("alice@example.com", 3))
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestSanitizeReason(t *testing.T) {
	cases := map[string]string{
		"INVALID_CREDENTIALS":    "INVALID_CREDENTIALS",
		"a\x1b[31mred\x1b[0m":    "a?[31mred?[0m",
		"line1\nline2\r\x00":     "line1?line2??",
		"bidi\u202eevil":         "bidi?evil",
		"c1\u009bcsi":            "c1?csi",
		"bad\xffutf8":            "bad?utf8",
		"zero\u200bwidth":        "zero?width",
		"ünïcode ok":             "ünïcode ok",
		strings.Repeat("x", 300): strings.Repeat("x", maxReasonRunes),
	}
	for in, want := range cases {
		if got := sanitizeReason(in); got != want {
			t.Errorf("sanitizeReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSessionFailuresReasonIsSanitizedEndToEnd(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", logEventJSON(1, "bad\x1b]0;title\x07reason"))
	}), Options{NoRetries: true})
	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 3))
	if err != nil || len(res.Events) != 1 {
		t.Fatal(res, err)
	}
	if got := res.Events[0].Reason; got != "bad?]0;title?reason" {
		t.Errorf("reason = %q", got)
	}
}

type urlEchoTransport struct{}

func (urlEchoTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("Get %q: dial tcp: connection refused", req.URL.String())
}

func TestSessionFailuresRowValidation(t *testing.T) {
	swap := func(ev, old, new string) string { return strings.Replace(ev, old, new, 1) }
	ok := func(n int) string { return logEventJSON(n, "") }
	cases := map[string][]string{
		"other actor":              {swap(ok(5), `"id":"`+testUserID+`","alternateId":"alice@example.com"`, `"id":"00uZZZZZZZZZZZZZZZZ9","alternateId":"mallory@example.com"`)},
		"missing actor":            {swap(ok(5), `"actor"`, `"actorx"`)},
		"other actor in lookahead": {ok(5), ok(4), swap(ok(3), `"id":"`+testUserID+`","alternateId":"alice@example.com"`, `"id":"00uZZZZZZZZZZZZZZZZ9","alternateId":"mallory@example.com"`)},
		"before since":             {swap(ok(5), `2026-05-02T10:05:00.123Z`, `2026-05-01T11:59:59.999Z`)},
		"after until":              {swap(ok(5), `2026-05-02T10:05:00.123Z`, `2026-05-02T12:00:00.001Z`)},
		"increasing across rows":   {ok(4), ok(5)},
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 2))
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 || res.Truncated {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			for _, leak := range []string{"mallory", "alice", "00uZZZZZZZZZZZZZZZZ9", "2026-05"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestSessionFailuresRowValidationAcrossPages(t *testing.T) {
	pages := map[string][][]string{
		"increasing across pages": {{logEventJSON(5, "")}, {logEventJSON(6, "")}},
		"actor mismatch page two": {{logEventJSON(5, "")}, {strings.Replace(logEventJSON(4, ""), `"id":"`+testUserID+`"`, `"id":"00uZZZZZZZZZZZZZZZZ9"`, 1)}},
	}
	for name, pg := range pages {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Query().Get("after") == "" {
					logPage(w, "c1", pg[0]...)
				} else {
					logPage(w, "", pg[1]...)
				}
			}), Options{NoRetries: true})
			// Querying by id: the page-two row has another id and login alice, so it is foreign.
			_, err := r.ListSessionStartFailures(context.Background(), testLogQuery(testUserID, 5))
			if !errors.Is(err, ErrAPI) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestSessionFailuresActorMatching(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", logEventJSON(5, ""), logEventJSON(4, ""))
	}), Options{NoRetries: true})
	// An ID matches actor.id exactly; a login matches alternateId, any case.
	for _, actor := range []string{testUserID, "alice@example.com", "ALICE@Example.com"} {
		res, err := r.ListSessionStartFailures(context.Background(), testLogQuery(actor, 5))
		if err != nil || len(res.Events) != 2 {
			t.Errorf("%s: res=%+v err=%v", actor, res, err)
		}
	}
	// IDs are opaque and case-sensitive: a case-only difference is another
	// actor (a collision), even though the login would have matched.
	for _, actor := range []string{strings.ToLower(testUserID), strings.ToUpper(testUserID)} {
		res, err := r.ListSessionStartFailures(context.Background(), testLogQuery(actor, 5))
		if !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
			t.Errorf("%s: res=%+v err=%v", actor, res, err)
		}
	}
	// An ID-shaped query is not matched against alternateId, nor a login
	// against actor.id.
	swapped := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", strings.Replace(logEventJSON(5, ""), `"alternateId":"alice@example.com"`, `"alternateId":"`+testUserID+`"`, 1))
	}), Options{NoRetries: true})
	if _, err := swapped.ListSessionStartFailures(context.Background(), testLogQuery("00uOtherOtherOther12", 5)); !errors.Is(err, ErrAPI) {
		t.Errorf("err = %v", err)
	}
}

func TestSessionFailuresIDQueryFiltersOnActorIDOnly(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	if _, err := r.ListSessionStartFailures(context.Background(), testLogQuery(testUserID, 5)); err != nil {
		t.Fatal(err)
	}
	want := bothPairsFilter + ` and actor.id eq "` + testUserID + `"`
	if got := srv.reqs[0].URL.Query().Get("filter"); got != want {
		t.Errorf("filter = %s", got)
	}
}

func TestIsOktaUserID(t *testing.T) {
	for in, want := range map[string]bool{
		testUserID: true, "00u1abcd2EFGH3ij4k5L": true,
		"00u1abcd2EFGH3ij4k5": false, "00u1abcd2EFGH3ij4k5LL": false, "00U1abcd2EFGH3ij4k5L": false,
		"01u1abcd2EFGH3ij4k5L": false, "00u1abcd2EFGH3ij4k5@": false, "alice@example.com": false, "": false,
	} {
		if got := IsOktaUserID(in); got != want {
			t.Errorf("IsOktaUserID(%q) = %v", in, got)
		}
	}
}

func TestSessionFailuresPageBudget(t *testing.T) {
	cases := map[string]func(i int) []string{
		"empty pages":      func(int) []string { return nil },
		"one event a page": func(i int) []string { return []string{logEventJSON(50-i, "")} },
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			var srv logServer
			r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
				logPage(w, "c"+strconv.Itoa(i), evs(i)...)
			}), Options{NoRetries: true})
			res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 100))
			if !errors.Is(err, ErrLogPageBudget) || errors.Is(err, ErrAPI) || len(res.Events) != 0 || res.Truncated {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if len(srv.reqs) != maxLogPages {
				t.Errorf("requests = %d, want %d", len(srv.reqs), maxLogPages)
			}
			if strings.Contains(err.Error(), "after") || strings.Contains(err.Error(), "c1") {
				t.Errorf("error leaks cursor: %v", err)
			}
		})
	}
}

type errTransport struct{ err func(*http.Request) error }

func (e errTransport) RoundTrip(req *http.Request) (*http.Response, error) { return nil, e.err(req) }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestSessionFailuresContextErrorsAreDistinguishedAndSanitized(t *testing.T) {
	cases := []struct {
		name string
		err  func(*http.Request) error
		want error
	}{
		{"deadline", func(r *http.Request) error {
			return &url.Error{Op: "Get", URL: r.URL.String(), Err: context.DeadlineExceeded}
		}, context.DeadlineExceeded},
		{"canceled", func(r *http.Request) error { return &url.Error{Op: "Get", URL: r.URL.String(), Err: context.Canceled} }, context.Canceled},
		{"net timeout", func(r *http.Request) error { return &url.Error{Op: "Get", URL: r.URL.String(), Err: timeoutErr{}} }, context.DeadlineExceeded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := NewSDKReader(testOrgURL, fakeToken, Options{NoRetries: true, HTTPClient: &http.Client{Transport: errTransport{c.err}}})
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("secret-actor@example.com", 3))
			if !errors.Is(err, c.want) || errors.Is(err, ErrAPI) || len(res.Events) != 0 {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			for _, leak := range []string{"secret-actor", "filter", "api/v1", "example.com", "https", "since"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestSessionFailuresTimeoutWordsDoNotMisclassify(t *testing.T) {
	// 1. A 403 whose body talks about timeouts stays FORBIDDEN.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 403, `{"errorCode":"E0000006","errorSummary":"context deadline exceeded: i/o timeout, Client.Timeout"}`)
	}), Options{NoRetries: true})
	_, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 3))
	if !errors.Is(err, ErrForbidden) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("403 err = %v", err)
	}
	// 2. An unrelated transport failure whose URL holds an actor full of
	// timeout words is a plain API error, not a deadline or cancellation.
	for _, cause := range []string{"connection refused", "tls: bad certificate", "no such host"} {
		tr := errTransport{func(req *http.Request) error { return fmt.Errorf("Get %q: %s", req.URL.String(), cause) }}
		rd, nerr := NewSDKReader(testOrgURL, fakeToken, Options{NoRetries: true, HTTPClient: &http.Client{Transport: tr}})
		if nerr != nil {
			t.Fatal(nerr)
		}
		actor := "timeout@example.com"
		_, err = rd.ListSessionStartFailures(context.Background(), testLogQuery(actor, 3))
		if !errors.Is(err, ErrAPI) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v", cause, err)
		}
		if strings.Contains(err.Error(), "timeout") {
			t.Errorf("error leaks actor: %v", err)
		}
	}
}

func detailsEventJSON(extra string) string {
	return `{"uuid":"secret-uuid-1","eventType":"user.session.start","displayMessage":"secret-display",
		"published":"2026-05-02T10:01:00.123Z","severity":"WARN",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com","displayName":"Secret Name"},
		"authenticationContext":{"externalSessionId":"secret-session","rootSessionId":"secret-root"},
		"transaction":{"id":"tx-123","type":"WEB","detail":{"secret":"x"}},
		"target":[{"id":"a1","type":"AuthenticatorEnrollment","displayName":"Password"},
			{"id":"a2","type":"AuthenticatorEnrollment","displayName":"Okta Verify"},
			{"id":"a3","type":"AuthenticatorEnrollment","displayName":"Okta Verify"},
			{"id":"0oaAPP","type":"AppInstance","displayName":"Okta Dashboard"},
			{"id":"u1","type":"User","displayName":"Secret Name"}],
		"client":{"ipAddress":"203.0.113.9","userAgent":{"browser":"SAFARI","os":"Mac OS X","rawUserAgent":"secret-ua"},
			"geographicalContext":{"city":"Leeds","state":"England","country":"United Kingdom","postalCode":"LS1","geolocation":{"lat":53.8,"lon":-1.5}}},
		"request":{"ipChain":[{"ip":"198.51.100.7"}]},
		"debugContext":{"debugData":{"requestUri":"/secret-uri"}},
		"outcome":{"result":"FAILURE","reason":"INVALID_CREDENTIALS"}` + extra + `}`
}

func detailsFor(t *testing.T, ev string, details bool) SessionFailureEvent {
	t.Helper()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", ev)
	}), Options{NoRetries: true})
	q := testLogQuery("alice@example.com", 3)
	q.Details = details
	res, err := r.ListSessionStartFailures(context.Background(), q)
	if err != nil || len(res.Events) != 1 {
		t.Fatal(res, err)
	}
	return res.Events[0]
}

func TestSessionFailuresDetailsAllowlist(t *testing.T) {
	off := detailsFor(t, detailsEventJSON(""), false)
	if off.Details != nil {
		t.Fatalf("details without flag: %+v", off.Details)
	}
	on := detailsFor(t, detailsEventJSON(""), true)
	want := &EventDetails{
		TransactionID: "tx-123", TransactionType: "WEB",
		Authenticators: []string{"Okta Verify", "Password"},
		App:            &AppDetails{Name: "Okta Dashboard", ID: "0oaAPP"},
		Client:         &ClientDetails{Browser: "SAFARI", OS: "Mac OS X", IP: "203.0.113.9", City: "Leeds", State: "England", Country: "United Kingdom"},
	}
	if !reflect.DeepEqual(on.Details, want) {
		t.Errorf("details = %+v", on.Details)
	}
	for _, ev := range []SessionFailureEvent{off, on} {
		b, _ := json.Marshal(ev)
		for _, bad := range []string{"secret", "53.8", "-1.5", "LS1", "198.51.100.7", "rawUserAgent", "Secret Name"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("leaked %q in %s", bad, b)
			}
		}
	}
}

func TestSessionFailuresDetailsMissingFields(t *testing.T) {
	ev := `{"uuid":"u","eventType":"user.session.start","published":"2026-05-02T10:01:00.123Z",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"FAILURE"}}`
	got := detailsFor(t, ev, true)
	if got.Details == nil || !reflect.DeepEqual(*got.Details, EventDetails{}) {
		t.Fatalf("details = %+v", got.Details)
	}
	b, _ := json.Marshal(got)
	if !strings.Contains(string(b), `"details":{}`) {
		t.Errorf("json = %s", b)
	}
}

func TestSessionFailuresDetailsHostileStrings(t *testing.T) {
	long := strings.Repeat("x", 500)
	ev := `{"uuid":"u","eventType":"user.session.start","published":"2026-05-02T10:01:00.123Z",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"FAILURE"},
		"transaction":{"id":"t\u001b[31mx","type":"W\u202eEB"},
		"target":[{"type":"AuthenticatorEnrollment","displayName":"Pass\nword"},{"type":"AppInstance","displayName":"` + long + `","id":"i\u0007d"}],
		"client":{"ipAddress":"not-an-ip","userAgent":{"browser":"S\u001b]0;x\u0007","os":"  "},
			"geographicalContext":{"city":"` + long + `"}}}`
	d := detailsFor(t, ev, true).Details
	if d.TransactionID != "t?[31mx" || d.TransactionType != "W?EB" {
		t.Errorf("tx = %q %q", d.TransactionID, d.TransactionType)
	}
	if !reflect.DeepEqual(d.Authenticators, []string{"Pass?word"}) {
		t.Errorf("auth = %q", d.Authenticators)
	}
	if d.App == nil || d.App.Name != strings.Repeat("x", 100) || d.App.ID != "i?d" {
		t.Errorf("app = %+v", d.App)
	}
	if d.Client == nil || d.Client.IP != "" || d.Client.Browser != "S?]0;x?" || d.Client.OS != "" || d.Client.City != strings.Repeat("x", 100) {
		t.Errorf("client = %+v", d.Client)
	}
}

// denyEventJSON is a synthetic policy.evaluate_sign_on DENY event.
func denyEventJSON(n int, extra string) string {
	return fmt.Sprintf(`{"uuid":"deny-uuid-%[1]d","eventType":"policy.evaluate_sign_on","displayMessage":"secret-display",
		"published":"2026-05-02T10:%02[1]d:00.123Z",
		"actor":{"id":"`+testUserID+`","alternateId":"alice@example.com"},
		"debugContext":{"debugData":{"requestUri":"/secret-uri"}},
		"target":[{"id":"p1","type":"PolicyEntity","displayName":"Corp sign-on policy"},
			{"id":"r1","type":"PolicyRule","displayName":"Block unknown networks"},
			{"id":"r2","type":"PolicyRule","displayName":"Block unknown networks"},
			{"id":"u1","type":"User","displayName":"Secret Name"}],
		"outcome":{"result":"DENY","reason":"Sign-on policy evaluation resulted in DENY"}%s}`, n, extra)
}

func TestSessionFailuresOutcomeFilters(t *testing.T) {
	for outcome, want := range map[string]string{
		"":             bothPairsFilter,
		OutcomeAll:     bothPairsFilter,
		OutcomeFailure: failurePairFilter,
		OutcomeDeny:    denyPairFilter,
	} {
		var srv logServer
		r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
		q := testLogQuery("alice@example.com", 5)
		q.Outcome = outcome
		if _, err := r.ListSessionStartFailures(context.Background(), q); err != nil {
			t.Fatal(err)
		}
		if got := srv.reqs[0].URL.Query().Get("filter"); got != want+` and actor.alternateId eq "alice@example.com"` {
			t.Errorf("outcome %q: filter = %s", outcome, got)
		}
	}
	// Unknown selector sends nothing.
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
	q := testLogQuery("alice@example.com", 5)
	q.Outcome = "allow"
	if _, err := r.ListSessionStartFailures(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) || len(srv.reqs) != 0 {
		t.Errorf("err = %v, requests = %d", err, len(srv.reqs))
	}
}

func TestSessionFailuresMixedFailureAndDeny(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", denyEventJSON(9, ""), logEventJSON(8, "INVALID_CREDENTIALS"))
	}), Options{NoRetries: true})
	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 5))
	if err != nil || len(res.Events) != 2 {
		t.Fatal(res, err)
	}
	if e := res.Events[0]; e.EventType != "policy.evaluate_sign_on" || e.Outcome != "DENY" || e.Details != nil {
		t.Errorf("deny = %+v", e)
	}
	if e := res.Events[1]; e.EventType != "user.session.start" || e.Outcome != "FAILURE" {
		t.Errorf("failure = %+v", e)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "Corp sign-on") {
		t.Errorf("leak without --details: %s", b)
	}
}

func TestSessionFailuresRejectsNonAllowlistedPairs(t *testing.T) {
	swap := func(ev, old, new string) string { return strings.Replace(ev, old, new, 1) }
	cases := map[string]struct {
		outcome string
		events  []string
	}{
		"session start DENY":          {"", []string{swap(logEventJSON(5, ""), `"FAILURE"`, `"DENY"`)}},
		"policy event FAILURE":        {"", []string{swap(denyEventJSON(5, ""), `"DENY"`, `"FAILURE"`)}},
		"policy event ALLOW":          {"", []string{swap(denyEventJSON(5, ""), `"DENY"`, `"ALLOW"`)}},
		"policy event CHALLENGE":      {"", []string{swap(denyEventJSON(5, ""), `"DENY"`, `"CHALLENGE"`)}},
		"unlisted event type":         {"", []string{swap(denyEventJSON(5, ""), "policy.evaluate_sign_on", "user.authentication.sso")}},
		"deny when failure requested": {OutcomeFailure, []string{denyEventJSON(5, "")}},
		"failure when deny requested": {OutcomeDeny, []string{logEventJSON(5, "")}},
		"deny of another actor":       {"", []string{swap(denyEventJSON(5, ""), `"id":"`+testUserID+`","alternateId":"alice@example.com"`, `"id":"00uZZZZZZZZZZZZZZZZ9","alternateId":"mallory@example.com"`)}},
		"missing outcome":             {"", []string{swap(denyEventJSON(5, ""), `"outcome"`, `"outcomex"`)}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", c.events...) }), Options{NoRetries: true})
			q := testLogQuery("alice@example.com", 3)
			q.Outcome = c.outcome
			res, err := r.ListSessionStartFailures(context.Background(), q)
			if !errors.Is(err, ErrAPI) || len(res.Events) != 0 || res.Truncated {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			for _, leak := range []string{"mallory", "alice", "DENY", "policy.", "sso"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestSessionFailuresDenyDetailsPolicyTargets(t *testing.T) {
	ev := denyEventJSON(9, `,"transaction":{"id":"tx-9","type":"WEB"},"client":{"ipAddress":"203.0.113.9"}`)
	got := detailsFor(t, ev, true)
	want := []PolicyDetails{
		{Type: "PolicyEntity", Name: "Corp sign-on policy"},
		{Type: "PolicyRule", Name: "Block unknown networks"},
	}
	if got.Details == nil || !reflect.DeepEqual(got.Details.Policies, want) {
		t.Fatalf("policies = %+v", got.Details)
	}
	if got.Details.TransactionID != "tx-9" || got.Details.Client == nil || got.Details.Client.IP != "203.0.113.9" {
		t.Errorf("details = %+v", got.Details)
	}
	b, _ := json.Marshal(got)
	for _, bad := range []string{"secret", "Secret Name", "p1", "r1", "debug"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("leaked %q in %s", bad, b)
		}
	}
	// No flag: no details. No policy targets: no policies key.
	if off := detailsFor(t, ev, false); off.Details != nil {
		t.Errorf("details without flag: %+v", off.Details)
	}
	bare := `{"uuid":"u","eventType":"policy.evaluate_sign_on","published":"2026-05-02T10:01:00.123Z",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"DENY"}}`
	if d := detailsFor(t, bare, true).Details; d == nil || d.Policies != nil {
		t.Errorf("bare deny details = %+v", d)
	}
	// A FAILURE event never reports policy targets, even if it has them.
	fail := strings.Replace(detailsEventJSON(""), `{"id":"u1","type":"User"`, `{"id":"p1","type":"PolicyEntity","displayName":"P"},{"id":"u1","type":"User"`, 1)
	if d := detailsFor(t, fail, true).Details; d == nil || d.Policies != nil {
		t.Errorf("failure policies = %+v", d)
	}
}

func TestSessionFailuresDenyPolicyTargetsCapped(t *testing.T) {
	var targets []string
	for i := 0; i < 8; i++ {
		targets = append(targets, fmt.Sprintf(`{"type":"PolicyRule","displayName":"rule-%d"}`, i))
	}
	ev := `{"uuid":"u","eventType":"policy.evaluate_sign_on","published":"2026-05-02T10:01:00.123Z",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"DENY"},
		"target":[` + strings.Join(targets, ",") + `]}`
	d := detailsFor(t, ev, true).Details
	if d == nil || len(d.Policies) != maxPolicyTargets || d.Policies[4].Name != "rule-4" {
		t.Errorf("policies = %+v", d)
	}
}

func TestSessionFailuresDenyPolicyNamesAreSanitized(t *testing.T) {
	ev := `{"uuid":"u","eventType":"policy.evaluate_sign_on","published":"2026-05-02T10:01:00.123Z",
		"actor":{"id":"` + testUserID + `","alternateId":"alice@example.com"},"outcome":{"result":"DENY"},
		"target":[{"type":"PolicyRule","displayName":"R\u001b[31mx` + strings.Repeat("y", 300) + `"},{"type":"PolicyRule","displayName":"  "},{"type":"PolicyRule"}]}`
	d := detailsFor(t, ev, true).Details
	if d == nil || len(d.Policies) != 1 || d.Policies[0].Name != "R?[31mx"+strings.Repeat("y", maxDetailRunes-7) {
		t.Errorf("policies = %+v", d)
	}
}

func TestDetailIP(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9": "203.0.113.9", "2001:db8::1": "2001:db8::1", "fe80::1%eth0": "",
		"1.2.3.4\n": "", "": "", "999.1.1.1": "",
	} {
		in := in
		if got := detailIP(&in); got != want {
			t.Errorf("detailIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSessionFailuresActorLoginFilterAndMatching(t *testing.T) {
	var srv logServer
	unknownActor := strings.Replace(strings.Replace(logEventJSON(5, ""), `"id":"`+testUserID+`"`, `"id":"unknown"`, 1), `"alternateId":"alice@example.com"`, `"alternateId":"Alice@Example.com"`, 1)
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", unknownActor, logEventJSON(4, ""))
	}), Options{NoRetries: true})
	q := testLogQuery(testUserID, 5)
	q.ActorLogin = "alice@example.com"
	res, err := r.ListSessionStartFailures(context.Background(), q)
	if err != nil || len(res.Events) != 2 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	want := bothPairsFilter + ` and (actor.id eq "` + testUserID + `" or actor.alternateId eq "alice@example.com")`
	if got := srv.reqs[0].URL.Query().Get("filter"); got != want {
		t.Errorf("filter = %s", got)
	}
	// Neither identity matches: still fails closed.
	other := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", strings.Replace(strings.Replace(logEventJSON(5, ""), `"id":"`+testUserID+`"`, `"id":"unknown"`, 1), `alice@example.com`, `bob@example.com`, 1))
	}), Options{NoRetries: true})
	if res, err := other.ListSessionStartFailures(context.Background(), q); !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
		t.Errorf("res=%+v err=%v", res, err)
	}
	// Invalid combinations are refused before any request.
	for _, bad := range []SessionFailuresQuery{
		{Actor: "alice@example.com", ActorLogin: "alice@example.com", Since: logSince, Until: logUntil, Limit: 5},
		{Actor: testUserID, ActorLogin: " bad", Since: logSince, Until: logUntil, Limit: 5},
	} {
		if _, err := r.ListSessionStartFailures(context.Background(), bad); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%+v: err=%v", bad, err)
		}
	}
	if len(srv.reqs) != 1 {
		t.Errorf("requests = %d", len(srv.reqs))
	}
}

func TestSessionFailuresFilterWithoutActorLoginUnchanged(t *testing.T) {
	pairs, _ := allowedPairs(OutcomeAll, false)
	if got, want := sessionFailuresFilter(testUserID, "", "", pairs), bothPairsFilter+` and actor.id eq "`+testUserID+`"`; got != want {
		t.Errorf("id filter = %s", got)
	}
	if got, want := sessionFailuresFilter("alice@example.com", "", "", pairs), bothPairsFilter+` and actor.alternateId eq "alice@example.com"`; got != want {
		t.Errorf("login filter = %s", got)
	}
}

func TestSessionFailuresIncludeSuccess(t *testing.T) {
	success := strings.Replace(logEventJSON(7, ""), `"FAILURE"`, `"SUCCESS"`, 1)
	// With IncludeSuccess the filter gains exactly the success pair and the
	// event is accepted.
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", success)
	}), Options{NoRetries: true})
	q := testLogQuery("alice@example.com", 5)
	q.IncludeSuccess = true
	res, err := r.ListSessionStartFailures(context.Background(), q)
	if err != nil || len(res.Events) != 1 || res.Events[0].Outcome != "SUCCESS" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	succPair := `eventType eq "user.session.start" and outcome.result eq "SUCCESS"`
	want := `((` + failurePairFilter + `) or (` + denyPairFilter + `) or (` + succPair + `)) and actor.alternateId eq "alice@example.com"`
	if got := srv.reqs[0].URL.Query().Get("filter"); got != want {
		t.Errorf("filter = %s", got)
	}

	// Without it the success event is rejected and the filter is unchanged.
	var srv2 logServer
	r = newTestReader(t, srv2.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", success)
	}), Options{NoRetries: true})
	res, err = r.ListSessionStartFailures(context.Background(), testLogQuery("alice@example.com", 5))
	if !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
		t.Errorf("res=%+v err=%v", res, err)
	}
	if got := srv2.reqs[0].URL.Query().Get("filter"); got != bothPairsFilter+` and actor.alternateId eq "alice@example.com"` || strings.Contains(got, "SUCCESS") {
		t.Errorf("default filter changed: %s", got)
	}

	// Invalid combinations send nothing.
	for name, mod := range map[string]func(*SessionFailuresQuery){
		"with app":     func(q *SessionFailuresQuery) { q.AppID = "0oa1abcd2EFGH3ij4k5L" },
		"without user": func(q *SessionFailuresQuery) { q.Actor = ""; q.AppID = "0oa1abcd2EFGH3ij4k5L" },
	} {
		var s logServer
		r := newTestReader(t, s.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "") }), Options{NoRetries: true})
		q := testLogQuery("alice@example.com", 5)
		q.IncludeSuccess = true
		mod(&q)
		if _, err := r.ListSessionStartFailures(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) || len(s.reqs) != 0 {
			t.Errorf("%s: err=%v requests=%d", name, err, len(s.reqs))
		}
	}
}

func TestSessionFailuresIncludeSuccessLoginAndOtherActor(t *testing.T) {
	success := strings.Replace(logEventJSON(7, ""), `"FAILURE"`, `"SUCCESS"`, 1)
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "", success) }), Options{NoRetries: true})
	q := testLogQuery(testUserID, 5)
	q.ActorLogin = "alice@example.com"
	q.IncludeSuccess = true
	if res, err := r.ListSessionStartFailures(context.Background(), q); err != nil || len(res.Events) != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	succPair := `eventType eq "user.session.start" and outcome.result eq "SUCCESS"`
	want := `((` + failurePairFilter + `) or (` + denyPairFilter + `) or (` + succPair + `)) and (actor.id eq "` + testUserID + `" or actor.alternateId eq "alice@example.com")`
	if got := srv.reqs[0].URL.Query().Get("filter"); got != want {
		t.Errorf("filter = %s", got)
	}
	// A SUCCESS event of another actor fails closed.
	other := strings.Replace(strings.Replace(success, `"id":"`+testUserID+`"`, `"id":"00uZZZZZZZZZZZZZZZZ9"`, 1), `alice@example.com`, `mallory@example.com`, 1)
	r2 := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { logPage(w, "", other) }), Options{NoRetries: true})
	q2 := testLogQuery("alice@example.com", 5)
	q2.IncludeSuccess = true
	if res, err := r2.ListSessionStartFailures(context.Background(), q2); !errors.Is(err, ErrAPI) || len(res.Events) != 0 {
		t.Errorf("res=%+v err=%v", res, err)
	}
}
