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

func testSprayQuery(minUsers int) SprayQuery {
	return SprayQuery{Since: logSince, Until: logUntil, MinUsers: minUsers, Top: 20}
}

// sprayEvent is a synthetic failed sign-in; minute m is 0..59, higher is newer.
func sprayEvent(id string, m int, user, ip, reason string) string {
	return fmt.Sprintf(`{"uuid":%q,"eventType":"user.session.start","published":"2026-05-02T10:%02d:00.123Z",
		"actor":{"id":"00uX","alternateId":%q},
		"client":{"ipAddress":%q,"geographicalContext":{"city":"Leeds","country":"United Kingdom","geolocation":{"lat":1,"lon":2}}},
		"outcome":{"result":"FAILURE","reason":%q}}`, id, m, user, ip, reason)
}

func TestSprayRequestShapeAndAggregation(t *testing.T) {
	var srv logServer
	r := newTestReader(t, srv.handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "",
			sprayEvent("e9", 9, "Summer2026!", "203.0.113.9", "INVALID_CREDENTIALS"),
			sprayEvent("e8", 8, "SUMMER2026!", "203.0.113.9", "INVALID_CREDENTIALS"), // same user, other case
			sprayEvent("e7", 7, "bob@example.com", "203.0.113.9", "LOCKED_OUT"),
			sprayEvent("e6", 6, "carol@example.com", "203.0.113.9", "INVALID_CREDENTIALS"),
			sprayEvent("e5", 5, "a@example.com", "198.51.100.1", "INVALID_CREDENTIALS"),
			sprayEvent("e4", 4, "b@example.com", "198.51.100.1", "INVALID_CREDENTIALS"),
			sprayEvent("e3", 3, "c@example.com", "not-an-ip", "INVALID_CREDENTIALS"),
			sprayEvent("e2", 2, "d@example.com", "203.0.113.9", "INVALID_CREDENTIALS"),
		)
	}), Options{NoRetries: true})
	res, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(3))
	if err != nil {
		t.Fatal(err)
	}
	q := srv.reqs[0].URL.Query()
	want := map[string]string{"filter": `eventType eq "user.session.start" and outcome.result eq "FAILURE"`,
		"since": "2026-05-01T12:00:00.000Z", "until": "2026-05-02T12:00:00.000Z", "sortOrder": "DESCENDING", "limit": "1000"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if len(res.IPs) != 1 || res.Truncated || res.More || res.ScannedEvents != 8 || res.UnknownIPFailures != 1 {
		t.Fatalf("res = %+v", res)
	}
	ip := res.IPs[0]
	if ip.IP != "203.0.113.9" || ip.Users != 4 || ip.Failures != 5 || ip.FirstSeen != "2026-05-02T10:02:00.123Z" || ip.LastSeen != "2026-05-02T10:09:00.123Z" {
		t.Errorf("ip = %+v", ip)
	}
	if len(ip.TopReasons) != 2 || ip.TopReasons[0] != (SprayReason{"INVALID_CREDENTIALS", 4}) || ip.City != "" || ip.Country != "" {
		t.Errorf("reasons/geo = %+v", ip)
	}
	out, _ := json.Marshal(res)
	all := string(out)
	b, _ := json.Marshal(res.IPs)
	all += string(b)
	for _, leak := range []string{"Summer2026", "SUMMER2026", "example.com", "00uX", "Leeds", "e9"} {
		if strings.Contains(strings.ToLower(all), strings.ToLower(leak)) {
			t.Errorf("result leaks %q: %s", leak, all)
		}
	}
}

func TestSprayDetailsAddsGeoOnly(t *testing.T) {
	r := newTestReader(t, (&logServer{}).handler(func(_ int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "", sprayEvent("e2", 2, "a", "203.0.113.9", "R"), sprayEvent("e1", 1, "b", "203.0.113.9", "R"))
	}), Options{NoRetries: true})
	q := testSprayQuery(2)
	q.Details = true
	res, err := r.ListSignInFailuresByIP(context.Background(), q)
	if err != nil || len(res.IPs) != 1 || res.IPs[0].City != "Leeds" || res.IPs[0].Country != "United Kingdom" {
		t.Fatalf("%+v %v", res, err)
	}
	if b, _ := json.Marshal(res.IPs); strings.Contains(string(b), "geolocation") {
		t.Error("coordinates leaked")
	}
}

func TestSprayOrderingAndTop(t *testing.T) {
	var evs []string
	n := 100
	add := func(ip string, users int) {
		for i := 0; i < users; i++ {
			n--
			evs = append(evs, sprayEvent(fmt.Sprintf("id%d", n), n%60, fmt.Sprintf("u%d-%s", i, ip), ip, "R"))
		}
	}
	add("198.51.100.2", 3)
	add("198.51.100.1", 3) // same users and failures: IP order decides
	add("203.0.113.5", 4)
	r := newTestReader(t, (&logServer{}).handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
	q := testSprayQuery(3)
	q.Top = 2
	res, err := r.ListSignInFailuresByIP(context.Background(), q)
	if err != nil || len(res.IPs) != 2 || !res.More || res.IPs[0].IP != "203.0.113.5" || res.IPs[1].IP != "198.51.100.1" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSprayPagingValidatedCursorAndCap(t *testing.T) {
	var srv logServer
	page := 0
	r := newTestReader(t, srv.handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		page = i
		// one event per page, strictly older each time; always a next page.
		logPage(w, fmt.Sprintf("cur%d", i), sprayEvent(fmt.Sprintf("p%d", i), 59-i, fmt.Sprintf("u%d", i), "203.0.113.9", "R"))
	}), Options{NoRetries: true})
	res, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2))
	if err != nil {
		t.Fatal(err)
	}
	if len(srv.reqs) != SprayMaxPages || page != SprayMaxPages-1 || !res.Truncated || res.ScannedEvents != SprayMaxPages || len(res.IPs) != 1 || res.IPs[0].Users != SprayMaxPages {
		t.Fatalf("reqs=%d res=%+v", len(srv.reqs), res)
	}
	q := srv.reqs[1].URL.Query()
	if q.Get("after") != "cur0" || q.Get("since") != "" || q.Get("until") != "2026-05-02T12:00:00.000Z" || q.Get("filter") == "" {
		t.Errorf("continuation query = %v", q)
	}
}

func TestSprayNoNextIsNotTruncated(t *testing.T) {
	calls := 0
	r := newTestReader(t, (&logServer{}).handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		calls++
		if i == 0 {
			logPage(w, "c1", sprayEvent("a", 5, "u1", "203.0.113.9", "R"))
			return
		}
		logPage(w, "", sprayEvent("b", 4, "u2", "203.0.113.9", "R"))
	}), Options{NoRetries: true})
	res, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2))
	if err != nil || res.Truncated || calls != 2 || len(res.IPs) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestSprayRejectsMalformedResponses(t *testing.T) {
	good := sprayEvent("g", 9, "u", "203.0.113.9", "R")
	cases := map[string][]string{
		"foreign type":   {strings.Replace(good, "user.session.start", "user.session.end", 1)},
		"foreign result": {strings.Replace(good, `"FAILURE"`, `"SUCCESS"`, 1)},
		"before window":  {strings.Replace(good, "2026-05-02T10:09", "2026-05-01T11:09", 1)},
		"after window":   {strings.Replace(good, "2026-05-02T10:09", "2026-05-02T12:09", 1)},
		"no id":          {strings.Replace(good, `"uuid":"g"`, `"uuid":""`, 1)},
		"ascending":      {sprayEvent("a", 3, "u", "203.0.113.9", "R"), sprayEvent("b", 4, "u", "203.0.113.9", "R")},
		"duplicate id":   {sprayEvent("a", 4, "u", "203.0.113.9", "R"), sprayEvent("a", 3, "v", "203.0.113.9", "R")},
	}
	for name, evs := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, (&logServer{}).handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
			res, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2))
			if !errors.Is(err, ErrAPI) || len(res.IPs) != 0 || res.ScannedEvents != 0 {
				t.Errorf("res=%+v err=%v", res, err)
			}
		})
	}
}

func TestSprayRepeatedCursorAndServerError(t *testing.T) {
	r := newTestReader(t, (&logServer{}).handler(func(i int, w http.ResponseWriter, _ *http.Request) {
		logPage(w, "same", sprayEvent(fmt.Sprintf("x%d", i), 50-i, "u", "203.0.113.9", "R"))
	}), Options{NoRetries: true})
	if _, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2)); !errors.Is(err, ErrAPI) {
		t.Errorf("repeated cursor: %v", err)
	}
	r = newTestReader(t, (&logServer{}).handler(func(_ int, w http.ResponseWriter, _ *http.Request) { writeJSON(w, 500, `{}`) }), Options{NoRetries: true})
	if _, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2)); !errors.Is(err, ErrAPI) {
		t.Errorf("500: %v", err)
	}
}

func TestSprayValidate(t *testing.T) {
	for _, mut := range []func(*SprayQuery){
		func(q *SprayQuery) { q.MinUsers = 1 }, func(q *SprayQuery) { q.MinUsers = 1001 },
		func(q *SprayQuery) { q.Top = 0 }, func(q *SprayQuery) { q.Top = 101 },
		func(q *SprayQuery) { q.Since = q.Until }, func(q *SprayQuery) { q.Since = q.Until.Add(-8 * 24 * 3600e9) },
	} {
		q := testSprayQuery(5)
		mut(&q)
		if _, err := (&SDKReader{}).ListSignInFailuresByIP(context.Background(), q); !errors.Is(err, ErrInvalidLogQuery) {
			t.Errorf("%+v accepted: %v", q, err)
		}
	}
}

func TestSprayIPSpellings(t *testing.T) {
	var evs []string
	n := 100
	add := func(ip, user string) {
		n--
		evs = append(evs, sprayEvent(fmt.Sprintf("s%d", n), n%60, user, ip, "R"))
	}
	for _, u := range []string{"a", "b", "c"} {
		add("203.0.113.9", u)
	}
	add("::ffff:203.0.113.9", "d")
	add("::ffff:203.0.113.9", "e")
	add("2001:DB8::1", "f")
	add("2001:db8:0::1", "g")
	r := newTestReader(t, (&logServer{}).handler(func(_ int, w http.ResponseWriter, _ *http.Request) { logPage(w, "", evs...) }), Options{NoRetries: true})
	res, err := r.ListSignInFailuresByIP(context.Background(), testSprayQuery(2))
	if err != nil || len(res.IPs) != 2 || res.IPs[0].IP != "203.0.113.9" || res.IPs[0].Users != 5 || res.IPs[0].Failures != 5 ||
		res.IPs[1].IP != "2001:db8::1" || res.IPs[1].Users != 2 || res.UnknownIPFailures != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = r.ListSignInFailuresByIP(context.Background(), testSprayQuery(5))
	if err != nil || len(res.IPs) != 1 || res.IPs[0].IP != "203.0.113.9" || res.IPs[0].Users != 5 {
		t.Fatalf("min 5: %+v %v", res, err)
	}
}
