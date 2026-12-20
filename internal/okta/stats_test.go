package okta

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const statsUserBody = `{"id":"00uSECRETID","status":"ACTIVE","profile":{"login":"pii.person@example.com"}}`

func setRate(w http.ResponseWriter, limit, remaining, reset string) {
	if limit != "" {
		w.Header().Set("X-Rate-Limit-Limit", limit)
	}
	if remaining != "" {
		w.Header().Set("X-Rate-Limit-Remaining", remaining)
	}
	if reset != "" {
		w.Header().Set("X-Rate-Limit-Reset", reset)
	}
}

func TestParseRateHeader(t *testing.T) {
	big := "9223372036854775808" // MaxInt64+1
	cases := []struct {
		name string
		vals []string
		want HeaderValue
	}{
		{"missing", nil, HeaderValue{}},
		{"zero is valid", []string{"0"}, HeaderValue{State: HeaderValid, Value: 0}},
		{"valid", []string{"600"}, HeaderValue{State: HeaderValid, Value: 600}},
		{"max int64", []string{"9223372036854775807"}, HeaderValue{State: HeaderValid, Value: 9223372036854775807}},
		{"empty", []string{""}, HeaderValue{State: HeaderMalformed}},
		{"text", []string{"abc"}, HeaderValue{State: HeaderMalformed}},
		{"float", []string{"1.5"}, HeaderValue{State: HeaderMalformed}},
		{"plus", []string{"+5"}, HeaderValue{State: HeaderMalformed}},
		{"space", []string{" 5"}, HeaderValue{State: HeaderMalformed}},
		{"lone minus", []string{"-"}, HeaderValue{State: HeaderMalformed}},
		{"negative", []string{"-1"}, HeaderValue{State: HeaderNegative}},
		{"overflow", []string{big}, HeaderValue{State: HeaderOverflow}},
		{"negative overflow", []string{"-" + big + "9"}, HeaderValue{State: HeaderOverflow}},
		{"duplicate same", []string{"5", "5"}, HeaderValue{State: HeaderDuplicate}},
		{"duplicate differ", []string{"5", "6"}, HeaderValue{State: HeaderDuplicate}},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, v := range c.vals {
			h.Add("X-Rate-Limit-Limit", v)
		}
		if got := parseRateHeader(h, "X-Rate-Limit-Limit"); got != c.want {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.want)
		}
	}
	if (HeaderValue{State: HeaderValid}).Known() != true || (HeaderValue{}).Known() {
		t.Error("Known must be true only for HeaderValid")
	}
}

func TestStatsZeroValueAndNilSafe(t *testing.T) {
	if got := (&SDKReader{}).HTTPStats(); !reflect.DeepEqual(got, HTTPStats{}) {
		t.Errorf("zero reader: %+v", got)
	}
	var r *SDKReader
	if got := r.HTTPStats(); !reflect.DeepEqual(got, HTTPStats{}) {
		t.Errorf("nil reader: %+v", got)
	}
	r2 := newTestReader(t, http.NotFoundHandler(), Options{})
	if got := r2.HTTPStats(); got.Attempts != 0 || got.Last != nil {
		t.Errorf("fresh reader must be empty, got %+v", got)
	}
}

func TestStatsBothAuthModesObserveSameResponse(t *testing.T) {
	for _, mode := range []string{"SSWS", "Bearer"} {
		t.Run(mode, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				setRate(w, "600", "0", "1700000000") // valid zero Remaining
				writeJSON(w, 200, statsUserBody)
			}))
			t.Cleanup(srv.Close)
			opts := Options{HTTPClient: redirectClient(srv), NoRetries: true}
			var r *SDKReader
			var err error
			if mode == "SSWS" {
				r, err = NewSDKReader(testOrgURL, fakeToken, opts)
			} else {
				r, err = NewBearerSDKReader(testOrgURL, fakeToken, opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.GetUser(context.Background(), "x"); err != nil {
				t.Fatal(err)
			}
			s := r.HTTPStats()
			if s.Attempts != 1 || s.RateLimited != 0 || s.TransportFailures != 0 || s.Last == nil {
				t.Fatalf("stats: %+v", s)
			}
			want := AttemptObservation{
				HasResponse: true, Status: 200,
				Limit:     HeaderValue{HeaderValid, 600},
				Remaining: HeaderValue{HeaderValid, 0},
				Reset:     HeaderValue{HeaderValid, 1700000000},
			}
			if *s.Last != want {
				t.Errorf("last: %+v want %+v", *s.Last, want)
			}
		})
	}
}

func TestStatsCountsEveryRetryAndKeepsAttemptsApart(t *testing.T) {
	var n atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch n.Add(1) {
		case 1:
			setRate(w, "100", "0", "1")
			w.WriteHeader(429)
		case 2:
			setRate(w, "100", "x", "1") // 429 with a malformed Remaining
			w.WriteHeader(429)
		default:
			// final success: no rate headers at all; must not inherit earlier ones
			writeJSON(w, 200, statsUserBody)
		}
	}), Options{MaxRetries: 2})
	if _, err := r.GetUser(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	s := r.HTTPStats()
	if s.Attempts != 3 || s.RateLimited != 2 || s.TransportFailures != 0 {
		t.Fatalf("stats: %+v", s)
	}
	want := AttemptObservation{HasResponse: true, Status: 200}
	if s.Last == nil || *s.Last != want {
		t.Errorf("last must be the clean 200 with unknown headers, got %+v", s.Last)
	}
}

func TestStatsExhaustedRetriesLastIs429(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		setRate(w, "10", "0", "5")
		w.WriteHeader(429)
	}), Options{MaxRetries: 1})
	if _, err := r.GetUser(context.Background(), "x"); err == nil {
		t.Fatal("want error")
	}
	s := r.HTTPStats()
	if s.Attempts != 2 || s.RateLimited != 2 || s.Last == nil || s.Last.Status != 429 {
		t.Fatalf("stats: %+v", s)
	}
	if s.Last.Remaining != (HeaderValue{HeaderValid, 0}) {
		t.Errorf("remaining: %+v", s.Last.Remaining)
	}
}

func TestStatsTransportFailureWithoutResponse(t *testing.T) {
	rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
		if n == 1 {
			return auditResp(200, map[string]string{"X-Rate-Limit-Limit": "5"}, statsUserBody), nil
		}
		return nil, fmt.Errorf("synthetic transport failure")
	}}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	if _, err := r.GetUser(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetUser(context.Background(), "x"); err == nil {
		t.Fatal("want transport error")
	}
	s := r.HTTPStats()
	if s.Attempts != 2 || s.TransportFailures != 1 || s.RateLimited != 0 {
		t.Fatalf("stats: %+v", s)
	}
	if s.Last == nil || *s.Last != (AttemptObservation{}) {
		t.Errorf("last failed attempt must be an empty no-response observation, got %+v", s.Last)
	}
}

func TestStatsInvalidHeadersAreUnknownNotZero(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("X-Rate-Limit-Limit", "1")
		w.Header().Add("X-Rate-Limit-Limit", "2")
		w.Header().Set("X-Rate-Limit-Remaining", "-3")
		w.Header().Set("X-Rate-Limit-Reset", "99999999999999999999")
		writeJSON(w, 200, statsUserBody)
	}), Options{NoRetries: true})
	if _, err := r.GetUser(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	l := r.HTTPStats().Last
	if l == nil || l.Limit.State != HeaderDuplicate || l.Remaining.State != HeaderNegative || l.Reset.State != HeaderOverflow {
		t.Fatalf("last: %+v", l)
	}
	for _, h := range []HeaderValue{l.Limit, l.Remaining, l.Reset} {
		if h.Known() || h.Value != 0 {
			t.Errorf("invalid header must carry no value: %+v", h)
		}
	}
}

func TestStatsParallelCallsAreExact(t *testing.T) {
	var n atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		setRate(w, "600", "599", "1700000000")
		writeJSON(w, 200, statsUserBody)
	}), Options{NoRetries: true})
	const workers, each = 8, 10
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if _, err := r.GetUser(context.Background(), "x"); err != nil {
					t.Error(err)
					return
				}
				_ = r.HTTPStats() // concurrent reads
			}
		}()
	}
	wg.Wait()
	s := r.HTTPStats()
	if s.Attempts != workers*each || int(s.Attempts) != int(n.Load()) || s.RateLimited != 0 || s.TransportFailures != 0 {
		t.Fatalf("stats: %+v server=%d", s, n.Load())
	}
	if s.Last == nil || s.Last.Limit.Value != 600 || s.Last.Remaining.Value != 599 {
		t.Errorf("last: %+v", s.Last)
	}
}

func TestStatsSnapshotIsACopy(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		setRate(w, "1", "1", "1")
		writeJSON(w, 200, statsUserBody)
	}), Options{NoRetries: true})
	_, _ = r.GetUser(context.Background(), "x")
	s := r.HTTPStats()
	s.Last.Status = 999
	s.Attempts = 999
	if g := r.HTTPStats(); g.Last.Status != 200 || g.Attempts != 1 {
		t.Errorf("mutating a snapshot changed the reader: %+v", g)
	}
}

func TestStatsReadersAreIndependent(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, statsUserBody) })
	a := newTestReader(t, h, Options{NoRetries: true})
	b := newTestReader(t, h, Options{NoRetries: true})
	for i := 0; i < 3; i++ {
		_, _ = a.GetUser(context.Background(), "x")
	}
	_, _ = b.GetUser(context.Background(), "x")
	if a.HTTPStats().Attempts != 3 || b.HTTPStats().Attempts != 1 {
		t.Errorf("a=%+v b=%+v", a.HTTPStats(), b.HTTPStats())
	}
}

// TestStatsHoldNoRawData checks that a snapshot cannot carry the token, URL,
// IDs or PII: the type is only counters, enums and numbers. The reflection
// walk fails if a string, slice, map or pointer-to-anything-but-the-single
// observation is ever added.
func TestStatsHoldNoRawData(t *testing.T) {
	var walk func(rt reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		switch rt.Kind() {
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				walk(rt.Field(i).Type, path+"."+rt.Field(i).Name)
			}
		case reflect.Pointer:
			if path != ".Last" {
				t.Errorf("unexpected pointer at %s", path)
			}
			walk(rt.Elem(), path)
		case reflect.Bool, reflect.Int, reflect.Int64, reflect.Uint8, reflect.Uint64:
		default:
			t.Errorf("field %s has raw-capable kind %s", path, rt.Kind())
		}
	}
	walk(reflect.TypeOf(HTTPStats{}), "")

	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		setRate(w, "7", "6", "5")
		writeJSON(w, 200, statsUserBody)
	}), Options{NoRetries: true})
	_, _ = r.GetUser(context.Background(), "pii.person@example.com")
	dump := fmt.Sprintf("%+v %#v", r.HTTPStats(), r.HTTPStats().Last)
	for _, bad := range []string{fakeToken, "example", "00uSECRETID", "pii", "/api", "SSWS", "Bearer"} {
		if strings.Contains(dump, bad) {
			t.Errorf("stats dump leaks %q: %s", bad, dump)
		}
	}
}
