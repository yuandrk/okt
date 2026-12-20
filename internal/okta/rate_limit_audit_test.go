package okta

// Characterization tests for the pinned okta-sdk-golang v9.0.0 rate-limit
// behavior as seen through SDKReader. They record what the SDK actually does;
// a pinned value that looks wrong is a finding (see docs/rate-limit-audit.md),
// not an endorsement. Traffic goes either to an isolated httptest TLS server or
// to an in-memory http.RoundTripper (auditTransport); the timing-sensitive
// cancel/deadline/timeout cases use the latter inside testing/synctest, so
// SDK waits run on virtual time and nothing really sleeps.
//
// To avoid real waiting, 429 responses carry a Date header and an
// X-Rate-Limit-Reset in the past: the SDK computes wait = reset - date + 1 s,
// so reset = date - 1 gives a 0 s wait and reset < date a negative one, which
// the backoff timer treats as "fire immediately".

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const auditUserJSON = `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`

// audit429 writes a 429 whose computed SDK wait is waitSec seconds
// (reset = date + waitSec - 1). waitSec <= 0 means no real delay.
func audit429(w http.ResponseWriter, waitSec int) {
	now := time.Now().UTC()
	w.Header().Set("Date", now.Format(http.TimeFormat))
	w.Header().Set("X-Rate-Limit-Limit", "600")
	w.Header().Set("X-Rate-Limit-Remaining", "0")
	w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now.Unix()+int64(waitSec)-1, 10))
	w.Header().Set("X-Okta-Request-Id", "req-audit")
	writeJSON(w, http.StatusTooManyRequests, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
}

func assertRateLimited(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("err = %#v, want *APIError with status 429", err)
	}
}

// Default Options (MaxRetries 0 -> defaultMaxRetries 2) against an endless
// 429 send 3 requests (initial + 2 retries) and end as ErrRateLimited.
func TestAuditDefaultRepeated429ExactCount(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		audit429(w, 0)
	}), Options{})

	_, err := r.GetUser(context.Background(), "a@example.com")
	assertRateLimited(t, err)
	if n := calls.Load(); n != 3 {
		t.Errorf("server calls = %d, want 3 (1 initial + 2 retries)", n)
	}
}

func TestAuditMaxRetriesCountsAndNoRetries(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
		want int32
	}{
		{"no retries", Options{NoRetries: true}, 1},
		{"negative", Options{MaxRetries: -1}, 1},
		{"one", Options{MaxRetries: 1}, 2},
		{"four", Options{MaxRetries: 4}, 5},
		{"clamped to ten", Options{MaxRetries: 50}, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				audit429(w, 0)
			}), tc.opts)
			_, err := r.GetUser(context.Background(), "a@example.com")
			assertRateLimited(t, err)
			if n := calls.Load(); n != tc.want {
				t.Errorf("server calls = %d, want %d", n, tc.want)
			}
		})
	}
}

func TestAuditRetryHeadersAndSuccessAfter429(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex // the handler runs on the server goroutine
	var retryFor, retryCount [3]string
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n := calls.Add(1)
		mu.Lock()
		if n <= int32(len(retryFor)) {
			retryFor[n-1] = strings.Join(req.Header.Values("X-Okta-Retry-For"), ",")
			retryCount[n-1] = strings.Join(req.Header.Values("X-Okta-Retry-Count"), ",")
		}
		mu.Unlock()
		if n <= 2 {
			audit429(w, 0)
			return
		}
		writeJSON(w, 200, auditUserJSON)
	}), Options{})

	if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if n := calls.Load(); n != 3 {
		t.Fatalf("server calls = %d, want 3", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if retryFor[0] != "" || retryCount[0] != "" {
		t.Errorf("first attempt carried retry headers: %q %q", retryFor[0], retryCount[0])
	}
	if retryFor[1] != "req-audit" || retryCount[1] != "1" {
		t.Errorf("second attempt retry headers = %q %q, want req-audit 1", retryFor[1], retryCount[1])
	}
	// FINDING: the SDK appends (Header.Add) on every retry, so the third
	// attempt carries both values instead of a replaced one.
	if retryFor[2] != "req-audit,req-audit" || retryCount[2] != "1,2" {
		t.Errorf("third attempt retry headers = %q %q, want accumulated req-audit,req-audit and 1,2", retryFor[2], retryCount[2])
	}
}

// Reset in the past (negative computed wait) must not block.
func TestAuditResetInThePastDoesNotWait(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			now := time.Now().UTC()
			w.Header().Set("Date", now.Format(http.TimeFormat))
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now.Unix()-3600, 10))
			writeJSON(w, 429, `{"errorCode":"E0000047"}`)
			return
		}
		writeJSON(w, 200, auditUserJSON)
	}), Options{MaxRetries: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := r.GetUser(ctx, "a@example.com"); err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v, want no real wait", d)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("server calls = %d, want 2", n)
	}
}

// Absent or malformed Date / X-Rate-Limit-Reset: the SDK treats the header
// problem as permanent, so there is NO retry and the adapter reports ErrAPI.
func TestAuditMissingOrMalformedResetHeaders(t *testing.T) {
	now := func() time.Time { return time.Now().UTC() }
	cases := []struct {
		name   string
		header func(http.Header)
	}{
		// net/http adds Date itself; a nil value suppresses it.
		{"no date no reset", func(h http.Header) { h["Date"] = nil }},
		{"reset only", func(h http.Header) {
			h["Date"] = nil
			h.Set("X-Rate-Limit-Reset", strconv.FormatInt(now().Unix(), 10))
		}},
		{"date only", func(h http.Header) {
			h.Set("Date", now().Format(http.TimeFormat))
		}},
		{"malformed reset", func(h http.Header) {
			h.Set("Date", now().Format(http.TimeFormat))
			h.Set("X-Rate-Limit-Reset", "soon")
		}},
		{"malformed date", func(h http.Header) {
			h.Set("Date", "yesterday-ish")
			h.Set("X-Rate-Limit-Reset", strconv.FormatInt(now().Unix(), 10))
		}},
		{"date not GMT format", func(h http.Header) {
			h.Set("Date", now().Format(time.RFC3339))
			h.Set("X-Rate-Limit-Reset", strconv.FormatInt(now().Unix(), 10))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				tc.header(w.Header())
				writeJSON(w, 429, `{"errorCode":"E0000047"}`)
			}), Options{MaxRetries: 5})

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := r.GetUser(ctx, "a@example.com")
			if err == nil {
				t.Fatal("want error")
			}
			// The SDK fails the call permanently with a header-parse error and
			// no *http.Response (see TestAuditF1DirectSDKHeaderParseErrors).
			// The adapter recovers the 429 from the transport (F1 fix): it is
			// ErrRateLimited with the status only; the Okta error code is not
			// available without a response and is never guessed.
			assertRateLimited(t, err)
			if err.Error() != "get user: rate limited by Okta (HTTP 429)" {
				t.Errorf("err = %q", err)
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("server calls = %d, want 1 (no retry without usable reset info)", n)
			}
		})
	}
}

// 403 is never retried and maps to ErrForbidden; a 429 is the only status the
// SDK retries.
func TestAuditNonRetriedStatuses(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   error
	}{
		{403, ErrForbidden}, {401, ErrUnauthorized}, {500, ErrAPI}, {503, ErrAPI},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			var calls atomic.Int32
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				writeJSON(w, tc.status, `{"errorCode":"E0000006"}`)
			}), Options{MaxRetries: 5})
			_, err := r.GetUser(context.Background(), "a@example.com")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if n := calls.Load(); n != 1 {
				t.Errorf("server calls = %d, want 1", n)
			}
		})
	}
}

// A server that never answers: the caller's bounded context ends the call
// with DeadlineExceeded after a single request.
func TestAuditServerTimeout(t *testing.T) {
	// The single request blocks until its context is cancelled, then fails
	// with that context's error, like a real transport. Virtual time (synctest)
	// makes the 300ms deadline exact and independent of CI scheduling.
	rt := &auditTransport{fn: func(_ int, req *http.Request) (*http.Response, error) {
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(time.Minute):
			return nil, errors.New("request context did not expire")
		}
	}}
	r := readerOverTransport(t, rt, Options{MaxRetries: 5})

	synctest.Test(t, func(t *testing.T) {
		const timeout = 300 * time.Millisecond
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		_, err := r.GetUser(ctx, "a@example.com")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if ctx.Err() != context.DeadlineExceeded {
			t.Errorf("caller ctx err = %v, want DeadlineExceeded", ctx.Err())
		}
		if d := time.Since(start); d != timeout {
			t.Errorf("virtual time elapsed = %v, want %v", d, timeout)
		}
		if n := rt.calls(); n != 1 {
			t.Errorf("attempts = %d, want 1 (timeouts are not retried)", n)
		}
	})
}

// The adapter never enables the SDK's proactive limiter (RateLimit.Enable is
// false), so after a response that says Remaining=0 with a far-future reset
// the next call goes out immediately instead of sleeping until the reset.
func TestAuditProactiveLimiterDisabled(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("X-Rate-Limit-Limit", "600")
		w.Header().Set("X-Rate-Limit-Remaining", "0")
		w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
		w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
		writeJSON(w, 200, auditUserJSON)
	}), Options{})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		if _, err := r.GetUser(ctx, "a@example.com"); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("server calls = %d, want 2", n)
	}
}

// Auth header per mode, with a 429 retry in between: the credential must be
// resent unchanged on the retry, with exactly one Authorization header.
func TestAuditAuthHeaderSurvivesRetry(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode authMode
		want string
	}{
		{"ssws", authSSWS, "SSWS " + fakeToken},
		{"bearer", authBearer, "Bearer " + fakeToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			var mu sync.Mutex
			var auths [][]string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				mu.Lock()
				auths = append(auths, req.Header.Values("Authorization"))
				mu.Unlock()
				if calls.Add(1) == 1 {
					audit429(w, 0)
					return
				}
				writeJSON(w, 200, auditUserJSON)
			}))
			t.Cleanup(srv.Close)
			r := readerForMode(t, srv, tc.mode)

			if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
				t.Fatalf("GetUser: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(auths) != 2 {
				t.Fatalf("requests = %d, want 2", len(auths))
			}
			for i, a := range auths {
				if len(a) != 1 || a[0] != tc.want {
					t.Errorf("request %d Authorization = %q, want [%q]", i, a, tc.want)
				}
			}
		})
	}
}

func readerForMode(t *testing.T, srv *httptest.Server, mode authMode) *SDKReader {
	t.Helper()
	opts := Options{HTTPClient: redirectClient(srv)}
	var (
		r   *SDKReader
		err error
	)
	if mode == authBearer {
		r, err = NewBearerSDKReader(testOrgURL, fakeToken, opts)
	} else {
		r, err = NewSDKReader(testOrgURL, fakeToken, opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// ---- in-memory transport + synctest ---------------------------------------
//
// Readers are built OUTSIDE the synctest bubble: sdk.NewAPIClient starts a
// go-cache janitor goroutine that never exits, which would deadlock the bubble.
// Only the calls (and so every SDK timer and context) run inside it.

// auditDate is a fixed synthetic server Date; the SDK computes waits from
// reset - Date, so the wall clock (real or virtual) never enters the maths.
const auditDate = "Mon, 02 Jan 2006 15:04:05 GMT"

var auditDateUnix = func() int64 {
	d, err := time.Parse(http.TimeFormat, auditDate)
	if err != nil {
		panic(err)
	}
	return d.Unix()
}()

func auditResp(status int, hdr map[string]string, body string) *http.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: h,
		Body:   io.NopCloser(strings.NewReader(body)),
	}
}

// audit429At is a 429 whose SDK-computed wait is waitSec seconds.
func audit429At(waitSec int) *http.Response {
	return auditResp(429, map[string]string{
		"Date":               auditDate,
		"X-Rate-Limit-Reset": strconv.FormatInt(auditDateUnix+int64(waitSec)-1, 10),
		"X-Okta-Request-Id":  "req-audit",
	}, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
}

// auditTransport is a mutex-guarded in-memory RoundTripper that records, per
// attempt, the time it was made and the status it returned (0 = no response).
type auditTransport struct {
	fn func(n int, req *http.Request) (*http.Response, error)

	mu       sync.Mutex
	times    []time.Time
	statuses []int
}

func (a *auditTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	a.mu.Lock()
	a.times = append(a.times, time.Now())
	n := len(a.times)
	a.mu.Unlock()
	resp, err := a.fn(n, req)
	st := 0
	if resp != nil {
		st = resp.StatusCode
	}
	a.mu.Lock()
	a.statuses = append(a.statuses, st)
	a.mu.Unlock()
	return resp, err
}

func (a *auditTransport) calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.times)
}

func (a *auditTransport) attemptTimes() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Time(nil), a.times...)
}

func (a *auditTransport) observedStatuses() []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]int(nil), a.statuses...)
}

func readerOverTransport(t *testing.T, rt http.RoundTripper, opts Options) *SDKReader {
	t.Helper()
	opts.HTTPClient = &http.Client{Transport: rt}
	r, err := NewSDKReader(testOrgURL, fakeToken, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The SDK sleeps exactly reset - Date + 1 s before a retry (virtual time).
func TestAuditFutureWaitIsAdvertisedResetVirtualTime(t *testing.T) {
	rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
		if n == 1 {
			return audit429At(25), nil
		}
		return auditResp(200, nil, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		ts := rt.attemptTimes()
		if len(ts) != 2 {
			t.Fatalf("attempts = %d, want 2", len(ts))
		}
		if gap := ts[1].Sub(ts[0]); gap != 25*time.Second {
			t.Errorf("gap between attempts = %v, want 25s", gap)
		}
	})
}

// Cancel while the SDK is parked in its backoff wait. synctest.Wait returns
// only when every goroutine in the bubble is durably blocked, i.e. the 429 has
// been fully handled and the SDK sits in its timer/ctx select; only then do we
// cancel. No server, no sleeps, no real time.
//
// F2 fix: the caller's cancellation wins and stays matchable.
func TestAuditCancelDuringFutureWait(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return audit429At(25), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan error, 1)
		go func() {
			_, err := r.GetUser(ctx, "a@example.com")
			done <- err
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("call returned before cancel: %v", err)
		default:
		}
		if n := rt.calls(); n != 1 {
			t.Fatalf("attempts before cancel = %d, want 1", n)
		}

		start := time.Now()
		cancel()
		err := <-done
		if d := time.Since(start); d != 0 {
			t.Errorf("virtual time spent after cancel = %v, want 0", d)
		}
		if ctx.Err() == nil {
			t.Fatal("caller ctx should be cancelled")
		}
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
			t.Fatalf("err = %v, want context.Canceled only", err)
		}
		if n := rt.calls(); n != 1 {
			t.Errorf("attempts = %d, want 1", n)
		}
	})
}

// Caller deadline (ctx.Err() != nil outside) shorter than the advertised wait.
//
// F2 fix: the caller deadline wins and stays matchable.
func TestAuditCallerDeadlineDuringFutureWait(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return audit429At(25), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		start := time.Now()
		_, err := r.GetUser(ctx, "a@example.com")
		if d := time.Since(start); d != 5*time.Second {
			t.Errorf("virtual elapsed = %v, want 5s (caller deadline)", d)
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("caller ctx.Err() = %v, want DeadlineExceeded", ctx.Err())
		}
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
			t.Fatalf("err = %v, want context.DeadlineExceeded only", err)
		}
		if n := rt.calls(); n != 1 {
			t.Errorf("attempts = %d, want 1", n)
		}
	})
}

// SDK-internal deadline: the caller's ctx has no deadline (ctx.Err() == nil
// afterwards), but the SDK wraps each API call in requestTimeoutSec (30 s).
// Two 25 s waits do not fit: attempt 1 at t=0, attempt 2 at t=25 s, and the
// second wait is cut at t=30 s with no third attempt. The caller's ctx is
// untouched, and the latest attempt was a 429, so the adapter reports
// ErrRateLimited (F7 fix).
func TestAuditSDKInternalTimeoutDuringSecondWait(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return audit429At(25), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()

		start := time.Now()
		_, err := r.GetUser(ctx, "a@example.com")
		if d := time.Since(start); d != time.Duration(requestTimeoutSec)*time.Second {
			t.Errorf("virtual elapsed = %v, want %ds (SDK request timeout)", d, requestTimeoutSec)
		}
		if ctx.Err() != nil {
			t.Fatalf("caller ctx.Err() = %v, want nil: the deadline is SDK-internal", ctx.Err())
		}
		assertRateLimited(t, err)
		if errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v must not claim the caller's deadline", err)
		}
		ts := rt.attemptTimes()
		if len(ts) != 2 || ts[1].Sub(ts[0]) != 25*time.Second {
			t.Errorf("attempt times = %v, want exactly 2 attempts 25s apart", ts)
		}
		if got := rt.observedStatuses(); len(got) != 2 || got[0] != 429 || got[1] != 429 {
			t.Errorf("transport statuses = %v, want [429 429]", got)
		}
	})
}

// F1 evidence at the SDK boundary: call the generated client directly (no
// adapter) and show that header-parse failures surface as an error with a nil
// *http.Response, even though the transport really returned a 429.
func TestAuditF1DirectSDKHeaderParseErrors(t *testing.T) {
	reset := strconv.FormatInt(auditDateUnix, 10)
	for _, tc := range []struct {
		name    string
		hdr     map[string]string
		wantErr string // substring of the SDK's own message
	}{
		{"no date no reset", nil, "date header is missing or invalid"},
		{"reset only", map[string]string{"X-Rate-Limit-Reset": reset}, "date header is missing or invalid"},
		{"date only", map[string]string{"Date": auditDate}, "X-Rate-Limit-Reset header is missing or invalid"},
		{"malformed reset", map[string]string{"Date": auditDate, "X-Rate-Limit-Reset": "soon"}, "X-Rate-Limit-Reset header is missing or invalid"},
		{"malformed date", map[string]string{"Date": "yesterday-ish", "X-Rate-Limit-Reset": reset}, "date header is missing or invalid"},
		{"RFC3339 date", map[string]string{"Date": "2006-01-02T15:04:05Z", "X-Rate-Limit-Reset": reset}, "date header is missing or invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := func(int, *http.Request) (*http.Response, error) {
				return auditResp(429, tc.hdr, `{"errorCode":"E0000047"}`), nil
			}
			rt, rt2 := &auditTransport{fn: fn}, &auditTransport{fn: fn}
			r := readerOverTransport(t, rt, Options{MaxRetries: 5})
			r2 := readerOverTransport(t, rt2, Options{MaxRetries: 5})
			synctest.Test(t, func(t *testing.T) {
				_, resp, err := r.api.UserAPI.GetUser(context.Background(), "a@example.com").Execute()
				if err == nil {
					t.Fatal("want error")
				}
				if resp != nil && resp.Response != nil {
					t.Errorf("SDK returned a response (status %d); the 429 would be visible", resp.StatusCode)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("SDK err = %q, want it to contain %q", err, tc.wantErr)
				}
				if err.Error() == "too many requests" {
					t.Errorf("SDK err is the exhausted-retries text; headers were parsed")
				}
				// Only the transport knows it was a 429, and it saw it once.
				if got := rt.observedStatuses(); len(got) != 1 || got[0] != 429 {
					t.Errorf("transport statuses = %v, want [429]", got)
				}

				// Through the adapter the transport-observed 429 is recovered.
				_, aerr := r2.GetUser(context.Background(), "a@example.com")
				assertRateLimited(t, aerr)
				if n := rt2.calls(); n != 1 {
					t.Errorf("adapter attempts = %d, want 1 (no retry change)", n)
				}
			})
		})
	}
}

// Contrast for F1: with usable headers and retries exhausted, the SDK also
// returns no response, only the text "too many requests". The adapter maps
// that exact text to ErrRateLimited (noResponseErr). That is string matching
// on an SDK-internal message; the header-parse failures above carry different
// text, so the only reliable 429 signal is the status observed by the
// transport.
func TestAuditF1ExhaustedRetriesTextOnly(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return audit429At(0), nil
	}}
	r := readerOverTransport(t, rt, Options{MaxRetries: 1})
	synctest.Test(t, func(t *testing.T) {
		_, resp, err := r.api.UserAPI.GetUser(context.Background(), "a@example.com").Execute()
		if err == nil || err.Error() != "too many requests" {
			t.Fatalf("SDK err = %v, want exactly %q", err, "too many requests")
		}
		if resp != nil && resp.Response != nil {
			t.Errorf("SDK returned a response; want nil")
		}
		if n := rt.calls(); n != 2 {
			t.Errorf("attempts = %d, want 2", n)
		}
	})
}

// F6: a retryable io.EOF is returned before the SDK increments its retry
// counter, so MaxRetries does not bound it. Seven synthetic EOFs then a 200:
// 8 attempts succeed with default options, more than the 3 attempts a 429
// loop is limited to. The EOFs have no HTTP response (status 0 at the
// transport). Finite on purpose: an endless EOF would spin until the SDK's own
// context timeout.
func TestAuditF6EOFRetriesExceedDefaultAttempts(t *testing.T) {
	const eofs = 7
	rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
		if n <= eofs {
			return nil, io.EOF
		}
		return auditResp(200, nil, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		if n := rt.calls(); n != eofs+1 {
			t.Errorf("attempts = %d, want %d", n, eofs+1)
		}
		s := r.HTTPStats()
		if s.Attempts != eofs+1 || s.TransportFailures != eofs || s.RateLimited != 0 || s.Last == nil || s.Last.Status != 200 {
			t.Errorf("expected seven failed attempts followed by one success, got %+v", s)
		}
		if n, def := rt.calls(), defaultMaxRetries+1; n <= def {
			t.Errorf("attempts %d should exceed the default 429 limit %d", n, def)
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("virtual time = %v; EOF retries should not wait", d)
		}
		for i, st := range rt.observedStatuses()[:eofs] {
			if st != 0 {
				t.Errorf("attempt %d status = %d, want 0 (no response)", i+1, st)
			}
		}
	})
}

// F6 with NoRetries: the EOF loop ignores that setting too.
func TestAuditF6EOFRetriesIgnoreNoRetries(t *testing.T) {
	rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
		if n <= 3 {
			return nil, io.EOF
		}
		return auditResp(200, nil, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	synctest.Test(t, func(t *testing.T) {
		if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
			t.Fatalf("GetUser: %v", err)
		}
		if n := rt.calls(); n != 4 {
			t.Errorf("attempts = %d, want 4 despite NoRetries", n)
		}
	})
}
