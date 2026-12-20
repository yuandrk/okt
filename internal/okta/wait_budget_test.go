package okta

// --max-wait tests. Nothing sleeps: the SDK's retry delays run on virtual time
// inside testing/synctest over an in-memory RoundTripper, and 429 responses
// come from audit429At (the SDK computes reset - Date + 1 s).

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type step func() (*http.Response, error)

func ok200() (*http.Response, error) { return auditResp(200, nil, auditUserJSON), nil }
func wait429(sec int) step {
	return func() (*http.Response, error) { return audit429At(sec), nil }
}
func eofStep() (*http.Response, error) { return nil, io.EOF }

// script answers attempt n with steps[n-1]; the last step repeats.
func script(steps ...step) func(int, *http.Request) (*http.Response, error) {
	return func(n int, _ *http.Request) (*http.Response, error) {
		return steps[min(n, len(steps))-1]()
	}
}

func withWait(ctx context.Context, d time.Duration) (context.Context, *WaitBudget) {
	b := NewWaitBudget(d)
	return WithWaitBudget(ctx, b), b
}

// getUser runs one call in a synctest bubble and reports the virtual time spent.
func getUser(t *testing.T, r *SDKReader, ctx context.Context) (elapsed time.Duration, err error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, err = r.GetUser(ctx, "a@example.com")
		elapsed = time.Since(start)
	})
	return elapsed, err
}

func TestWaitBudgetAbsentIsUnchanged(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(7), ok200)}
	r := readerOverTransport(t, rt, Options{})
	elapsed, err := getUser(t, r, context.Background())
	if err != nil || elapsed != 7*time.Second || rt.calls() != 2 {
		t.Fatalf("err=%v elapsed=%v calls=%d", err, elapsed, rt.calls())
	}
	if WaitBudgetFrom(context.Background()) != nil || WithWaitBudget(context.Background(), nil) != context.Background() {
		t.Error("a nil budget must leave the context unchanged")
	}
	if (*WaitBudget)(nil).Exceeded() {
		t.Error("nil budget cannot be exceeded")
	}
}

// An exact fit is allowed and the wait is the SDK's own, never shortened; one
// second less is refused before the wait starts and before any retry is sent.
func TestWaitBudgetExactFitAndRefusal(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(5), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), 5*time.Second)
	elapsed, err := getUser(t, r, ctx)
	if err != nil || elapsed != 5*time.Second || rt.calls() != 2 || b.Used() != 5*time.Second || b.Exceeded() {
		t.Fatalf("exact fit: err=%v elapsed=%v calls=%d used=%v exceeded=%v", err, elapsed, rt.calls(), b.Used(), b.Exceeded())
	}

	rt = &auditTransport{fn: script(wait429(5), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 5*time.Second-time.Nanosecond)
	elapsed, err = getUser(t, r, ctx)
	if !errors.Is(err, ErrWaitBudgetExceeded) || errors.Is(err, ErrRateLimited) || elapsed != 0 || rt.calls() != 1 || !b.Exceeded() || b.Used() != 0 {
		t.Fatalf("refusal: err=%v elapsed=%v calls=%d used=%v", err, elapsed, rt.calls(), b.Used())
	}
	// The real 429 stays in the statistics; nothing in the error carries raw text.
	if s := r.HTTPStats(); s.Attempts != 1 || s.RateLimited != 1 || s.Last == nil || s.Last.Status != 429 {
		t.Errorf("stats: %+v", s)
	}
	for _, leak := range []string{"example.com", fakeToken, "http", "E0000047"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestWaitBudgetZero(t *testing.T) {
	// A real wait is refused...
	rt := &auditTransport{fn: script(wait429(1), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withWait(context.Background(), 0)
	if _, err := getUser(t, r, ctx); !errors.Is(err, ErrWaitBudgetExceeded) || rt.calls() != 1 {
		t.Fatalf("err=%v calls=%d", err, rt.calls())
	}
	// ...but a retry that waits 0 (reset in the past or now) costs nothing.
	for _, sec := range []int{0, -1, -3600} {
		rt = &auditTransport{fn: script(wait429(sec), ok200)}
		r = readerOverTransport(t, rt, Options{})
		ctx, b := withWait(context.Background(), 0)
		if elapsed, err := getUser(t, r, ctx); err != nil || elapsed != 0 || rt.calls() != 2 || b.Exceeded() {
			t.Errorf("wait %ds: err=%v elapsed=%v calls=%d", sec, err, elapsed, rt.calls())
		}
	}
	// Plain requests never touch the budget.
	rt = &auditTransport{fn: script(ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), 0)
	if _, err := getUser(t, r, ctx); err != nil || b.Exceeded() {
		t.Fatal(err)
	}
}

// Delays add up across the retries of one call; each is checked against what
// remains, and the SDK's 30 s cap applies before the charge.
func TestWaitBudgetCumulativeWithinCall(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(3), wait429(3), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), 6*time.Second)
	if el, err := getUser(t, r, ctx); err != nil || el != 6*time.Second || b.Used() != 6*time.Second {
		t.Fatalf("err=%v elapsed=%v used=%v", err, el, b.Used())
	}

	rt = &auditTransport{fn: script(wait429(3), wait429(3), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 5*time.Second)
	el, err := getUser(t, r, ctx)
	if !errors.Is(err, ErrWaitBudgetExceeded) || el != 3*time.Second || rt.calls() != 2 || b.Used() != 3*time.Second {
		t.Fatalf("err=%v elapsed=%v calls=%d used=%v", err, el, rt.calls(), b.Used())
	}

	// A far-future reset is capped at 30 s by the SDK, and so is the charge.
	rt = &auditTransport{fn: script(wait429(100000), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 30*time.Second)
	// The SDK deadline and retry timer coincide. Assert the charge, not which timer wins.
	if el, err := getUser(t, r, ctx); b.Exceeded() || el != 30*time.Second || b.Used() != 30*time.Second {
		t.Fatalf("cap: err=%v elapsed=%v used=%v", err, el, b.Used())
	}
}

// The budget is shared by pages, calls and readers of both credential kinds.
func TestWaitBudgetSharedAcrossCallsAndReaders(t *testing.T) {
	mk := func(bearer bool) *SDKReader {
		rt := &auditTransport{fn: script(wait429(4), ok200)}
		opts := Options{HTTPClient: &http.Client{Transport: rt}}
		var r *SDKReader
		var err error
		if bearer {
			r, err = NewBearerSDKReader(testOrgURL, fakeToken, opts)
		} else {
			r, err = NewSDKReader(testOrgURL, fakeToken, opts)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ssws, bearer, third := mk(false), mk(true), mk(false)
	synctest.Test(t, func(t *testing.T) {
		ctx, b := withWait(context.Background(), 10*time.Second)
		for _, r := range []*SDKReader{ssws, bearer} {
			if _, err := r.GetUser(ctx, "a@example.com"); err != nil {
				t.Fatal(err)
			}
		}
		if b.Used() != 8*time.Second {
			t.Fatalf("used = %v", b.Used())
		}
		// 2 s remain; a 4 s delay of a third reader does not fit.
		if _, err := third.GetUser(ctx, "a@example.com"); !errors.Is(err, ErrWaitBudgetExceeded) {
			t.Fatalf("err = %v", err)
		}
		if !b.Exceeded() || b.Used() != 8*time.Second {
			t.Errorf("exceeded=%v used=%v", b.Exceeded(), b.Used())
		}
	})
}

// A 429 the SDK will not retry is not a wait: exhausted retries, NoRetries and
// malformed headers are charged nothing and keep their own verdict.
func TestWaitBudgetTerminalAnd429NotCharged(t *testing.T) {
	// Default 2 retries: two charged delays, the third 429 is terminal.
	rt := &auditTransport{fn: script(wait429(1))}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), 2*time.Second)
	el, err := getUser(t, r, ctx)
	assertRateLimited(t, err)
	if errors.Is(err, ErrWaitBudgetExceeded) || b.Exceeded() || b.Used() != 2*time.Second || rt.calls() != 3 || el != 2*time.Second {
		t.Fatalf("err=%v used=%v calls=%d elapsed=%v", err, b.Used(), rt.calls(), el)
	}

	rt = &auditTransport{fn: script(wait429(30))}
	r = readerOverTransport(t, rt, Options{NoRetries: true})
	ctx, b = withWait(context.Background(), 0)
	_, err = getUser(t, r, ctx)
	assertRateLimited(t, err)
	if b.Exceeded() || rt.calls() != 1 {
		t.Fatalf("NoRetries: exceeded=%v calls=%d", b.Exceeded(), rt.calls())
	}

	// MaxRetries 1 honored by the gate: 2nd 429 is terminal, not charged.
	rt = &auditTransport{fn: script(wait429(2))}
	r = readerOverTransport(t, rt, Options{MaxRetries: 1})
	ctx, b = withWait(context.Background(), 2*time.Second)
	_, err = getUser(t, r, ctx)
	assertRateLimited(t, err)
	if b.Exceeded() || b.Used() != 2*time.Second || rt.calls() != 2 {
		t.Fatalf("MaxRetries 1: used=%v calls=%d", b.Used(), rt.calls())
	}

	for name, mut := range map[string]func(*http.Response){
		"no Date":  func(r *http.Response) { r.Header.Del("Date") },
		"bad Date": func(r *http.Response) { r.Header.Set("Date", "yesterday") },
		"no reset": func(r *http.Response) { r.Header.Del("X-Rate-Limit-Reset") },
		"bad reset": func(r *http.Response) {
			r.Header.Set("X-Rate-Limit-Reset", "soon")
		},
	} {
		rt = &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
			resp := audit429At(50)
			mut(resp)
			return resp, nil
		}}
		r = readerOverTransport(t, rt, Options{})
		ctx, b = withWait(context.Background(), 0)
		_, err = getUser(t, r, ctx)
		if !errors.Is(err, ErrRateLimited) || errors.Is(err, ErrWaitBudgetExceeded) || b.Exceeded() || rt.calls() != 1 {
			t.Errorf("%s: err=%v exceeded=%v calls=%d", name, err, b.Exceeded(), rt.calls())
		}
	}
}

// The SDK keeps the previous delay through an io.EOF that follows a 429 and
// sleeps it again; the budget must charge that too.
func TestWaitBudgetEOFAfter429CarriesPreviousDelay(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(5), step(eofStep), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), 10*time.Second)
	el, err := getUser(t, r, ctx)
	if err != nil || el != 10*time.Second || b.Used() != 10*time.Second || rt.calls() != 3 {
		t.Fatalf("both delays fit: err=%v elapsed=%v used=%v calls=%d", err, el, b.Used(), rt.calls())
	}

	rt = &auditTransport{fn: script(wait429(5), step(eofStep), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 9*time.Second)
	el, err = getUser(t, r, ctx)
	if !errors.Is(err, ErrWaitBudgetExceeded) || el != 5*time.Second || rt.calls() != 2 || b.Used() != 5*time.Second {
		t.Fatalf("EOF delay refused: err=%v elapsed=%v used=%v calls=%d", err, el, b.Used(), rt.calls())
	}

	// An EOF before any 429 retries at once (delay 0): free, even with a zero budget.
	rt = &auditTransport{fn: script(step(eofStep), step(eofStep), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 0)
	if _, err := getUser(t, r, ctx); err != nil || b.Exceeded() || rt.calls() != 3 {
		t.Fatalf("plain EOF: err=%v calls=%d", err, rt.calls())
	}

	// After the SDK ran out of 429 retries an EOF stops it as well: no charge.
	rt = &auditTransport{fn: script(wait429(1), wait429(1), wait429(1), step(eofStep), ok200)}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withWait(context.Background(), 2*time.Second)
	_, err = getUser(t, r, ctx)
	if b.Exceeded() || b.Used() != 2*time.Second {
		t.Fatalf("terminal 429 first: err=%v used=%v exceeded=%v", err, b.Used(), b.Exceeded())
	}
}

// A hostile reset can overflow the SDK's seconds-to-Duration product. The gate
// mirrors the SDK's own arithmetic, so it never charges less than the SDK
// would sleep and never overflows its own sum.
func TestWaitBudgetOverflowingResetMirrorsSDK(t *testing.T) {
	for _, reset := range []int64{-9_000_000_000_000_000_000, -9_223_372_036_854_000_000, 9_000_000_000_000_000_000} {
		secs := reset - auditDateUnix + 1
		secs = min(secs, maxBackoffSeconds)
		want := time.Second * time.Duration(secs) // the SDK's exact expression
		rt := &auditTransport{fn: script(func() (*http.Response, error) {
			resp := audit429At(0)
			resp.Header.Set("X-Rate-Limit-Reset", strconv.FormatInt(reset, 10))
			return resp, nil
		}, ok200)}
		r := readerOverTransport(t, rt, Options{})
		ctx, b := withWait(context.Background(), 40*time.Second)
		el, err := getUser(t, r, ctx)
		switch {
		case want <= 0: // the SDK's timer fires at once
			if err != nil || el != 0 || b.Used() != 0 {
				t.Errorf("reset %d (wait %v): err=%v elapsed=%v used=%v", reset, want, err, el, b.Used())
			}
		case want > 40*time.Second:
			if !errors.Is(err, ErrWaitBudgetExceeded) || rt.calls() != 1 {
				t.Errorf("reset %d (wait %v): err=%v calls=%d", reset, want, err, rt.calls())
			}
		default:
			if err != nil || el != want || b.Used() != want {
				t.Errorf("reset %d (wait %v): err=%v elapsed=%v used=%v", reset, want, err, el, b.Used())
			}
		}
	}
	// The sum can never overflow: a limit near the maximum and a big delay.
	b := NewWaitBudget(1<<63 - 1)
	if !b.reserve(time.Hour) || b.reserve(1<<63-1) || !b.Exceeded() {
		t.Error("reserve must compare against the remainder, not add")
	}
}

// A body that cannot be drained would make the SDK retry with its stale delay
// and no retry count. Under --max-wait it is a permanent, sanitized stop.
type failingBody struct{ closed atomic.Bool }

func (f *failingBody) Read([]byte) (int, error) {
	return 0, errors.New("secret boom https://x.example.com/00u123")
}
func (f *failingBody) Close() error { f.closed.Store(true); return nil }

func TestWaitBudgetUndrainable429IsPermanent(t *testing.T) {
	body := &failingBody{}
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		resp := audit429At(5)
		resp.Body = body
		return resp, nil
	}}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withWait(context.Background(), time.Hour)
	el, err := getUser(t, r, ctx)
	assertRateLimited(t, err)
	if rt.calls() != 1 || el != 0 || b.Used() != 0 || !body.closed.Load() {
		t.Fatalf("calls=%d elapsed=%v used=%v closed=%v", rt.calls(), el, b.Used(), body.closed.Load())
	}
	for _, leak := range []string{"boom", "example.com", "00u123"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
	if s := r.HTTPStats(); s.RateLimited != 1 {
		t.Errorf("the 429 must stay in the stats: %+v", s)
	}
}

// A refused 429 closes its body.
func TestWaitBudgetRefusalClosesBody(t *testing.T) {
	var closed atomic.Bool
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		resp := audit429At(5)
		resp.Body = closeSpy{strings.NewReader("{}"), &closed}
		return resp, nil
	}}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withWait(context.Background(), 0)
	if _, err := getUser(t, r, ctx); !errors.Is(err, ErrWaitBudgetExceeded) || !closed.Load() {
		t.Fatalf("err=%v closed=%v", err, closed.Load())
	}
}

type closeSpy struct {
	io.Reader
	closed *atomic.Bool
}

func (c closeSpy) Close() error { c.closed.Store(true); return nil }

// Cancellation wins, but later calls cannot reuse an already scheduled wait.
func TestWaitBudgetCancelDuringWait(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(25), ok200)}
	r := readerOverTransport(t, rt, Options{})
	r2 := readerOverTransport(t, &auditTransport{fn: script(wait429(25), ok200)}, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx, b := withWait(context.Background(), 30*time.Second)
		cctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			_, err := r.GetUser(cctx, "a@example.com")
			done <- err
		}()
		synctest.Wait()
		if b.Used() != 25*time.Second {
			t.Fatalf("a scheduled delay is charged when it starts: %v", b.Used())
		}
		cancel()
		err := <-done
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrWaitBudgetExceeded) {
			t.Fatalf("err = %v", err)
		}
		if b.Used() != 25*time.Second || b.Exceeded() {
			t.Errorf("interrupted wait lost its charge: used=%v", b.Used())
		}
		if _, err := r2.GetUser(ctx, "a@example.com"); !errors.Is(err, ErrWaitBudgetExceeded) {
			t.Errorf("later call: %v", err)
		}
	})
}

func TestWaitBudgetDeadlineDuringWaitWins(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(25), ok200)}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx, b := withWait(context.Background(), 30*time.Second)
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, err := r.GetUser(dctx, "a@example.com")
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrWaitBudgetExceeded) || b.Used() != 25*time.Second {
			t.Fatalf("err=%v used=%v", err, b.Used())
		}
	})
}

// A context that is already cancelled when the 429 arrives wins over the
// budget: the caller sees the cancellation, not a budget stop.
func TestWaitBudgetCancelledBeforeGateWins(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		cancel()
		return audit429At(5), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	wctx, b := withWait(ctx, 0)
	_, err := getUser(t, r, wctx)
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrWaitBudgetExceeded) || b.Exceeded() {
		t.Fatalf("err=%v exceeded=%v", err, b.Exceeded())
	}
}

// Concurrent calls draw from one pool: exactly limit/delay of them can wait.
func TestWaitBudgetConcurrentCalls(t *testing.T) {
	readers := make([]*SDKReader, 8)
	for i := range readers {
		rt := &auditTransport{fn: script(wait429(2), ok200)}
		r, err := NewSDKReader(testOrgURL, fakeToken, Options{HTTPClient: &http.Client{Transport: rt}})
		if err != nil {
			t.Fatal(err)
		}
		readers[i] = r
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, b := withWait(context.Background(), 10*time.Second)
		var okN, stopN atomic.Int32
		var wg sync.WaitGroup
		for _, r := range readers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := r.GetUser(ctx, "a@example.com")
				switch {
				case err == nil:
					okN.Add(1)
				case errors.Is(err, ErrWaitBudgetExceeded):
					stopN.Add(1)
				default:
					t.Errorf("err = %v", err)
				}
			}()
		}
		wg.Wait()
		if okN.Load() != 5 || stopN.Load() != 3 || b.Used() != 10*time.Second || !b.Exceeded() {
			t.Errorf("ok=%d stopped=%d used=%v", okN.Load(), stopN.Load(), b.Used())
		}
	})
}

// --max-requests still applies after a charged wait; the wait that was served
// stays charged, and the request stop is the reported error.
func TestWaitBudgetWithRequestBudget(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(3), ok200)}
	r := readerOverTransport(t, rt, Options{})
	wctx, w := withWait(context.Background(), time.Minute)
	rctx, rb := withBudget(1)
	_ = rb
	ctx := WithRequestBudget(wctx, RequestBudgetFrom(rctx))
	el, err := getUser(t, r, ctx)
	if !errors.Is(err, ErrRequestBudgetExceeded) || errors.Is(err, ErrWaitBudgetExceeded) || rt.calls() != 1 || el != 3*time.Second || w.Used() != 3*time.Second {
		t.Fatalf("err=%v calls=%d elapsed=%v used=%v", err, rt.calls(), el, w.Used())
	}
}

// The logs mapper (logsErr) reports the wait stop too, with no raw text.
func TestWaitBudgetStopInLogsPath(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(5), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withWait(context.Background(), time.Second)
	synctest.Test(t, func(t *testing.T) {
		_, err := r.GetLogEvent(ctx, testEventUUID, eventSince, eventUntil, false)
		if !errors.Is(err, ErrWaitBudgetExceeded) || rt.calls() != 1 {
			t.Fatalf("calls=%d err=%v", rt.calls(), err)
		}
	})
}

func TestWaitBudgetNegativeLimitIsZero(t *testing.T) {
	if b := NewWaitBudget(-time.Second); b.Limit() != 0 || b.reserve(1) {
		t.Error("a negative limit must behave as zero")
	}
}
