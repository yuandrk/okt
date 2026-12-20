package okta

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const budgetGroupsJSON = `[{"id":"00g1","profile":{"name":"G"}}]`

func okUser(int, *http.Request) (*http.Response, error) {
	return auditResp(200, nil, auditUserJSON), nil
}

func withBudget(n uint64) (context.Context, *RequestBudget) {
	b := NewRequestBudget(n)
	return WithRequestBudget(context.Background(), b), b
}

func TestBudgetAbsentIsUnlimited(t *testing.T) {
	rt := &auditTransport{fn: okUser}
	r := readerOverTransport(t, rt, Options{})
	for i := 0; i < 25; i++ {
		if _, err := r.GetUser(context.Background(), "a@example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if RequestBudgetFrom(context.Background()) != nil || WithRequestBudget(context.Background(), nil) != context.Background() {
		t.Error("a nil budget must leave the context unchanged")
	}
}

func TestBudgetZeroSendsNothing(t *testing.T) {
	rt := &auditTransport{fn: okUser}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(0)
	_, err := r.GetUser(ctx, "a@example.com")
	if !errors.Is(err, ErrRequestBudgetExceeded) {
		t.Fatalf("err = %v, want ErrRequestBudgetExceeded", err)
	}
	if rt.calls() != 0 {
		t.Errorf("transport saw %d attempts, want 0", rt.calls())
	}
	if s := r.HTTPStats(); s.Attempts != 0 || s.Last != nil {
		t.Errorf("a refused attempt must not reach stats: %+v", s)
	}
	if !b.Exceeded() || b.Used() != 0 || b.Limit() != 0 {
		t.Errorf("budget state: exceeded=%v used=%d limit=%d", b.Exceeded(), b.Used(), b.Limit())
	}
	for _, leak := range []string{"example.com", "00u", fakeToken, "http"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestBudgetExactBoundaryIsNotAnError(t *testing.T) {
	rt := &auditTransport{fn: okUser}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(3)
	for i := 0; i < 3; i++ {
		if _, err := r.GetUser(ctx, "a@example.com"); err != nil {
			t.Fatalf("call %d within budget: %v", i+1, err)
		}
	}
	if b.Exceeded() || b.Used() != 3 {
		t.Fatalf("exactly N attempts must not exceed: exceeded=%v used=%d", b.Exceeded(), b.Used())
	}
	if _, err := r.GetUser(ctx, "a@example.com"); !errors.Is(err, ErrRequestBudgetExceeded) {
		t.Fatalf("N+1 err = %v", err)
	}
	if rt.calls() != 3 || r.HTTPStats().Attempts != 3 {
		t.Errorf("N+1 reached the network or stats: calls=%d stats=%d", rt.calls(), r.HTTPStats().Attempts)
	}
}

// Pages draw from the same budget: three pages need 3 attempts. With 2 the
// third page is refused and no partial list comes back.
func TestBudgetPagination(t *testing.T) {
	pages := func(n int, req *http.Request) (*http.Response, error) {
		resp := auditResp(200, nil, budgetGroupsJSON)
		if n < 3 {
			resp.Header.Set("Link", `<https://example.com/api/v1/users/x/groups?after=c`+string(rune('0'+n))+`>; rel="next"`)
		}
		return resp, nil
	}
	rt := &auditTransport{fn: pages}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withBudget(2)
	gs, err := r.ListUserGroups(ctx, "00u1")
	if !errors.Is(err, ErrRequestBudgetExceeded) || gs != nil {
		t.Fatalf("groups=%v err=%v", gs, err)
	}
	if rt.calls() != 2 {
		t.Errorf("calls = %d, want 2", rt.calls())
	}

	rt = &auditTransport{fn: pages}
	r = readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(3)
	if gs, err = r.ListUserGroups(ctx, "00u1"); err != nil || len(gs) != 3 || b.Exceeded() {
		t.Fatalf("exact budget: groups=%d err=%v exceeded=%v", len(gs), err, b.Exceeded())
	}
}

// 429 retries are attempts. Default options allow 1 + 2 retries.
func TestBudgetCountsRateLimitRetries(t *testing.T) {
	always429 := func(int, *http.Request) (*http.Response, error) { return audit429At(0), nil }

	rt := &auditTransport{fn: always429}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(2)
	_, err := r.GetUser(ctx, "a@example.com")
	if !errors.Is(err, ErrRequestBudgetExceeded) || errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want the budget stop, not a 429", err)
	}
	if rt.calls() != 2 || !b.Exceeded() {
		t.Errorf("calls=%d exceeded=%v", rt.calls(), b.Exceeded())
	}

	// Exactly the SDK's own three attempts: the 429 verdict stays a 429.
	rt = &auditTransport{fn: always429}
	r = readerOverTransport(t, rt, Options{})
	ctx, b = withBudget(3)
	_, err = r.GetUser(ctx, "a@example.com")
	assertRateLimited(t, err)
	if errors.Is(err, ErrRequestBudgetExceeded) || b.Exceeded() || rt.calls() != 3 {
		t.Errorf("no false budget error at the exact limit: calls=%d exceeded=%v err=%v", rt.calls(), b.Exceeded(), err)
	}
}

// Budget stop in a retry must also win in the log mapper (logsErr).
func TestBudgetStopInLogsPath(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return audit429At(0), nil }}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withBudget(1)
	_, err := r.GetLogEvent(ctx, testEventUUID, eventSince, eventUntil, false)
	if !errors.Is(err, ErrRequestBudgetExceeded) || rt.calls() != 1 {
		t.Fatalf("calls=%d err=%v", rt.calls(), err)
	}
}

// EOF retries are not bounded by MaxRetries, but they are bounded by the budget.
func TestBudgetCountsEOFRetries(t *testing.T) {
	eofThenOK := func(n int, _ *http.Request) (*http.Response, error) {
		if n <= 3 {
			return nil, io.EOF
		}
		return auditResp(200, nil, auditUserJSON), nil
	}
	rt := &auditTransport{fn: eofThenOK}
	r := readerOverTransport(t, rt, Options{})
	ctx, _ := withBudget(3)
	if _, err := r.GetUser(ctx, "a@example.com"); !errors.Is(err, ErrRequestBudgetExceeded) {
		t.Fatalf("err = %v", err)
	}
	if rt.calls() != 3 || r.HTTPStats().Attempts != 3 || r.HTTPStats().TransportFailures != 3 {
		t.Errorf("calls=%d stats=%+v", rt.calls(), r.HTTPStats())
	}

	rt = &auditTransport{fn: eofThenOK}
	r = readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(4)
	if _, err := r.GetUser(ctx, "a@example.com"); err != nil || b.Exceeded() || rt.calls() != 4 {
		t.Fatalf("exact budget over EOF retries: err=%v exceeded=%v calls=%d", err, b.Exceeded(), rt.calls())
	}
}

// One budget is shared by SSWS and Bearer readers of the same run.
func TestBudgetSharedAcrossReadersAndAuthModes(t *testing.T) {
	rt := &auditTransport{fn: okUser}
	ssws := readerOverTransport(t, rt, Options{})
	bearer, err := NewBearerSDKReader(testOrgURL, "bearer-not-real", Options{HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, b := withBudget(3)
	if _, err := ssws.GetUser(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := bearer.GetUser(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := ssws.GetUser(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]*SDKReader{"ssws": ssws, "bearer": bearer} {
		if _, err := r.GetUser(ctx, "a@example.com"); !errors.Is(err, ErrRequestBudgetExceeded) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if rt.calls() != 3 || !b.Exceeded() {
		t.Errorf("calls=%d exceeded=%v", rt.calls(), b.Exceeded())
	}
	// A different run has its own budget.
	if _, err := ssws.GetUser(context.Background(), "a@example.com"); err != nil {
		t.Errorf("an unrelated context must be unlimited: %v", err)
	}
}

func TestBudgetConcurrentCallsNeverExceedLimit(t *testing.T) {
	var inflight atomic.Int32
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		inflight.Add(1)
		return auditResp(200, nil, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	const limit, workers = 7, 40
	ctx, b := withBudget(limit)
	var wg sync.WaitGroup
	var ok, stopped, other atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.GetUser(ctx, "a@example.com")
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrRequestBudgetExceeded):
				stopped.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != limit || stopped.Load() != workers-limit || other.Load() != 0 {
		t.Errorf("ok=%d stopped=%d other=%d", ok.Load(), stopped.Load(), other.Load())
	}
	if rt.calls() != limit || r.HTTPStats().Attempts != limit || b.Used() != limit {
		t.Errorf("calls=%d stats=%d used=%d", rt.calls(), r.HTTPStats().Attempts, b.Used())
	}
}

// Cancellation wins over the budget and spends nothing.
func TestBudgetCancelledContextSpendsNothing(t *testing.T) {
	rt := &auditTransport{fn: okUser}
	r := readerOverTransport(t, rt, Options{})
	ctx, b := withBudget(1)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err := r.GetUser(ctx, "a@example.com")
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrRequestBudgetExceeded) {
		t.Fatalf("err = %v", err)
	}
	if b.Used() != 0 || b.Exceeded() || rt.calls() != 0 {
		t.Errorf("used=%d exceeded=%v calls=%d", b.Used(), b.Exceeded(), rt.calls())
	}
}

// The refusal reaches the mapper through the trace even when the SDK flattens
// the transport error to text.
func TestBudgetFlattenedErrorStillMaps(t *testing.T) {
	flat := errors.New(`Get "https://example.com/api/v1/users/x": ` + ErrRequestBudgetExceeded.Error())
	if err := wrapErr("get user", nil, flat); !errors.Is(err, ErrAPI) || strings.Contains(err.Error(), "example.com") {
		t.Errorf("flat text: %v", err)
	}
	tr := &callTrace{}
	tr.refuse()
	if err := tr.wrapErr("op", nil, errors.New("anything")); !errors.Is(err, ErrRequestBudgetExceeded) {
		t.Errorf("wrapErr: %v", err)
	}
	if err := tr.logsErr("op", nil, errors.New("anything")); !errors.Is(err, ErrRequestBudgetExceeded) {
		t.Errorf("logsErr: %v", err)
	}
}
