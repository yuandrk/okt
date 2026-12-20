package okta

// Tests for the opt-in HTTP diagnostics. Synthetic transports only: no
// sockets, no tenant, no credentials.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func debugCtx(ctx context.Context) (context.Context, *bytes.Buffer, *DebugSink) {
	var buf bytes.Buffer
	s := NewDebugSink(&buf)
	return WithDebug(ctx, s), &buf, s
}

func debugLines(t *testing.T, buf *bytes.Buffer) []string {
	t.Helper()
	out := strings.TrimRight(buf.String(), "\n")
	if out == "" {
		return nil
	}
	lines := strings.Split(out, "\n")
	for _, l := range lines {
		if !strings.HasPrefix(l, "[DEBUG] ") {
			t.Fatalf("line without prefix: %q", l)
		}
		for _, r := range l {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("control character in %q", l)
			}
		}
	}
	return lines
}

func TestDebugSuccessLine(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return auditResp(200, map[string]string{
			"X-Okta-Request-Id": "reqAbc-123_x", "X-Rate-Limit-Limit": "100",
			"X-Rate-Limit-Remaining": "0", "X-Rate-Limit-Reset": "1700000000",
		}, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{})
	ctx, buf, s := debugCtx(context.Background())
	if _, err := r.GetUser(ctx, "secret.person@example.com"); err != nil {
		t.Fatal(err)
	}
	s.Summary(time.Second, 0)
	lines := debugLines(t, buf)
	re := regexp.MustCompile(`^\[DEBUG\] http attempt=1 call=1 try=1 retry=false GET /api/v1/users/\{id\} status=200 ms=\d+ request_id=reqAbc-123_x rate_limit=100 rate_remaining=0 rate_reset=1700000000 next=final$`)
	if len(lines) != 2 || !re.MatchString(lines[0]) {
		t.Fatalf("lines: %q", lines)
	}
	if !strings.Contains(lines[1], "http summary attempts=1 calls=1 retries=0 2xx=1") || !strings.HasSuffix(lines[1], "exit=0") {
		t.Errorf("summary: %q", lines[1])
	}
	for _, leak := range []string{"secret.person", "example.com", fakeToken, "SSWS", "Bearer"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("leak %q in %q", leak, buf.String())
		}
	}
}

// 403 carries the Okta error code from the body the SDK reads anyway; the
// error the caller gets is the same with and without the sink.
func TestDebug403ErrorCodeAndParity(t *testing.T) {
	const body = `{"errorCode":"E0000006","errorSummary":"secret-summary","errorCauses":[{"errorSummary":"secret-cause"}]}`
	mk := func() *auditTransport {
		return &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
			return auditResp(403, map[string]string{"X-Okta-Request-Id": "req403"}, body), nil
		}}
	}
	rt1, rt2 := mk(), mk()
	_, e1 := readerOverTransport(t, rt1, Options{}).GetUser(context.Background(), "a")
	ctx, buf, _ := debugCtx(context.Background())
	_, e2 := readerOverTransport(t, rt2, Options{}).GetUser(ctx, "a")
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() || rt1.calls() != rt2.calls() {
		t.Fatalf("parity: %v | %v calls %d %d", e1, e2, rt1.calls(), rt2.calls())
	}
	var api1, api2 *APIError
	if !errors.As(e1, &api1) || !errors.As(e2, &api2) || *api1 != *api2 {
		t.Errorf("api errors differ: %v %v", e1, e2)
	}
	lines := debugLines(t, buf)
	if len(lines) != 1 || !strings.Contains(lines[0], "status=403") || !strings.Contains(lines[0], "okta_error=E0000006") || !strings.Contains(lines[0], "request_id=req403") {
		t.Fatalf("lines: %q", lines)
	}
	for _, leak := range []string{"secret-summary", "secret-cause", "errorSummary"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("leak %q", leak)
		}
	}
}

// A 429 with a retry: the second attempt is a retry of the same call, the next
// SDK call is a new request; the delay is the planned one, not measured.
func TestDebug429RetryThenNewRequest(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(3), ok200, ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, buf, s := debugCtx(context.Background())
	synctest.Test(t, func(t *testing.T) {
		if _, err := r.GetUser(ctx, "a"); err != nil {
			t.Fatal(err)
		}
		if _, err := r.GetUser(ctx, "b"); err != nil {
			t.Fatal(err)
		}
	})
	s.Summary(0, 0)
	lines := debugLines(t, buf)
	if len(lines) != 4 {
		t.Fatalf("lines: %q", lines)
	}
	for i, want := range []string{
		"attempt=1 call=1 try=1 retry=false GET /api/v1/users/{id} status=429",
		"attempt=2 call=1 try=2 retry=true GET /api/v1/users/{id} status=200",
		"attempt=3 call=2 try=1 retry=false GET /api/v1/users/{id} status=200",
	} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d = %q, want %q", i, lines[i], want)
		}
	}
	if !strings.Contains(lines[0], "okta_error=E0000047") || !strings.Contains(lines[0], "next=retry planned_wait_s=3") || !strings.Contains(lines[1], "next=final") {
		t.Errorf("lines: %q", lines)
	}
	if !strings.Contains(lines[3], "attempts=3 calls=2 retries=1") || !strings.Contains(lines[3], "rate_limited=1") {
		t.Errorf("summary: %q", lines[3])
	}
	if got := r.HTTPStats(); got.Attempts != 3 || got.RateLimited != 1 {
		t.Errorf("stats: %+v", got)
	}
}

// A terminal 429 (retries exhausted) is final: no planned delay.
func TestDebugTerminal429HasNoPlannedWait(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(1))}
	r := readerOverTransport(t, rt, Options{MaxRetries: 1})
	ctx, buf, _ := debugCtx(context.Background())
	synctest.Test(t, func(t *testing.T) { _, _ = r.GetUser(ctx, "a") })
	lines := debugLines(t, buf)
	if len(lines) != 2 || !strings.Contains(lines[0], "next=retry planned_wait_s=1") || !strings.Contains(lines[1], "retry=true") || !strings.Contains(lines[1], "next=final") {
		t.Fatalf("lines: %q", lines)
	}
}

func TestDebugTimeoutAndFailureNeverEchoURL(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return nil, &debugTimeoutErr{`Get "https://secret-org.example/api/v1/users/x?q=secret": secret-detail`}
	}}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	ctx, buf, s := debugCtx(context.Background())
	_, err := r.GetUser(ctx, "a")
	if err == nil {
		t.Fatal("want error")
	}
	s.Summary(0, 2)
	lines := debugLines(t, buf)
	if len(lines) != 2 || !strings.Contains(lines[0], "failure=timeout") || strings.Contains(lines[0], "status=") || !strings.Contains(lines[1], "transport_failures=1") || !strings.HasSuffix(lines[1], "exit=2") {
		t.Fatalf("lines: %q", lines)
	}
	for _, leak := range []string{"secret", "example", "?q"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("leak %q", leak)
		}
	}
}

type debugTimeoutErr struct{ msg string }

func (e *debugTimeoutErr) Error() string   { return e.msg }
func (e *debugTimeoutErr) Timeout() bool   { return true }
func (e *debugTimeoutErr) Temporary() bool { return false }

func TestDebugRequestBudgetStop(t *testing.T) {
	rt := &auditTransport{fn: script(ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, buf, s := debugCtx(WithRequestBudget(context.Background(), NewRequestBudget(1)))
	if _, err := r.GetUser(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	_, err := r.GetUser(ctx, "b")
	if !errors.Is(err, ErrRequestBudgetExceeded) || rt.calls() != 1 {
		t.Fatalf("err=%v calls=%d", err, rt.calls())
	}
	s.Summary(0, 2)
	lines := debugLines(t, buf)
	if len(lines) != 3 || lines[1] != "[DEBUG] http stop=request-budget GET /api/v1/users/{id} used=1 limit=1" {
		t.Fatalf("lines: %q", lines)
	}
	// The refused attempt is a stop, not an attempt: totals match api-stats.
	if !strings.Contains(lines[2], "attempts=1 ") || !strings.Contains(lines[2], "budget_stops=1") || r.HTTPStats().Attempts != 1 {
		t.Errorf("summary: %q", lines[2])
	}
}

func TestDebugWaitBudgetStop(t *testing.T) {
	rt := &auditTransport{fn: script(wait429(5), ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, buf, s := debugCtx(context.Background())
	ctx, _ = withWait(ctx, time.Second)
	synctest.Test(t, func(t *testing.T) {
		if _, err := r.GetUser(ctx, "a"); !errors.Is(err, ErrWaitBudgetExceeded) {
			t.Fatalf("err=%v", err)
		}
	})
	s.Summary(0, 2)
	lines := debugLines(t, buf)
	if len(lines) != 3 || !strings.Contains(lines[0], "status=429") || !strings.Contains(lines[0], "okta_error=E0000047") ||
		lines[1] != "[DEBUG] http stop=wait-budget call=1 try=1 GET /api/v1/users/{id}" || !strings.Contains(lines[2], "wait_stops=1") || !strings.Contains(lines[2], "attempts=1 ") {
		t.Fatalf("lines: %q", lines)
	}
}

// EOF retries reuse the previous delay.
func TestDebugEOFRetryIsPlanned(t *testing.T) {
	rt := &auditTransport{fn: script(eofStep, ok200)}
	r := readerOverTransport(t, rt, Options{})
	ctx, buf, _ := debugCtx(context.Background())
	synctest.Test(t, func(t *testing.T) {
		if _, err := r.GetUser(ctx, "a"); err != nil {
			t.Fatal(err)
		}
	})
	lines := debugLines(t, buf)
	if len(lines) != 2 || !strings.Contains(lines[0], "failure=eof") || !strings.Contains(lines[0], "next=retry planned_wait_s=0") || !strings.Contains(lines[1], "retry=true") {
		t.Fatalf("lines: %q", lines)
	}
}

// Hostile values: the route, request ID and error code are validated; nothing
// from the tenant or the body can add lines or control characters.
func TestDebugHostileValues(t *testing.T) {
	for name, tc := range map[string]struct {
		hdr  map[string]string
		body string
		want []string
		deny []string
	}{
		"bad request id":  {map[string]string{"X-Okta-Request-Id": "abc\r\n[DEBUG] forged"}, `{"errorCode":"E0000006"}`, []string{"request_id=invalid"}, []string{"forged"}},
		"long request id": {map[string]string{"X-Okta-Request-Id": strings.Repeat("a", 65)}, `{}`, []string{"request_id=invalid"}, []string{"aaaa"}},
		"bad error code":  {nil, `{"errorCode":"E0000006\n[DEBUG] forged"}`, nil, []string{"forged", "okta_error"}},
		"code not Okta":   {nil, `{"errorCode":"secret-token-abc"}`, nil, []string{"secret", "okta_error"}},
		"nested only":     {nil, `{"cause":{"errorCode":"E0000006"}}`, nil, []string{"okta_error"}},
		"not JSON":        {nil, `not JSON "errorCode":"E0000006"`, nil, []string{"okta_error"}},
		"huge body":       {nil, strings.Repeat("x", 100000) + `{"errorCode":"E0000006"}`, nil, []string{"okta_error", "xxxx"}},
	} {
		t.Run(name, func(t *testing.T) {
			rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
				return auditResp(500, tc.hdr, tc.body), nil
			}}
			r := readerOverTransport(t, rt, Options{})
			ctx, buf, _ := debugCtx(context.Background())
			_, _ = r.GetUser(ctx, "a")
			lines := debugLines(t, buf)
			if len(lines) != 1 || !strings.Contains(lines[0], "status=500") {
				t.Fatalf("lines: %q", lines)
			}
			for _, w := range tc.want {
				if !strings.Contains(lines[0], w) {
					t.Errorf("missing %q in %q", w, lines[0])
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(lines[0], d) {
					t.Errorf("leak %q in %q", d, lines[0])
				}
			}
		})
	}
}

func TestRouteLabel(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/api/v1/users/00u1abc", "GET /api/v1/users/{id}"},
		{"GET", "/api/v1/users/a@example.com/", "GET /api/v1/users/{id}"},
		{"GET", "/api/v1/users/me", "GET /api/v1/users/{id}"},
		{"GET", "/api/v1/groups/rules/0pr1", "GET /api/v1/groups/rules/{id}"},
		{"GET", "/api/v1/groups/rules", "GET /api/v1/groups/{id}"}, // a segment is opaque
		{"POST", "/api/v1/policies/simulate", "POST /api/v1/policies/simulate"},
		{"GET", "/api/v1/apps/0oa1/users/00u1", "GET /api/v1/apps/{id}/users/{id}"},
		{"GET", "/api/v1/users/00u1/secrets", "GET " + unknownRoute},
		{"GET", "/api/v1/authn/token-secret", "GET " + unknownRoute},
		{"GET", "/api/v1/users//roles", "GET " + unknownRoute},
		{"GET", "", "GET " + unknownRoute},
		{"BREW\nX", "/api/v1/logs", "OTHER /api/v1/logs"},
	} {
		if got := routeLabel(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %q = %q, want %q", tc.method, tc.path, got, tc.want)
		}
	}
}

// Debug is observation only: same requests, same results, same body bytes.
func TestDebugDoesNotChangeBodyOrRequests(t *testing.T) {
	var seen []string
	mk := func() *auditTransport {
		return &auditTransport{fn: func(_ int, req *http.Request) (*http.Response, error) {
			seen = append(seen, req.Method+" "+req.URL.RequestURI())
			return auditResp(200, nil, auditUserJSON), nil
		}}
	}
	rt1, rt2 := mk(), mk()
	u1, e1 := readerOverTransport(t, rt1, Options{}).GetUser(context.Background(), "a")
	ctx, _, _ := debugCtx(context.Background())
	u2, e2 := readerOverTransport(t, rt2, Options{}).GetUser(ctx, "a")
	if e1 != nil || e2 != nil || u1 != u2 || len(seen) != 2 || seen[0] != seen[1] {
		t.Fatalf("u1=%+v u2=%+v e=%v %v seen=%q", u1, u2, e1, e2, seen)
	}
}

func TestDebugBodyReportsOnceAndPassesBytes(t *testing.T) {
	var buf bytes.Buffer
	s := NewDebugSink(&buf)
	b := &debugBody{ReadCloser: io.NopCloser(strings.NewReader(`{"errorCode":"E0000001"}`)), s: s, head: "h", tail: "t"}
	s.pending[b] = struct{}{}
	got, err := io.ReadAll(b)
	_ = b.Close()
	s.Flush()
	if err != nil || string(got) != `{"errorCode":"E0000001"}` || buf.String() != "[DEBUG] h okta_error=E0000001t\n" {
		t.Fatalf("got=%q err=%v out=%q", got, err, buf.String())
	}
}

func TestDebugUnclosedBodyIsFlushed(t *testing.T) {
	var buf bytes.Buffer
	s := NewDebugSink(&buf)
	b := &debugBody{ReadCloser: io.NopCloser(strings.NewReader("{}")), s: s, head: "h", tail: " t"}
	s.pending[b] = struct{}{}
	s.Summary(0, -1)
	lines := debugLines(t, &buf)
	if len(lines) != 2 || lines[0] != "[DEBUG] h t" || strings.Contains(lines[1], "exit=") {
		t.Fatalf("lines: %q", lines)
	}
}

func TestNoSinkIsNoOp(t *testing.T) {
	if DebugFrom(context.Background()) != nil || WithDebug(context.Background(), nil) != context.Background() {
		t.Error("nil sink must leave the context alone")
	}
}
