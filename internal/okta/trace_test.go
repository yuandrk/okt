package okta

// Tests for transport-observed 429 recovery and caller-context precedence.
// Everything is synthetic: an in-memory RoundTripper, no sockets. Timing cases
// run in testing/synctest (virtual time). SDK-only evidence stays in
// rate_limit_audit_test.go.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

const (
	traceSecretActor = "secret-actor@example.com"
	traceGroupsJSON  = `[{"id":"00g1","profile":{"name":"A"}}]`
)

// A 429 without Date/Reset: the SDK aborts with no response (F1).
func bare429() *http.Response {
	return auditResp(429, nil, `{"errorCode":"E0000047","errorSummary":"secret-body"}`)
}

func assertRecovered429(t *testing.T, err error) {
	t.Helper()
	assertRateLimited(t, err)
	if errors.Is(err, ErrAPI) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v matches an unrelated sentinel", err)
	}
	var api *APIError
	if errors.As(err, &api) && api.OktaCode != "" {
		t.Errorf("recovered 429 must not carry an Okta code, got %q", api.OktaCode)
	}
}

func TestCallTraceResetsOnEveryAttempt(t *testing.T) {
	_, tr := traceCall(context.Background())
	if tr.lostRateLimit(nil) {
		t.Fatal("fresh trace must not report 429")
	}
	tr.done(429)
	if !tr.lostRateLimit(nil) {
		t.Fatal("recorded 429 not visible")
	}
	tr.begin() // next attempt in flight
	if tr.lostRateLimit(nil) {
		t.Fatal("stale 429 survived a new attempt")
	}
	tr.done(429)
	if tr.lostRateLimit(&sdk.APIResponse{Response: &http.Response{StatusCode: 500}}) {
		t.Fatal("a real response must be classified by its own status")
	}
}

func TestOrdinaryCallRecoversLost429(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return bare429(), nil }}
	r := readerOverTransport(t, rt, Options{MaxRetries: 5})
	_, err := r.GetUser(context.Background(), "a@example.com")
	assertRecovered429(t, err)
	if n := rt.calls(); n != 1 {
		t.Errorf("attempts = %d, want 1 (retry behavior unchanged)", n)
	}
	for _, leak := range []string{"secret-body", "example.com", "E0000047", "date header"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

// A 429 that is followed by an in-flight failure is not a 429 outcome: the
// status of the previous attempt is stale.
func TestPreviousAttempt429IsNotInferred(t *testing.T) {
	rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
		if n == 1 {
			return audit429At(0), nil
		}
		return nil, errors.New("boom")
	}}
	r := readerOverTransport(t, rt, Options{})
	_, err := r.GetUser(context.Background(), "a@example.com")
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrAPI, not ErrRateLimited", err)
	}
	if n := rt.calls(); n != 2 {
		t.Errorf("attempts = %d, want 2", n)
	}
	if strings.Contains(err.Error(), "boom") {
		t.Errorf("error leaks transport text: %v", err)
	}
}

func TestNon429FailureWithoutResponseStaysAPIError(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return nil, errors.New("boom")
	}}
	r := readerOverTransport(t, rt, Options{})
	_, err := r.GetUser(context.Background(), "a@example.com")
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
}

// Pagination: each page has its own trace. Page 1 succeeds, page 2 is a lost
// 429, which is recovered; a page-2 transport failure after a successful page
// 1 is not.
func TestPaginationRecoversLost429PerPage(t *testing.T) {
	linkNext := map[string]string{"Link": `<https://x.example/api/v1/users/u/groups?after=c1>; rel="next"`}
	for _, tc := range []struct {
		name   string
		page2  func() (*http.Response, error)
		wantRL bool
	}{
		{"lost 429", func() (*http.Response, error) { return bare429(), nil }, true},
		{"transport failure", func() (*http.Response, error) { return nil, errors.New("boom") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &auditTransport{fn: func(n int, _ *http.Request) (*http.Response, error) {
				if n == 1 {
					return auditResp(200, linkNext, traceGroupsJSON), nil
				}
				return tc.page2()
			}}
			r := readerOverTransport(t, rt, Options{NoRetries: true})
			got, err := r.ListUserGroups(context.Background(), "00u1")
			if len(got) != 0 {
				t.Errorf("partial result %v", got)
			}
			if tc.wantRL {
				assertRecovered429(t, err)
			} else if !errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
				t.Fatalf("err = %v, want ErrAPI", err)
			}
			if n := rt.calls(); n != 2 {
				t.Errorf("attempts = %d, want 2", n)
			}
		})
	}
}

func TestAppListPageRecoversLost429(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return bare429(), nil }}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	_, err := r.ListAppUsers(context.Background(), "0oa1", "", 20)
	assertRecovered429(t, err)
}

// Logs paths echo nothing from the SDK, even when the 429 is recovered.
func TestLogsPathRecoversLost429WithoutLeaks(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return bare429(), nil }}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	res, err := r.ListSessionStartFailures(context.Background(), testLogQuery(traceSecretActor, 3))
	assertRecovered429(t, err)
	if len(res.Events) != 0 {
		t.Errorf("events = %v", res.Events)
	}
	for _, leak := range []string{"secret", "filter", "api/v1", "example.com", "https", "since", "date header"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error leaks %q: %v", leak, err)
		}
	}
}

func TestProbeRecoversLost429(t *testing.T) {
	for _, area := range []string{AreaUsers, AreaLogs} {
		t.Run(area, func(t *testing.T) {
			rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return bare429(), nil }}
			r := readerOverTransport(t, rt, Options{NoRetries: true})
			assertRecovered429(t, r.probe(context.Background(), "probe "+area, area))
		})
	}
}

// Caller cancellation during the SDK wait wins on the logs and paginated
// paths too, and nothing from the request leaks.
func TestCallerCancelDuringWaitWinsOnLogsAndPagination(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(r *SDKReader, ctx context.Context) error
	}{
		{"logs", func(r *SDKReader, ctx context.Context) error {
			_, err := r.ListSessionStartFailures(ctx, testLogQuery(traceSecretActor, 3))
			return err
		}},
		{"paginated", func(r *SDKReader, ctx context.Context) error {
			_, err := r.ListUserGroups(ctx, "00u1")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return audit429At(25), nil }}
			r := readerOverTransport(t, rt, Options{})
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- tc.call(r, ctx) }()
				synctest.Wait()
				cancel()
				err := <-done
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
					t.Fatalf("err = %v, want context.Canceled only", err)
				}
				if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "example.com") {
					t.Errorf("error leaks request data: %v", err)
				}
				if n := rt.calls(); n != 1 {
					t.Errorf("attempts = %d, want 1", n)
				}
			})
		})
	}
}

// The SDK-internal timeout during a wait, with the caller still active, is a
// rate limit on every path; with the caller's own deadline it is not.
func TestSDKInternalTimeoutIsRateLimitedOnLogsAndPagination(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(r *SDKReader, ctx context.Context) error
	}{
		{"logs", func(r *SDKReader, ctx context.Context) error {
			_, err := r.ListSessionStartFailures(ctx, testLogQuery(traceSecretActor, 3))
			return err
		}},
		{"paginated", func(r *SDKReader, ctx context.Context) error {
			_, err := r.ListUserGroups(ctx, "00u1")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return audit429At(25), nil }}
			r := readerOverTransport(t, rt, Options{})
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				err := tc.call(r, ctx)
				if ctx.Err() != nil {
					t.Fatal("caller ctx must be untouched")
				}
				assertRecovered429(t, err)
				if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "example.com") {
					t.Errorf("error leaks request data: %v", err)
				}
			})
		})
	}
}

// If the caller's deadline and the 429 evidence both exist, the caller wins.
func TestCallerDeadlineBeatsRecovered429(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) { return audit429At(25), nil }}
	r := readerOverTransport(t, rt, Options{})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := r.ListSessionStartFailures(ctx, testLogQuery(traceSecretActor, 3))
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrAPI) {
			t.Fatalf("err = %v, want context.DeadlineExceeded only", err)
		}
	})
}

// Concurrent calls on one reader never see each other's statuses.
func TestParallelCallsDoNotShareTraces(t *testing.T) {
	rt := &auditTransport{fn: func(_ int, req *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(req.URL.Path, "/limited"):
			return bare429(), nil
		case strings.Contains(req.URL.Path, "/broken"):
			return nil, errors.New("boom")
		}
		return auditResp(200, nil, auditUserJSON), nil
	}}
	r := readerOverTransport(t, rt, Options{NoRetries: true})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		for _, id := range []string{"limited", "broken", "fine"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := r.GetUser(context.Background(), id)
				switch id {
				case "limited":
					if !errors.Is(err, ErrRateLimited) {
						t.Errorf("limited: err = %v", err)
					}
				case "broken":
					if !errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
						t.Errorf("broken: err = %v", err)
					}
				default:
					if err != nil {
						t.Errorf("fine: err = %v", err)
					}
				}
			}()
		}
	}
	wg.Wait()
}

// The injected client is only copied; the SDK sees the observing transport.
func TestInjectedClientNotMutatedByReader(t *testing.T) {
	rt := &auditTransport{fn: func(int, *http.Request) (*http.Response, error) {
		return auditResp(200, nil, auditUserJSON), nil
	}}
	hc := &http.Client{Transport: rt}
	if _, err := NewSDKReader(testOrgURL, fakeToken, Options{HTTPClient: hc}); err != nil {
		t.Fatal(err)
	}
	if hc.Transport != http.RoundTripper(rt) {
		t.Errorf("injected client mutated: %T", hc.Transport)
	}
}
