package okta

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// callTrace is the transport-side evidence for exactly one SDK call (one
// Execute, with all its internal retries). The pinned SDK sometimes discards
// the final 429 response and returns only a flat error: header parse errors
// (F1) and its own 30 s timeout during a backoff wait (F7). The only reliable
// signal is the status the HTTP transport saw on the latest attempt.
//
// A trace is never shared between calls. Every attempt resets it before the
// request is sent, so a status from an earlier attempt (or an earlier page)
// can never be mistaken for the outcome of the current one. Only the status
// code is kept: no URL, header or body.
type callTrace struct {
	parent context.Context // the caller's context, before the trace value was added

	mu   sync.Mutex
	last int // status of the latest attempt; 0 while in flight or if it failed
	// refused: the request budget stopped an attempt of this call. The SDK may
	// flatten the transport error, so this flag is the reliable signal.
	refused bool

	// --max-wait bookkeeping, mirroring the SDK's retry state for this call:
	// retries counts 429s the SDK counted, backoff is its current delay,
	// waitRefused says the wait budget stopped this call.
	retries     int32
	backoff     time.Duration
	waitRefused bool

	// --debug bookkeeping, separate from the above and only read by debug.go:
	// the call number, the attempt number within this call, and a mirror of the
	// SDK's 429 retry counter and delay used to report the planned delay.
	dbgCall    uint64
	dbgTry     int
	dbgRetries int32
	dbgBackoff time.Duration
}

// waitStopped reports that the wait budget refused a delay of this call.
func (t *callTrace) waitStopped() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.waitRefused
}

func (t *callTrace) refuse() {
	t.mu.Lock()
	t.refused = true
	t.mu.Unlock()
}

func (t *callTrace) budgetRefused() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refused
}

type traceKey struct{}

// traceCall returns a context to pass to one SDK call and the trace that
// observes it. Call it once per Execute, never reuse the result.
func traceCall(ctx context.Context) (context.Context, *callTrace) {
	tr := &callTrace{parent: ctx}
	return context.WithValue(ctx, traceKey{}, tr), tr
}

func (t *callTrace) begin() {
	t.mu.Lock()
	t.last = 0
	t.mu.Unlock()
}

func (t *callTrace) done(status int) {
	t.mu.Lock()
	t.last = status
	t.mu.Unlock()
}

// lostRateLimit reports that the latest attempt of this call was answered
// with 429 although the SDK returned no response for it.
func (t *callTrace) lostRateLimit(resp *sdk.APIResponse) bool {
	if t == nil || (resp != nil && resp.Response != nil) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last == http.StatusTooManyRequests
}

// callerErr is the caller's own context error. It always wins: Ctrl+C or a
// caller deadline during an SDK wait is not an API failure.
func (t *callTrace) callerErr() error {
	if t == nil || t.parent == nil {
		return nil
	}
	return t.parent.Err()
}

// wrapErr is wrapErr plus the transport evidence. Order: caller context,
// recovered 429, then the plain mapping. It is safe on a nil trace.
func (t *callTrace) wrapErr(op string, resp *sdk.APIResponse, err error) error {
	if err == nil {
		return nil
	}
	if cerr := t.callerErr(); cerr != nil {
		return fmt.Errorf("%s: %w", op, cerr)
	}
	if t.budgetRefused() {
		return fmt.Errorf("%s: %w", op, ErrRequestBudgetExceeded)
	}
	if t.waitStopped() {
		return fmt.Errorf("%s: %w", op, ErrWaitBudgetExceeded)
	}
	if t.lostRateLimit(resp) {
		return &APIError{Op: op, StatusCode: http.StatusTooManyRequests, kind: ErrRateLimited}
	}
	return wrapErr(op, resp, err)
}

// logsErr maps an SDK error without ever echoing SDK error text: for a
// failed transport the SDK's message contains the full request URL (filter,
// cursor, actor), and an HTTP error body is API-supplied. Order: caller
// context, then the HTTP status if there is a response, then a recovered 429,
// then the no-response cases.
func (t *callTrace) logsErr(op string, resp *sdk.APIResponse, err error) error {
	if cerr := t.callerErr(); cerr != nil {
		return fmt.Errorf("%s: %w", op, cerr)
	}
	if t.budgetRefused() {
		return fmt.Errorf("%s: %w", op, ErrRequestBudgetExceeded)
	}
	if t.waitStopped() {
		return fmt.Errorf("%s: %w", op, ErrWaitBudgetExceeded)
	}
	if resp != nil && resp.Response != nil {
		// Never use wrapErr here: it copies Okta's own error code from the
		// body. Status alone picks the category.
		return &APIError{Op: op, StatusCode: resp.StatusCode, kind: kindForStatus(resp.StatusCode)}
	}
	if t.lostRateLimit(resp) {
		return &APIError{Op: op, StatusCode: http.StatusTooManyRequests, kind: ErrRateLimited}
	}
	return noResponseErr(op, err)
}

// traceTransport records each attempt's status into the trace carried by the
// request context. With a wait budget it also drains 429 bodies before
// deciding whether to let the SDK schedule the next delay.
type traceTransport struct {
	base  http.RoundTripper
	stats *httpStats // nil: no collection
	// maxRetries is the SDK's configured 429 retry limit, needed to tell a
	// retry the SDK will schedule from a terminal 429 (--max-wait).
	maxRetries int32
}

func (tt traceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// The policy simulation carries its real body in the context; the SDK's
	// own body is replaced on every attempt (retries included), before the
	// budget gate and the network. Nothing is spent when it is refused.
	req, oerr := simulationBodyOverride(req)
	if oerr != nil {
		return nil, oerr
	}
	if req, oerr = osAccountsOverride(req); oerr != nil {
		return nil, oerr
	}
	tr, _ := req.Context().Value(traceKey{}).(*callTrace)
	dbg := DebugFrom(req.Context())
	// The budget gate comes first: attempt N+1 must reach neither the network
	// nor the statistics. A cancelled context wins and spends nothing.
	if b := RequestBudgetFrom(req.Context()); b != nil {
		if err := req.Context().Err(); err != nil {
			closeBody(req)
			return nil, err
		}
		if !b.take() {
			closeBody(req)
			if tr != nil {
				tr.refuse()
			}
			if dbg != nil {
				dbg.stopBudget(req, b)
			}
			return nil, ErrRequestBudgetExceeded
		}
	}
	if tr != nil {
		tr.begin()
	}
	var att *debugAttempt
	if dbg != nil {
		att = dbg.begin(tr, req, tt.maxRetries)
	}
	tt.stats.start()
	resp, err := tt.base.RoundTrip(req)
	tt.stats.finish(resp, err)
	if err == nil && resp != nil && resp.StatusCode == http.StatusOK && resp.Body != nil && req.Context().Value(simBodyKey{}) != nil {
		// The SDK buffers responses before decoding. Keep one extra byte so
		// the simulation decoder rejects oversize input rather than truncating it.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, maxSimBody+1), resp.Body}
	}
	if att != nil {
		// Observation only: the response is untouched except that its body is
		// passed through a reader that remembers the first bytes it yields.
		if err == nil && resp != nil {
			att.answered(tr, resp)
		} else {
			att.failed(tr, err)
		}
	}
	if tr != nil && err == nil && resp != nil {
		tr.done(resp.StatusCode)
	}
	// The wait gate runs after the statistics: a refused 429 is still a real
	// answer and stays counted. Cancellation and deadlines win inside it.
	if wb := WaitBudgetFrom(req.Context()); wb != nil && tr != nil {
		if gerr := tr.gateWait(wb, req.Context(), resp, err, tt.maxRetries); gerr != nil {
			if att != nil && errors.Is(gerr, ErrWaitBudgetExceeded) {
				dbg.stopWait(att)
			}
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, gerr
		}
	}
	return resp, err
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// withTrace returns a copy of c whose transport records attempt statuses. The
// injected client is never mutated.
func withTrace(c *http.Client, stats *httpStats, maxRetries int32) *http.Client {
	cp := *c
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cp.Transport = traceTransport{base: base, stats: stats, maxRetries: maxRetries}
	return &cp
}
