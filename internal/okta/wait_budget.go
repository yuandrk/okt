package okta

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// ErrWaitBudgetExceeded means the per-run retry-wait budget (--max-wait) would
// be exceeded by the next retry delay the SDK scheduled: the delay was refused
// before it started and no further Okta request was sent. It is a tool-side
// stop, not an Okta answer, so a caller must never read it as "no data", "no
// access" or "no finding".
var ErrWaitBudgetExceeded = errors.New("retry wait budget exceeded: no further Okta request was sent")

// errRateLimitBodyRead is the sanitized permanent failure for a 429 whose body
// could not be drained under --max-wait (see gateWait).
var errRateLimitBodyRead = errors.New("rate limit response body could not be read")

// WaitBudget is a concurrency-safe cap on the cumulative retry delays the pinned
// SDK schedules in one run. It counts scheduled time, not wall-clock time:
// concurrent calls add their delays up, and a delay is charged when it is
// scheduled, in full. A later timeout cannot restore the budget, otherwise
// successive doctor probes could each reuse the same allowance.
// The zero value allows no wait. It holds no
// URL, header or token.
type WaitBudget struct {
	mu      sync.Mutex
	limit   time.Duration
	used    time.Duration
	refused bool
}

// NewWaitBudget allows delays whose sum is at most limit. A negative limit is
// treated as 0 (no wait at all).
func NewWaitBudget(limit time.Duration) *WaitBudget {
	if limit < 0 {
		limit = 0
	}
	return &WaitBudget{limit: limit}
}

// reserve charges d. A delay that exactly fits the remainder is allowed. It
// reports false, and remembers the refusal, otherwise. d must be positive.
// The comparison never adds, so no overflow is possible.
func (b *WaitBudget) reserve(d time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d > b.limit-b.used {
		b.refused = true
		return false
	}
	b.used += d
	return true
}

// Limit returns the configured maximum cumulative delay.
func (b *WaitBudget) Limit() time.Duration { return b.limit }

// Used returns the delays charged so far (never more than Limit).
func (b *WaitBudget) Used() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Exceeded reports whether at least one delay was refused. Using the limit
// exactly is not exceeding it. The refusal is sticky.
func (b *WaitBudget) Exceeded() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refused
}

type waitBudgetKey struct{}

// WithWaitBudget returns a context whose Management API retries all draw from
// b. A nil b returns ctx unchanged (unlimited). The budget travels with the
// context: no global state, and two runs never share one.
func WithWaitBudget(ctx context.Context, b *WaitBudget) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, waitBudgetKey{}, b)
}

// WaitBudgetFrom returns the budget carried by ctx, or nil.
func WaitBudgetFrom(ctx context.Context) *WaitBudget {
	b, _ := ctx.Value(waitBudgetKey{}).(*WaitBudget)
	return b
}

// gateWait decides, for one finished HTTP attempt of one SDK call, whether the
// pinned SDK is about to sleep before retrying and whether the budget allows
// it. It mirrors the SDK's single retry loop (okta/client.go, v9.0.0) and never
// retries, sleeps or shortens anything itself:
//
//   - 429: the SDK drains up to 4096 bytes of body (a failed read is retried
//     with the PREVIOUS delay and no retry count, so under --max-wait the
//     transport drains it first and fails permanently on a read error), parses
//     Date and X-Rate-Limit-Reset with sdk.Get429BackoffTime (a malformed pair
//     is permanent: no wait), clamps to maxBackoffSeconds, stores
//     time.Second*seconds as the delay and counts a retry. If the count then
//     exceeds maxRetries the retry loop stops without waiting.
//   - io.EOF: retried with the delay left by the last 429 (0 before any 429),
//     under the same maxRetries check, without counting a retry.
//
// It returns nil when the attempt's outcome may go to the SDK unchanged, or the
// error to hand back instead (the caller closes any response).
func (t *callTrace) gateWait(b *WaitBudget, ctx context.Context, resp *http.Response, rerr error, maxRetries int32) error {
	switch {
	case rerr != nil:
		if !errors.Is(rerr, io.EOF) {
			return nil
		}
		return t.charge(b, ctx, nil, maxRetries)
	case resp != nil && resp.StatusCode == http.StatusTooManyRequests:
		if err := drain429(resp); err != nil {
			return err
		}
		return t.charge(b, ctx, resp, maxRetries)
	}
	return nil
}

// charge computes the SDK's next delay (resp: the 429 just seen; nil: an EOF
// that keeps the previous delay) and reserves it.
func (t *callTrace) charge(b *WaitBudget, ctx context.Context, resp *http.Response, maxRetries int32) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if resp != nil {
		secs, err := sdk.Get429BackoffTime(resp)
		if err != nil {
			return nil // permanent in the SDK: no wait, no charge
		}
		secs = min(secs, maxBackoffSeconds)
		// The SDK multiplies in int64 and lets the result wrap; mirror it
		// exactly so a hostile reset cannot make us charge less than it waits.
		t.backoff = time.Second * time.Duration(secs)
		t.retries++
	}
	if t.retries > maxRetries {
		return nil // the SDK stops: terminal, no wait
	}
	d := t.backoff
	if d <= 0 {
		return nil // a past reset or no 429 yet: the timer fires at once
	}
	// Cancellation or a deadline that already fired wins, and costs nothing.
	if err := ctx.Err(); err != nil {
		return err
	}
	if !b.reserve(d) {
		t.waitRefused = true
		return ErrWaitBudgetExceeded
	}
	return nil
}

// drain429 reads the same bounded amount as the SDK (4096 bytes) and replaces
// the body with an empty one, so the SDK's own drain cannot fail afterwards.
// On a read error the response is closed and a sanitized error is returned.
func drain429(resp *http.Response) error {
	if resp.Body == nil {
		return nil
	}
	_, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	resp.Body = http.NoBody
	if err != nil {
		return errRateLimitBodyRead
	}
	return nil
}
