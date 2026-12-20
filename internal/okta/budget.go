package okta

import (
	"context"
	"errors"
	"sync"
)

// ErrRequestBudgetExceeded means the per-run Management API request budget
// (--max-requests) is used up: the attempt that would have been number N+1 was
// refused before it reached the network. It is a tool-side stop, not an Okta
// answer, so a caller must never read it as "no data", "no access" or "no
// finding".
var ErrRequestBudgetExceeded = errors.New("request budget exceeded: no further Okta request was sent")

// RequestBudget is a concurrency-safe cap on HTTP attempts for one run. It
// counts attempts at the Management API transport, so pages, extra reads and
// SDK retries (429 and EOF) all draw from the same pool. The zero value allows
// no attempts. It holds no URL, header or token.
type RequestBudget struct {
	mu      sync.Mutex
	limit   uint64
	used    uint64
	refused bool
}

// NewRequestBudget allows exactly limit attempts. A limit of 0 allows none.
func NewRequestBudget(limit uint64) *RequestBudget {
	return &RequestBudget{limit: limit}
}

// take reserves one attempt. It reports false, and remembers the refusal, when
// the budget is already spent. The refusal is sticky: Exceeded stays true even
// if a caller swallows the error.
func (b *RequestBudget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used >= b.limit {
		b.refused = true
		return false
	}
	b.used++
	return true
}

// Limit returns the configured maximum number of attempts.
func (b *RequestBudget) Limit() uint64 { return b.limit }

// Used returns how many attempts were allowed so far (never more than Limit).
func (b *RequestBudget) Used() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// Exceeded reports whether at least one attempt was refused. Reaching the
// limit exactly is not exceeding it.
func (b *RequestBudget) Exceeded() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refused
}

type budgetKey struct{}

// WithRequestBudget returns a context whose Management API requests all draw
// from b. A nil b returns ctx unchanged (unlimited). The budget travels with
// the context, so there is no global state and two runs never share one.
func WithRequestBudget(ctx context.Context, b *RequestBudget) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, budgetKey{}, b)
}

// RequestBudgetFrom returns the budget carried by ctx, or nil.
func RequestBudgetFrom(ctx context.Context) *RequestBudget {
	b, _ := ctx.Value(budgetKey{}).(*RequestBudget)
	return b
}
