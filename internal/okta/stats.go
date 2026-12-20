package okta

import (
	"net/http"
	"strconv"
	"sync"
)

// HeaderState says what the transport saw in one rate-limit response header.
// Only HeaderValid carries a number; a valid zero is HeaderValid with Value 0.
// Every other state means "unknown", never zero.
type HeaderState uint8

const (
	HeaderMissing   HeaderState = iota // header absent (also: no response at all)
	HeaderValid                        // exactly one header, non-negative integer
	HeaderMalformed                    // empty, or not a plain decimal integer
	HeaderNegative                     // a well-formed negative integer
	HeaderOverflow                     // a well-formed integer outside int64
	HeaderDuplicate                    // more than one header line; ambiguous
)

func (s HeaderState) String() string {
	switch s {
	case HeaderValid:
		return "valid"
	case HeaderMalformed:
		return "malformed"
	case HeaderNegative:
		return "negative"
	case HeaderOverflow:
		return "overflow"
	case HeaderDuplicate:
		return "duplicate"
	default:
		return "missing"
	}
}

// HeaderValue is one observed X-Rate-Limit-* header. Value is meaningful only
// when State is HeaderValid.
type HeaderValue struct {
	State HeaderState
	Value int64
}

// Known reports whether Value can be used.
func (h HeaderValue) Known() bool { return h.State == HeaderValid }

// AttemptObservation is what one single HTTP attempt showed. The three
// headers always come from the same response. They describe the limit bucket
// that response was counted in, as seen by this process: they say nothing
// about the whole tenant's free quota. Reset is Okta's epoch seconds and is
// only a hint.
type AttemptObservation struct {
	HasResponse bool // false: the attempt failed before any response (EOF, TLS, cancel, ...)
	Status      int  // HTTP status; 0 when HasResponse is false
	Limit       HeaderValue
	Remaining   HeaderValue
	Reset       HeaderValue
}

// HTTPStats is a bounded snapshot of one SDKReader's transport activity. It
// holds counters and at most one observation: no URL, header text, token, ID,
// error text or history.
type HTTPStats struct {
	// Attempts counts every RoundTrip started, SDK retries included. An
	// attempt still in flight is counted here but is not yet in the others.
	Attempts uint64
	// RateLimited counts attempts answered with HTTP 429.
	RateLimited uint64
	// TransportFailures counts attempts that returned an error and no response.
	TransportFailures uint64
	// Last is the most recently completed attempt (by completion order, which
	// under parallel calls is not necessarily start order); nil if none yet.
	Last *AttemptObservation
}

// httpStats is the mutable, concurrency-safe collector owned by one reader.
type httpStats struct {
	mu   sync.Mutex
	s    HTTPStats
	last AttemptObservation
}

func (c *httpStats) start() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.s.Attempts++
	c.mu.Unlock()
}

// finish records a completed attempt. resp is nil when the attempt failed.
func (c *httpStats) finish(resp *http.Response, err error) {
	if c == nil {
		return
	}
	var o AttemptObservation
	if err == nil && resp != nil {
		o = AttemptObservation{
			HasResponse: true,
			Status:      resp.StatusCode,
			Limit:       parseRateHeader(resp.Header, "X-Rate-Limit-Limit"),
			Remaining:   parseRateHeader(resp.Header, "X-Rate-Limit-Remaining"),
			Reset:       parseRateHeader(resp.Header, "X-Rate-Limit-Reset"),
		}
	}
	c.mu.Lock()
	switch {
	case !o.HasResponse:
		c.s.TransportFailures++
	case o.Status == http.StatusTooManyRequests:
		c.s.RateLimited++
	}
	c.last = o
	c.s.Last = &c.last // replaced as a copy in snapshot
	c.mu.Unlock()
}

func (c *httpStats) snapshot() HTTPStats {
	if c == nil {
		return HTTPStats{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.s
	if out.Last != nil {
		cp := c.last
		out.Last = &cp
	}
	return out
}

// parseRateHeader classifies one header without ever keeping its text.
func parseRateHeader(h http.Header, name string) HeaderValue {
	vals := h.Values(name)
	switch len(vals) {
	case 0:
		return HeaderValue{}
	case 1:
	default:
		return HeaderValue{State: HeaderDuplicate}
	}
	s := vals[0]
	digits := s
	neg := false
	if len(s) > 0 && s[0] == '-' {
		neg, digits = true, s[1:]
	}
	if digits == "" {
		return HeaderValue{State: HeaderMalformed}
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return HeaderValue{State: HeaderMalformed}
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	switch {
	case err != nil:
		return HeaderValue{State: HeaderOverflow}
	case neg:
		return HeaderValue{State: HeaderNegative}
	}
	return HeaderValue{State: HeaderValid, Value: n}
}

// HTTPStats returns this reader's transport statistics. Collection is always
// on, per reader: two readers never share counters and there is no global
// state. Safe for concurrent use; the result is an independent copy.
func (r *SDKReader) HTTPStats() HTTPStats {
	if r == nil {
		return HTTPStats{}
	}
	return r.stats.snapshot()
}
