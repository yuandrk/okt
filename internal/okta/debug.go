package okta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// HTTP diagnostics (--debug). The sink is opt-in and travels with the request
// context, like the budgets: without it the transport does nothing extra.
//
// A debug line is built only from fixed fields: a counter, a method and route
// template chosen from a fixed allowlist, a duration, an HTTP status or a
// failure category, an Okta error code and a Request ID that passed strict
// validation, three rate-limit numbers and the SDK's planned delay. No URL,
// query, header text, token, body or raw error text is ever copied.

// DebugSink writes [DEBUG] lines to one writer and keeps bounded counters.
// It is safe for concurrent use and never touches the network.
type DebugSink struct {
	mu      sync.Mutex
	w       io.Writer
	seq     uint64 // attempts started
	calls   uint64 // SDK calls seen (one Execute, retries included)
	retries uint64 // attempts that were SDK retries
	status  [6]uint64
	limited uint64
	failed  uint64
	budget  uint64
	waited  uint64
	pending map[*debugBody]struct{}

	appClosed bool
}

// NewDebugSink returns a sink that writes to w. A nil w discards.
func NewDebugSink(w io.Writer) *DebugSink {
	if w == nil {
		w = io.Discard
	}
	return &DebugSink{w: w, pending: map[*debugBody]struct{}{}}
}

type debugKey struct{}

// WithDebug returns a context whose Management API attempts are reported to s.
// A nil s returns ctx unchanged.
func WithDebug(ctx context.Context, s *DebugSink) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, debugKey{}, s)
}

// DebugFrom returns the sink carried by ctx, or nil.
func DebugFrom(ctx context.Context) *DebugSink {
	s, _ := ctx.Value(debugKey{}).(*DebugSink)
	return s
}

func (s *DebugSink) line(format string, a ...any) {
	_, _ = fmt.Fprintf(s.w, "[DEBUG] "+format+"\n", a...)
}

// AppLine writes one application-stage line ("[DEBUG] app ..."), separate from
// the "[DEBUG] http" attempt lines. The caller passes only fixed tokens and
// validated values; as a last guard every byte outside printable ASCII is
// replaced, so a line can never carry a newline or a control character. After
// CloseApp it is a no-op.
func (s *DebugSink) AppLine(line string) {
	b := []byte(line)
	if len(b) > 512 {
		b = b[:512]
	}
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.appClosed {
		return
	}
	s.line("app %s", b)
}

// CloseApp stops application-stage lines for good. The runner calls it right
// before the totals line or the CSV metadata object, so nothing app-related
// is ever written after either.
func (s *DebugSink) CloseApp() {
	s.mu.Lock()
	s.appClosed = true
	s.mu.Unlock()
}

// Flush reports attempts whose response body was never read to the end or
// closed by the SDK. Call it before Summary.
func (s *DebugSink) Flush() {
	s.mu.Lock()
	var left []*debugBody
	for b := range s.pending {
		left = append(left, b)
	}
	s.mu.Unlock()
	for _, b := range left {
		b.finish()
	}
}

// Summary writes the one totals line: all attempts, errors included. exit < 0
// omits the exit code (not known yet, e.g. before CSV metadata).
func (s *DebugSink) Summary(elapsed time.Duration, exit int) {
	s.Flush()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := ""
	if exit >= 0 {
		e = fmt.Sprintf(" exit=%d", exit)
	}
	s.line("http summary attempts=%d calls=%d retries=%d 2xx=%d 3xx=%d 4xx=%d 5xx=%d rate_limited=%d transport_failures=%d budget_stops=%d wait_stops=%d elapsed_ms=%d%s",
		s.seq, s.calls, s.retries, s.status[2], s.status[3], s.status[4], s.status[5],
		s.limited, s.failed, s.budget, s.waited, elapsed.Milliseconds(), e)
}

// ---- allowlisted routes ---------------------------------------------------

// routeTemplates are the Management API routes this tool calls. {id} stands
// for one opaque path segment. Anything else is reported as unknownRoute.
var routeTemplates = [][]string{
	split("/api/v1/users"),
	split("/api/v1/users/{id}"),
	split("/api/v1/users/{id}/roles"),
	split("/api/v1/users/{id}/groups"),
	split("/api/v1/users/{id}/factors"),
	split("/api/v1/users/{id}/devices"),
	split("/api/v1/devices/{id}/os-accounts"),
	split("/api/v1/apps"),
	split("/api/v1/apps/{id}"),
	split("/api/v1/apps/{id}/users"),
	split("/api/v1/apps/{id}/users/{id}"),
	split("/api/v1/apps/{id}/groups"),
	split("/api/v1/groups"),
	split("/api/v1/groups/rules/{id}"),
	split("/api/v1/groups/{id}"),
	split("/api/v1/groups/{id}/users"),
	split("/api/v1/groups/{id}/apps"),
	split("/api/v1/iam/assignees/users"),
	split("/api/v1/logs"),
	split("/api/v1/policies/simulate"),
}

const unknownRoute = "<unknown-route>"

func split(p string) []string { return strings.Split(strings.Trim(p, "/"), "/") }

// routeLabel returns "METHOD template" using only allowlisted pieces.
func routeLabel(method, path string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions:
	default:
		method = "OTHER"
	}
	segs := split(path)
	for _, tpl := range routeTemplates {
		if len(tpl) != len(segs) {
			continue
		}
		ok := true
		for i, t := range tpl {
			if t != "{id}" && t != segs[i] || segs[i] == "" {
				ok = false
				break
			}
		}
		if ok {
			return method + " /" + strings.Join(tpl, "/")
		}
	}
	return method + " " + unknownRoute
}

var (
	reRequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reErrorCode = regexp.MustCompile(`^E[0-9]{7}$`)
)

func requestID(h http.Header) string {
	v := h.Values("X-Okta-Request-Id")
	if len(v) == 0 {
		return ""
	}
	if len(v) != 1 || !reRequestID.MatchString(v[0]) {
		return "invalid"
	}
	return v[0]
}

func rateField(v HeaderValue) string {
	if v.Known() {
		return fmt.Sprint(v.Value)
	}
	return "unknown"
}

// failureCategory names a transport failure without echoing its text.
func failureCategory(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.As(err, new(*net.OpError)), errors.As(err, new(*net.DNSError)):
		return "connection"
	}
	return "other"
}

// ---- per-attempt bookkeeping ----------------------------------------------

// debugAttempt is what is known about one attempt when it starts.
type debugAttempt struct {
	s      *DebugSink
	n      uint64
	call   uint64
	try    int
	retry  bool
	route  string
	start  time.Time
	maxRet int32
}

// begin numbers an attempt. tr may be nil (a request outside traceCall).
func (s *DebugSink) begin(tr *callTrace, req *http.Request, maxRetries int32) *debugAttempt {
	a := &debugAttempt{s: s, route: routeLabel(req.Method, req.URL.Path), start: time.Now(), maxRet: maxRetries}
	s.mu.Lock()
	s.seq++
	a.n = s.seq
	if tr != nil {
		tr.mu.Lock()
		if tr.dbgCall == 0 {
			s.calls++
			tr.dbgCall = s.calls
		}
		tr.dbgTry++
		a.call, a.try = tr.dbgCall, tr.dbgTry
		tr.mu.Unlock()
	} else {
		s.calls++
		a.call, a.try = s.calls, 1
	}
	a.retry = a.try > 1
	if a.retry {
		s.retries++
	}
	s.mu.Unlock()
	return a
}

// stopBudget reports an attempt the request budget refused before the network.
func (s *DebugSink) stopBudget(req *http.Request, b *RequestBudget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.budget++
	s.line("http stop=request-budget %s used=%d limit=%d", routeLabel(req.Method, req.URL.Path), b.Used(), b.Limit())
}

func (s *DebugSink) stopWait(a *debugAttempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waited++
	s.line("http stop=wait-budget call=%d try=%d %s", a.call, a.try, a.route)
}

// planned mirrors, without sleeping or deciding anything, what the pinned SDK
// will do after this attempt: the delay it schedules (not a measured wait) and
// whether it retries at all. It reads only the status and the Date and
// X-Rate-Limit-Reset headers, like the SDK.
func (a *debugAttempt) planned(tr *callTrace, resp *http.Response, err error) string {
	if tr == nil {
		return "next=final"
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	switch {
	case err != nil:
		if !errors.Is(err, io.EOF) || tr.dbgRetries > a.maxRet {
			return "next=final"
		}
	case resp != nil && resp.StatusCode == http.StatusTooManyRequests:
		secs, perr := sdk.Get429BackoffTime(resp)
		if perr != nil {
			return "next=final"
		}
		secs = min(secs, maxBackoffSeconds)
		tr.dbgBackoff = time.Second * time.Duration(secs)
		tr.dbgRetries++
		if tr.dbgRetries > a.maxRet {
			return "next=final"
		}
	default:
		return "next=final"
	}
	d := max(tr.dbgBackoff, 0)
	return fmt.Sprintf("next=retry planned_wait_s=%d", int64(d/time.Second))
}

// failed reports an attempt that returned no response.
func (a *debugAttempt) failed(tr *callTrace, err error) {
	next := a.planned(tr, nil, err)
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	a.s.failed++
	a.s.line("http attempt=%d call=%d try=%d retry=%t %s failure=%s ms=%d %s",
		a.n, a.call, a.try, a.retry, a.route, failureCategory(err), time.Since(a.start).Milliseconds(), next)
}

// answered reports an attempt with a response. For error statuses the line is
// held until the SDK has read or closed the body, so the Okta error code it
// carried can be included; the body is only observed, never read ahead.
func (a *debugAttempt) answered(tr *callTrace, resp *http.Response) {
	next := a.planned(tr, resp, nil)
	d := time.Since(a.start)
	head := fmt.Sprintf("http attempt=%d call=%d try=%d retry=%t %s status=%d ms=%d",
		a.n, a.call, a.try, a.retry, a.route, resp.StatusCode, d.Milliseconds())
	if id := requestID(resp.Header); id != "" {
		head += " request_id=" + id
	}
	head += fmt.Sprintf(" rate_limit=%s rate_remaining=%s rate_reset=%s",
		rateField(parseRateHeader(resp.Header, "X-Rate-Limit-Limit")),
		rateField(parseRateHeader(resp.Header, "X-Rate-Limit-Remaining")),
		rateField(parseRateHeader(resp.Header, "X-Rate-Limit-Reset")))
	tail := " " + next
	cls := resp.StatusCode / 100
	a.s.mu.Lock()
	if cls >= 1 && cls <= 5 {
		a.s.status[cls]++
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		a.s.limited++
	}
	a.s.mu.Unlock()
	if resp.StatusCode < 400 || resp.Body == nil || resp.Body == http.NoBody {
		a.s.mu.Lock()
		a.s.line("%s%s", head, tail)
		a.s.mu.Unlock()
		return
	}
	b := &debugBody{ReadCloser: resp.Body, s: a.s, head: head, tail: tail}
	a.s.mu.Lock()
	a.s.pending[b] = struct{}{}
	a.s.mu.Unlock()
	resp.Body = b
}

// debugBody passes every read through unchanged and remembers the first bytes
// to find the Okta error code. It reports once: at EOF, at Close, or at Flush.
type debugBody struct {
	io.ReadCloser
	s          *DebugSink
	head, tail string

	mu   sync.Mutex
	buf  []byte
	done bool
}

const debugBodyCap = 4096

func (b *debugBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.mu.Lock()
		if room := debugBodyCap - len(b.buf); room > 0 {
			b.buf = append(b.buf, p[:min(n, room)]...)
		}
		b.mu.Unlock()
	}
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *debugBody) Close() error {
	err := b.ReadCloser.Close()
	b.finish()
	return err
}

func (b *debugBody) finish() {
	b.mu.Lock()
	if b.done {
		b.mu.Unlock()
		return
	}
	b.done = true
	code := ""
	// Only trust the top-level field of a complete, bounded JSON object.
	// Nested causes and arbitrary text may contain unrelated codes.
	var fields map[string]json.RawMessage
	var value string
	if json.Unmarshal(b.buf, &fields) == nil && json.Unmarshal(fields["errorCode"], &value) == nil && reErrorCode.MatchString(value) {
		code = " okta_error=" + value
	}
	b.buf = nil
	b.mu.Unlock()
	b.s.mu.Lock()
	delete(b.s.pending, b)
	b.s.line("%s%s%s", b.head, code, b.tail)
	b.s.mu.Unlock()
}
