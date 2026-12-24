package main

// --debug (HTTP part): synthetic checks against the in-process httptest cost
// server and scripted transports. No live tenant, credential or network.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

var debugLineRE = regexp.MustCompile(`^\[DEBUG\] http (attempt=\d+ call=\d+ try=\d+ retry=(true|false) [A-Z]+ (/[A-Za-z0-9/{}-]*|<unknown-route>) (status=\d{3}|failure=[a-z]+)|stop=(request|wait)-budget |summary attempts=\d+ calls=\d+ retries=\d+ 2xx=\d+ 3xx=\d+ 4xx=\d+ 5xx=\d+ rate_limited=\d+ transport_failures=\d+ budget_stops=\d+ wait_stops=\d+ elapsed_ms=\d+( exit=\d)?$)`)

var clockRE = regexp.MustCompile(`\d{4}-\d\d-\d\dT[0-9:.]+Z|\b1\d{9}\b`)

func splitLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func debugOnly(stderr string) (debug, other []string) {
	for _, l := range splitLines(stderr) {
		if strings.HasPrefix(l, "[DEBUG] app ") {
			continue // application stages are checked in debug_app_test.go
		}
		if strings.HasPrefix(l, "[DEBUG] ") {
			debug = append(debug, l)
		} else {
			other = append(other, l)
		}
	}
	return
}

// assertDebugShape checks every debug line against the fixed grammar and for
// tenant values that must never appear.
func assertDebugShape(t *testing.T, lines []string) {
	t.Helper()
	for _, l := range lines {
		if !debugLineRE.MatchString(l) {
			t.Errorf("debug line outside the grammar: %q", l)
		}
		for _, leak := range []string{"dev-1.okta.com", "SYNTH-COST-TOKEN", "alice", "example.com", "00u1abcd", "0oa1abcd", "00gSyn", "cursor", "https://", "http://", "?", "=SSWS", "Bearer", "Authorization", "<unknown-route>"} {
			if strings.Contains(l, leak) {
				t.Errorf("debug line leaks %q: %q", leak, l)
			}
		}
	}
}

func lastLine(s string) string {
	l := splitLines(s)
	if len(l) == 0 {
		return ""
	}
	return l[len(l)-1]
}

// rtFunc scripts the transport under the SDK. It returns nil to pass the
// request through to the cost server.
type scriptRT struct {
	base http.RoundTripper
	mu   sync.Mutex
	n    int
	fn   func(n int, req *http.Request) (*http.Response, error, bool)
}

func (s *scriptRT) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.n++
	n := s.n
	s.mu.Unlock()
	if s.fn != nil {
		if resp, err, handled := s.fn(n, req); handled {
			return resp, err
		}
	}
	return s.base.RoundTrip(req)
}

func scripted(c *costServer, retries int32, fn func(int, *http.Request) (*http.Response, error, bool)) deps {
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "SYNTH-COST-TOKEN"}
	d := depsWith(func(k string) string { return env[k] }, nil)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	client := &http.Client{Transport: &scriptRT{base: c.client.Transport, fn: fn}, CheckRedirect: c.client.CheckRedirect}
	d.newReader = func(cfg config.Config) (okta.Reader, error) {
		return okta.NewSDKReader(cfg.OrgURL, cfg.Token, okta.Options{HTTPClient: client, MaxRetries: retries, NoRetries: retries == 0})
	}
	return d
}

func synthResp(status int, hdr map[string]string, body string) *http.Response {
	h := http.Header{"Content-Type": {"application/json"}}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d x", status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

// Every measured command, with and without --debug: same exit, same stdout,
// same requests, same non-debug stderr; one attempt line per server request.
func TestDebugParityAcrossCostCases(t *testing.T) {
	for _, tc := range costCases() {
		t.Run(tc.name, func(t *testing.T) {
			run := func(extra ...string) (int, string, string, int, map[string]int) {
				c := newCostServer(t)
				if tc.setup != nil {
					tc.setup(c)
				}
				prev := logsNow
				logsNow = func() time.Time { return time.Now().UTC() }
				defer func() { logsNow = prev }()
				c.reset()
				code, out, errOut := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), append(append([]string(nil), tc.args...), extra...)...)
				total, by := c.snapshot()
				return code, out, errOut, total, by
			}
			c1, o1, e1, n1, by1 := run()
			c2, o2, e2, n2, by2 := run("--debug")
			if c1 != c2 || n1 != n2 || fmt.Sprint(by1) != fmt.Sprint(by2) {
				t.Fatalf("exit %d/%d requests %d/%d %v %v", c1, c2, n1, n2, by1, by2)
			}
			// Windows are built from the wall clock: compare with times masked.
			if clockRE.ReplaceAllString(o1, "T") != clockRE.ReplaceAllString(o2, "T") {
				t.Errorf("stdout differs with --debug:\n%s\n---\n%s", o1, o2)
			}
			dbg, other := debugOnly(e2)
			if strings.Join(other, "\n") != strings.TrimRight(e1, "\n") {
				t.Errorf("non-debug stderr differs:\n%q\n%q", e1, e2)
			}
			assertDebugShape(t, dbg)
			app := appLines(e2)
			assertAppShape(t, app)
			if !hasLine(app, "app run ") || !hasLine(app, "app result ") {
				t.Errorf("missing application diagnostics: %q", app)
			}
			attempts := 0
			for _, l := range dbg {
				if strings.Contains(l, " attempt=") {
					attempts++
				}
			}
			if attempts != n2 {
				t.Errorf("%d attempt lines for %d requests: %q", attempts, n2, dbg)
			}
			if len(dbg) == 0 || !strings.Contains(dbg[len(dbg)-1], fmt.Sprintf("summary attempts=%d ", n2)) {
				t.Errorf("summary missing or wrong: %q", dbg)
			}
			if c2 != exitOK && c2 != exitProblem {
				t.Errorf("unexpected exit %d", c2)
			}
		})
	}
}

func TestDebugOffByDefault(t *testing.T) {
	c := newCostServer(t)
	_, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "whoami", "-o", "json", "--api-stats")
	if strings.Contains(stderr, "[DEBUG]") {
		t.Errorf("debug without the flag: %q", stderr)
	}
}

func TestDebugSuccessLines(t *testing.T) {
	c := newCostServer(t)
	code, out, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), "whoami", "-o", "json", "--debug")
	lines, _ := debugOnly(stderr) // http lines only; app lines: debug_app_test.go
	if code != exitOK || len(lines) != 2 || !strings.HasPrefix(lines[0], "[DEBUG] http attempt=1 call=1 try=1 retry=false GET /api/v1/users/{id} status=200 ms=") ||
		!strings.HasPrefix(lines[1], "[DEBUG] http summary attempts=1 calls=1 retries=0 2xx=1 3xx=0 4xx=0 5xx=0 rate_limited=0 transport_failures=0 budget_stops=0 wait_stops=0 elapsed_ms=") || !strings.HasSuffix(lines[1], " exit=0") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	decodeEnvelope(t, out)
}

func TestDebugFlagPositionAndShortcut(t *testing.T) {
	for _, args := range [][]string{
		{"--debug", "user", "get", "alice@example.com", "-o", "json"},
		{"user", "get", "alice@example.com", "--debug", "-o", "json"},
		{"user", "alice@example.com", "-o", "json", "--debug"},
	} {
		c := newCostServer(t)
		code, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), args...)
		dbg, other := debugOnly(stderr)
		if code != exitOK || len(other) != 0 || len(dbg) != 4 {
			t.Errorf("%v: exit=%d stderr=%q", args, code, stderr)
		}
		assertDebugShape(t, dbg)
	}
}

// 403: the Okta error code is reported, the error the user sees is unchanged.
func TestDebug403KeepsErrorAndShowsCode(t *testing.T) {
	forbid := func(_ int, _ *http.Request) (*http.Response, error, bool) {
		return synthResp(403, map[string]string{"X-Okta-Request-Id": "reqForbidden1"},
			`{"errorCode":"E0000006","errorSummary":"synthetic secret-summary alice@example.com"}`), nil, true
	}
	c1, c2 := newCostServer(t), newCostServer(t)
	code1, out1, err1 := runCLI(t, scripted(c1, 0, forbid), "user", "get", "alice@example.com", "-o", "json")
	code2, out2, err2 := runCLI(t, scripted(c2, 0, forbid), "user", "get", "alice@example.com", "-o", "json", "--debug")
	if code1 != exitError || code2 != code1 || out1 != out2 {
		t.Fatalf("exit %d/%d\n%s\n%s", code1, code2, out1, out2)
	}
	dbg, other := debugOnly(err2)
	if len(other) != 0 || strings.Join(splitLines(err1), "") != "" {
		t.Errorf("non-debug stderr: %q %q", err1, other)
	}
	if len(dbg) != 2 || !strings.Contains(dbg[0], "status=403") || !strings.Contains(dbg[0], "okta_error=E0000006") || !strings.Contains(dbg[0], "request_id=reqForbidden1") || !strings.HasSuffix(dbg[1], " exit=2") {
		t.Fatalf("debug: %q", dbg)
	}
	if strings.Contains(err2, "secret-summary") || strings.Contains(err2, "alice") {
		t.Errorf("body text leaked: %q", err2)
	}
	assertDebugShape(t, dbg)
}

// 429 with an immediate SDK retry: try 2 is a retry of the same request.
func TestDebug429RetryIsMarked(t *testing.T) {
	limited := func(n int, _ *http.Request) (*http.Response, error, bool) {
		if n != 1 {
			return nil, nil, false
		}
		now := time.Now().UTC()
		return synthResp(429, map[string]string{
			"Date":               now.Format("Mon, 02 Jan 2006 15:04:05 GMT"),
			"X-Rate-Limit-Reset": fmt.Sprint(now.Unix() - 1), // SDK delay 0 s: no real wait
			"X-Rate-Limit-Limit": "100", "X-Rate-Limit-Remaining": "0",
			"X-Okta-Request-Id": "req429",
		}, `{"errorCode":"E0000047"}`), nil, true
	}
	code1, out1, _ := runCLI(t, scripted(newCostServer(t), 2, limited), "whoami", "-o", "json")
	code2, out2, stderr := runCLI(t, scripted(newCostServer(t), 2, limited), "whoami", "-o", "json", "--debug", "--api-stats")
	if code1 != exitOK || code2 != exitOK || out1 != out2 {
		t.Fatalf("exit %d/%d\n%s\n%s", code1, code2, out1, out2)
	}
	dbg, other := debugOnly(stderr)
	if len(dbg) != 3 || len(other) != 1 {
		t.Fatalf("stderr: %q", stderr)
	}
	if !strings.Contains(dbg[0], "attempt=1 call=1 try=1 retry=false") || !strings.Contains(dbg[0], "status=429") || !strings.Contains(dbg[0], "okta_error=E0000047") ||
		!strings.Contains(dbg[0], "rate_limit=100 rate_remaining=0") || !strings.Contains(dbg[0], "next=retry planned_wait_s=0") ||
		!strings.Contains(dbg[1], "attempt=2 call=1 try=2 retry=true") || !strings.Contains(dbg[1], "status=200") ||
		!strings.Contains(dbg[2], "attempts=2 calls=1 retries=1") || !strings.Contains(dbg[2], "rate_limited=1") {
		t.Errorf("debug: %q", dbg)
	}
	// --api-stats keeps its own contract and stays the last line.
	var st struct {
		S map[string]json.RawMessage `json:"api_stats"`
	}
	if err := json.Unmarshal([]byte(other[0]), &st); err != nil || string(st.S["attempts"]) != "2" || string(st.S["rate_limited"]) != "1" || lastLine(stderr) != other[0] {
		t.Errorf("api_stats line: %q (last %q)", other, lastLine(stderr))
	}
	assertDebugShape(t, dbg)
}

func TestDebugTimeoutIsACategory(t *testing.T) {
	dead := func(int, *http.Request) (*http.Response, error, bool) {
		return nil, fmt.Errorf(`Get "https://dev-1.okta.com/api/v1/users/me?secret=1": %w`, context.DeadlineExceeded), true
	}
	code1, out1, _ := runCLI(t, scripted(newCostServer(t), 0, dead), "user", "get", "alice@example.com", "-o", "json")
	code2, out2, stderr := runCLI(t, scripted(newCostServer(t), 0, dead), "user", "get", "alice@example.com", "-o", "json", "--debug")
	if code1 != exitError || code2 != code1 || out1 != out2 {
		t.Fatalf("exit %d/%d\n%s\n%s", code1, code2, out1, out2)
	}
	dbg, other := debugOnly(stderr)
	if len(other) != 0 || len(dbg) != 2 || !strings.Contains(dbg[0], "failure=timeout") || strings.Contains(dbg[0], "status=") ||
		!strings.Contains(dbg[1], "transport_failures=1") || !strings.HasSuffix(dbg[1], " exit=2") {
		t.Fatalf("stderr: %q", stderr)
	}
	assertDebugShape(t, dbg)
}

// A hostile 500: forged lines, control characters and tokens in headers and
// body never reach the debug output.
func TestDebugHostileResponseDoesNotLeak(t *testing.T) {
	evil := func(int, *http.Request) (*http.Response, error, bool) {
		return synthResp(500, map[string]string{"X-Okta-Request-Id": "x\x1b[31m\n[DEBUG] forged", "X-Rate-Limit-Limit": "9999999999999999999999"},
			"{\"errorCode\":\"E0000009\\n[DEBUG] forged\",\"errorSummary\":\"Bearer SYNTH-COST-TOKEN alice@example.com\"}"), nil, true
	}
	code, _, stderr := runCLI(t, scripted(newCostServer(t), 0, evil), "user", "get", "alice@example.com", "-o", "json", "--debug")
	dbg, other := debugOnly(stderr)
	if code != exitError || len(other) != 0 || len(dbg) != 2 {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stderr, "forged") || strings.Contains(stderr, "\x1b") || strings.Contains(stderr, "okta_error") ||
		!strings.Contains(dbg[0], "request_id=invalid") || !strings.Contains(dbg[0], "rate_limit=unknown") {
		t.Errorf("stderr: %q", stderr)
	}
	assertDebugShape(t, dbg)
}

// --max-requests: the refused attempt is a stop line, not an attempt, and the
// run ends exactly as it does without --debug.
func TestDebugRequestBudgetStop(t *testing.T) {
	args := []string{"user", "get", "alice@example.com", "-o", "json", "--max-requests", "1"}
	c1, c2 := newCostServer(t), newCostServer(t)
	code1, out1, _ := runCLI(t, costRoot(c1, func(*okta.SDKReader) {}), args...)
	code2, out2, stderr := runCLI(t, costRoot(c2, func(*okta.SDKReader) {}), append(args, "--debug")...)
	n1, _ := c1.snapshot()
	n2, _ := c2.snapshot()
	if code1 != exitError || code2 != code1 || out1 != out2 || n1 != 1 || n2 != 1 {
		t.Fatalf("exit %d/%d requests %d/%d\n%s\n%s", code1, code2, n1, n2, out1, out2)
	}
	dbg, other := debugOnly(stderr)
	if len(other) != 0 || len(dbg) != 3 || !strings.Contains(dbg[0], "attempt=1 ") || !regexp.MustCompile(`^\[DEBUG\] http stop=request-budget GET /api/v1/users/\{id\}(/groups)? used=1 limit=1$`).MatchString(dbg[1]) ||
		!strings.Contains(dbg[2], "attempts=1 ") || !strings.Contains(dbg[2], "budget_stops=1") || !strings.HasSuffix(dbg[2], " exit=2") {
		t.Fatalf("stderr: %q", stderr)
	}
	assertDebugShape(t, dbg)
}

// A missing OAuth scope fails before any request: no attempt lines, a summary
// with zero attempts, and the same error envelope.
func TestDebugMissingScopeMakesNoAttempts(t *testing.T) {
	need := commandScopes["user get"]
	missing := need[0]
	var granted []string
	for _, s := range auth.Scopes {
		if s != missing {
			granted = append(granted, s)
		}
	}
	e1 := newSessionEnv(t, scopeFake(), granted)
	e2 := newSessionEnv(t, scopeFake(), granted)
	code1, out1, _ := runCLI(t, e1.d, commandArgs["user get"]...)
	code2, out2, stderr := runCLI(t, e2.d, append(append([]string(nil), commandArgs["user get"]...), "--debug")...)
	dbg, other := debugOnly(stderr)
	if code1 != exitError || code2 != code1 || out1 != out2 || len(other) != 0 || len(dbg) != 1 ||
		!strings.Contains(dbg[0], "summary attempts=0 calls=0 ") || !strings.HasSuffix(dbg[0], " exit=2") || len(e2.tokens) != 0 {
		t.Fatalf("exit %d/%d stderr=%q tokens=%v", code1, code2, stderr, e2.tokens)
	}
	assertDebugShape(t, dbg)
}

func TestDebugUsageErrorStillSummarises(t *testing.T) {
	code1, out1, _ := runCLI(t, depsWith(emptyEnv, nil), "nope", "-o", "json")
	code2, out2, stderr := runCLI(t, depsWith(emptyEnv, nil), "nope", "-o", "json", "--debug")
	dbg, other := debugOnly(stderr)
	if code1 != exitError || code2 != code1 || out1 != out2 || len(other) != 0 || len(dbg) != 1 || !strings.Contains(dbg[0], "summary attempts=0 ") {
		t.Fatalf("exit %d/%d stderr=%q", code1, code2, stderr)
	}
}

// CSV: the page metadata object is the last stderr line, with and without
// --api-stats; the debug summary comes just before it.
func TestDebugCSVMetadataStaysLast(t *testing.T) {
	base := []string{"users", "--status", "LOCKED_OUT", "-o", "csv"}
	for _, stats := range []bool{false, true} {
		t.Run(fmt.Sprintf("api-stats=%t", stats), func(t *testing.T) {
			args := append([]string(nil), base...)
			if stats {
				args = append(args, "--api-stats")
			}
			c1, c2 := newCostServer(t), newCostServer(t)
			code1, out1, err1 := runCLI(t, costRoot(c1, func(*okta.SDKReader) {}), args...)
			code2, out2, err2 := runCLI(t, costRoot(c2, func(*okta.SDKReader) {}), append(args, "--debug")...)
			if code1 != exitOK || code2 != exitOK || out1 != out2 {
				t.Fatalf("exit %d/%d\n%s\n%s", code1, code2, out1, out2)
			}
			dbg, other := debugOnly(err2)
			if len(other) != 1 || strings.Join(other, "\n") != strings.TrimRight(err1, "\n") && !stats {
				t.Fatalf("metadata changed: %q vs %q", err1, err2)
			}
			last := lastLine(err2)
			var meta map[string]any
			if err := json.Unmarshal([]byte(last), &meta); err != nil || last != other[0] {
				t.Fatalf("last stderr line is not the metadata object: %q", err2)
			}
			if _, ok := meta["api_stats"]; ok != stats {
				t.Errorf("api_stats presence = %v, want %v", ok, stats)
			}
			if len(dbg) != 2 || !strings.Contains(dbg[1], "summary attempts=1 ") || strings.Contains(dbg[1], "exit=") {
				t.Errorf("debug: %q", dbg)
			}
			// Without --debug the metadata object is byte-identical (stats aside).
			var m1 map[string]any
			if err := json.Unmarshal([]byte(lastLine(err1)), &m1); err != nil {
				t.Fatal(err)
			}
			if !stats && fmt.Sprint(m1) != fmt.Sprint(meta) {
				t.Errorf("metadata differs: %v vs %v", m1, meta)
			}
		})
	}
}

func TestDebugApiStatsStaysLastAndUnchanged(t *testing.T) {
	c1, c2 := newCostServer(t), newCostServer(t)
	_, _, e1 := runCLI(t, costRoot(c1, func(*okta.SDKReader) {}), "doctor", "-o", "json", "--api-stats")
	_, _, e2 := runCLI(t, costRoot(c2, func(*okta.SDKReader) {}), "doctor", "-o", "json", "--api-stats", "--debug")
	_, other := debugOnly(e2)
	if len(other) != 1 || !strings.HasPrefix(other[0], `{"api_stats":`) || lastLine(e2) != other[0] {
		t.Fatalf("stderr: %q", e2)
	}
	strip := func(s string) string { return regexp.MustCompile(`"last":\{[^}]*\}`).ReplaceAllString(s, "") }
	if strip(lastLine(e1)) != strip(other[0]) {
		t.Errorf("api_stats contract changed: %q vs %q", lastLine(e1), other[0])
	}
}

func TestDebugHelpAndDescribe(t *testing.T) {
	_, help, _ := runCLI(t, depsWith(emptyEnv, nil), "--help")
	for _, want := range []string{"--debug", "[DEBUG]", "review the whole stderr"} {
		if !strings.Contains(help, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	_, desc, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if !strings.Contains(desc, `"name": "debug"`) && !strings.Contains(desc, `"name":"debug"`) {
		t.Error("describe lacks the debug flag")
	}
	if !strings.Contains(desc, "stdout, exit codes and JSON are unchanged") {
		t.Error("describe lacks the debug contract text")
	}
}
