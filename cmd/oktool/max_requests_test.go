package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

// ---- flag parsing -----------------------------------------------------------

func TestMaxRequestsValueValidation(t *testing.T) {
	valid := map[string]uint64{"0": 0, "1": 1, "007": 7, "100": 100, "18446744073709551615": 1<<64 - 1}
	for in, want := range valid {
		var v requestLimitValue
		if err := v.Set(in); err != nil || !v.set || v.limit != want {
			t.Errorf("%q: v=%+v err=%v", in, v, err)
		}
	}
	for _, in := range []string{"", "-1", "-0", "+1", " 1", "1 ", "1.0", "1e3", "0x10", "1_000", "abc", "١٢", "18446744073709551616", "99999999999999999999999"} {
		var v requestLimitValue
		if err := v.Set(in); err == nil || v.set {
			t.Errorf("%q must be rejected, got v=%+v err=%v", in, v, err)
		}
	}
	if (&requestLimitValue{}).budget() != nil {
		t.Error("an absent flag must mean no budget")
	}
	if b := (&requestLimitValue{set: true}).budget(); b == nil || b.Limit() != 0 {
		t.Error("an explicit 0 must be a real budget of zero")
	}
}

func TestMaxRequestsUsageErrors(t *testing.T) {
	for _, bad := range []string{"-1", "abc", "1.5", "+3", "", "18446744073709551616", "1e2"} {
		for _, args := range [][]string{
			{"config", "--max-requests", bad, "-o", "json"},
			{"config", "--max-requests=" + bad, "-o", "json"},
			{"describe", "--max-requests", bad, "-o", "json"},
			{"user", "get", "alice@example.com", "--max-requests", bad, "-o", "json"},
		} {
			code, stdout, _ := runCLI(t, depsWith(validEnv, aliceReader()), args...)
			if code != exitError {
				t.Errorf("%v: exit %d, want 2", args, code)
				continue
			}
			env := decodeEnvelope(t, stdout)
			if env.OK || env.Error == nil || env.Error.Code != codeUsage {
				t.Errorf("%v: %+v", args, env.Error)
			}
		}
	}
	// A missing value is also a usage error.
	if code, stdout, _ := runCLI(t, depsWith(validEnv, nil), "config", "-o", "json", "--max-requests"); code != exitError ||
		decodeEnvelope(t, stdout).Error.Code != codeUsage {
		t.Errorf("missing value: exit %d %s", code, stdout)
	}
}

// Local commands never touch the Management API, so a budget of 0 is fine.
func TestMaxRequestsZeroLocalCommandsAndHelp(t *testing.T) {
	for _, args := range [][]string{
		{"config", "--max-requests", "0"},
		{"describe", "--max-requests", "0", "-o", "json"},
		{"--max-requests", "0", "--help"},
		{"help", "--max-requests", "0"},
	} {
		if code, _, stderr := runCLI(t, depsWith(validEnv, nil), args...); code != exitOK {
			t.Errorf("%v: exit %d %s", args, code, stderr)
		}
	}
}

func TestMaxRequestsDescribedAndHelped(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatal(code)
	}
	for _, want := range []string{`"max-requests"`, `"uint"`, codeRequestBudget} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
	_, help, _ := runCLI(t, depsWith(emptyEnv, nil), "--help")
	if !strings.Contains(help, "--max-requests") {
		t.Errorf("help lacks the flag:\n%s", help)
	}
}

// ---- classification ---------------------------------------------------------

func TestClassifyRequestBudget(t *testing.T) {
	err := fmt.Errorf("list users: %w", okta.ErrRequestBudgetExceeded)
	e := classify(err)
	if e.Code != codeRequestBudget || e.Hint == "" || codeRequestBudget != "REQUEST_BUDGET_EXCEEDED" {
		t.Errorf("%+v", e)
	}
}

// A reader error from a fake (no HTTP) reaches exit 2 on every kind of path.
type budgetStopReader struct {
	*fakeReader
}

func (budgetStopReader) ListFactors(context.Context, string) ([]okta.Factor, error) {
	return nil, fmt.Errorf("list factors: %w", okta.ErrRequestBudgetExceeded)
}

func TestMaxRequestsReaderErrorMapsToExit2(t *testing.T) {
	r := budgetStopReader{aliceReader()}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "alice@example.com", "Slack", "-o", "json")
	if code != exitError {
		t.Fatalf("exit %d, want 2 (never a finding)", code)
	}
	env := decodeEnvelope(t, stdout)
	if env.OK || env.Error.Code != codeRequestBudget {
		t.Errorf("%+v", env)
	}
}

// ---- end-to-end over the real SDK reader and a synthetic TLS server --------

// sweepBudget runs one case with --max-requests k and returns the exit code,
// stdout, stderr and the number of requests the server received.
func sweepBudget(t *testing.T, tc costCase, k int) (code int, stdout, stderr string, served int) {
	t.Helper()
	c := newCostServer(t)
	if tc.setup != nil {
		tc.setup(c)
	}
	prevNow := logsNow
	logsNow = func() time.Time { return time.Now().UTC() }
	t.Cleanup(func() { logsNow = prevNow })
	d := costRoot(c, func(*okta.SDKReader) {})
	args := append(append([]string(nil), tc.args...), "--max-requests", strconv.Itoa(k))
	code, stdout, stderr = runCLI(t, d, args...)
	served, _ = c.snapshot()
	return
}

// For every command: with N-1, ..., 0 attempts the run fails with the stable
// code and exit 2, nothing is sent beyond the limit, and stdout is one error
// document (no partial success, no finding). With exactly N it behaves as
// without the flag. This is also the check that no path swallows the stop.
func TestMaxRequestsSweepEveryCommand(t *testing.T) {
	for _, tc := range costCases() {
		t.Run(tc.name, func(t *testing.T) {
			base := measureCost(t, tc)
			if base.Total == 0 {
				t.Fatal("case sends no request")
			}
			for k := 0; k < base.Total; k++ {
				code, stdout, stderr, served := sweepBudget(t, tc, k)
				if code != exitError {
					t.Errorf("k=%d: exit %d, want 2\nstdout=%s\nstderr=%s", k, code, stdout, stderr)
					continue
				}
				if served != k {
					t.Errorf("k=%d: server received %d requests", k, served)
				}
				env := decodeEnvelope(t, stdout)
				if env.OK || env.Error == nil || env.Error.Code != codeRequestBudget || env.Result != nil {
					t.Errorf("k=%d: want one REQUEST_BUDGET_EXCEEDED failure, got %+v", k, env)
				}
			}
			code, stdout, stderr, served := sweepBudget(t, tc, base.Total)
			if code != base.Exit || served != base.Total {
				t.Errorf("exact budget: exit %d (want %d), served %d (want %d)\n%s\n%s", code, base.Exit, served, base.Total, stdout, stderr)
			}
			if env := decodeEnvelope(t, stdout); env.Error != nil && env.Error.Code == codeRequestBudget {
				t.Errorf("exact budget reported a false stop: %+v", env.Error)
			}
		})
	}
}

// Text mode: stderr names the code, stdout carries no partial report.
func TestMaxRequestsTextModeNoPartialOutput(t *testing.T) {
	tc := costCase{args: []string{"why", "alice@example.com", "Slack"}}
	code, stdout, stderr, served := sweepBudget(t, tc, 3)
	// The "Org:" banner is context, not a result: nothing else may be printed.
	if code != exitError || served != 3 || strings.TrimSpace(strings.TrimPrefix(stdout, "Org: https://dev-1.okta.com (OKTA_ORG_URL)")) != "" || !strings.Contains(stderr, "Error [REQUEST_BUDGET_EXCEEDED]") {
		t.Errorf("exit=%d served=%d\nstdout=%q\nstderr=%q", code, served, stdout, stderr)
	}
}

func TestMaxRequestsNoPartialExport(t *testing.T) {
	for _, args := range [][]string{
		{"group", "members", "Admins", "--snapshot", "-o", "json"},
		{"group", "members", "Admins", "-o", "csv"},
	} {
		code, stdout, stderr, served := sweepBudget(t, costCase{args: args}, 1)
		if code != exitError || served != 1 || stdout != "" || !strings.Contains(stderr, codeRequestBudget) {
			t.Errorf("%v: exit=%d served=%d stdout=%q stderr=%q", args, code, served, stdout, stderr)
		}
	}
}

// --api-stats still reports the attempts that were really made, and refused
// attempts are not counted.
func TestMaxRequestsWithAPIStats(t *testing.T) {
	tc := costCase{args: []string{"doctor", "-o", "json", "--api-stats"}}
	code, _, stderr, served := sweepBudget(t, tc, 2)
	if code != exitError || served != 2 {
		t.Fatalf("exit=%d served=%d", code, served)
	}
	m := oneStatsLine(t, stderr)
	if string(m["attempts"]) != "2" {
		t.Errorf("attempts = %s, want 2", m["attempts"])
	}
}

// A command that swallows the reader error cannot turn the stop into success:
// the safety net in run() replaces it, and the exit code is 2.
type swallowingReader struct{ okta.Reader }

func (s swallowingReader) ListFactors(ctx context.Context, id string) ([]okta.Factor, error) {
	_, _ = s.Reader.ListFactors(ctx, id) // deliberately ignores the error
	return nil, nil
}

func TestMaxRequestsSafetyNetAgainstSwallowedError(t *testing.T) {
	c := newCostServer(t)
	d := costRoot(c, func(*okta.SDKReader) {})
	inner := d.newReader
	d.newReader = func(cfg config.Config) (okta.Reader, error) {
		r, err := inner(cfg)
		return swallowingReader{r}, err
	}
	// user get = user + groups + factors (3 requests); the third is refused.
	code, _, stderr := runCLI(t, d, "user", "get", "alice@example.com", "--max-requests", "2")
	if code != exitError || !strings.Contains(stderr, "Error [REQUEST_BUDGET_EXCEEDED]") || !strings.Contains(stderr, "--max-requests 2 reached") {
		t.Errorf("exit=%d stderr=%q", code, stderr)
	}
	if n, _ := c.snapshot(); n != 2 {
		t.Errorf("server received %d, want 2", n)
	}
	c.reset()
	code, stdout, _ := runCLI(t, d, "user", "get", "alice@example.com", "--max-requests", "2", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || env.OK || env.Result != nil || env.Error == nil || env.Error.Code != codeRequestBudget {
		t.Fatalf("swallowed refusal produced a report: %s", stdout)
	}
	// With the exact budget the same swallowing command succeeds.
	c.reset()
	if code, _, stderr := runCLI(t, d, "user", "get", "alice@example.com", "--max-requests", "3"); code != exitOK {
		t.Errorf("exact budget: exit=%d stderr=%q", code, stderr)
	}
}

// Caller cancellation still wins over the safety net.
func TestMaxRequestsCancelWinsOverSafetyNet(t *testing.T) {
	c := newCostServer(t)
	d := costRoot(c, func(*okta.SDKReader) {})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errOut bytes.Buffer
	code := run(ctx, []string{"whoami", "--max-requests", "0", "-o", "json"}, d, &out, &errOut)
	if code != exitError {
		t.Fatalf("exit %d", code)
	}
	if env := decodeEnvelope(t, out.String()); env.Error == nil || env.Error.Code != codeCancelled {
		t.Errorf("want CANCELLED, got %+v", env.Error)
	}
}

// Two invocations never share a budget (no global state).
func TestMaxRequestsInvocationsAreIndependent(t *testing.T) {
	c := newCostServer(t)
	d := costRoot(c, func(*okta.SDKReader) {})
	for i := 0; i < 3; i++ {
		if code, _, stderr := runCLI(t, d, "whoami", "--max-requests", "1", "-o", "json"); code != exitOK {
			t.Fatalf("run %d: exit %d %s", i, code, stderr)
		}
	}
	if code, _, _ := runCLI(t, d, "whoami", "-o", "json"); code != exitOK {
		t.Error("a run without the flag must be unlimited")
	}
}

// Concurrent invocations (parallel tests in one process) have separate budgets.
func TestMaxRequestsConcurrentInvocations(t *testing.T) {
	c := newCostServer(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	fails := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := costRoot(c, func(*okta.SDKReader) {})
			var out, errOut bytes.Buffer
			code := run(context.Background(), []string{"whoami", "--max-requests", "1", "-o", "json"}, d, &out, &errOut)
			if code != exitOK {
				mu.Lock()
				fails++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if fails != 0 {
		t.Errorf("%d of 8 independent runs failed", fails)
	}
	if n, _ := c.snapshot(); n != 8 {
		t.Errorf("server received %d, want 8", n)
	}
}

// ---- retries over a real connection ---------------------------------------

type flakyServer struct {
	mu     sync.Mutex
	served int
	mode   string // "429" or "eof"
	eofs   int
	srv    *httptest.Server
	client *http.Client
}

func newFlakyServer(t *testing.T, mode string, eofs int) *flakyServer {
	t.Helper()
	f := &flakyServer{mode: mode, eofs: eofs}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.served++
		n := f.served
		f.mu.Unlock()
		switch {
		case f.mode == "429":
			now := time.Now().UTC()
			w.Header().Set("Date", now.Format(http.TimeFormat))
			w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(now.Unix()-1, 10))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"errorCode": "E0000047", "errorSummary": "synthetic"})
		case f.mode == "eof" && n <= f.eofs:
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close() // no response at all: the client sees EOF
			}
		default:
			writeJSON(w, 200, costUser("00u1abcd2EFGH3ij4k5L", "alice@example.com", "ACTIVE"))
		}
	}))
	t.Cleanup(f.srv.Close)
	cl := f.srv.Client()
	tr := cl.Transport.(*http.Transport).Clone()
	addr := f.srv.Listener.Addr().String()
	tr.TLSClientConfig.InsecureSkipVerify = true // loopback httptest certificate
	tr.DisableKeepAlives = true                  // one request per connection, so no hidden transport retries
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	cl.Transport = tr
	f.client = cl
	return f
}

func (f *flakyServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.served
}

func (f *flakyServer) deps() deps {
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "SYNTH-RETRY-TOKEN"}
	d := depsWith(func(k string) string { return env[k] }, nil)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	d.newReader = func(cfg config.Config) (okta.Reader, error) {
		// Default retry policy: initial attempt + 2 retries on 429.
		return okta.NewSDKReader(cfg.OrgURL, cfg.Token, okta.Options{HTTPClient: f.client})
	}
	return d
}

func envOf(t *testing.T, stdout string) output.Envelope {
	t.Helper()
	return decodeEnvelope(t, stdout)
}

func TestMaxRequestsRateLimitRetriesCount(t *testing.T) {
	for _, tc := range []struct {
		limit    string
		served   int
		wantCode string
		wantExit int
	}{
		{"1", 1, codeRequestBudget, exitError},
		{"2", 2, codeRequestBudget, exitError},
		// Exactly the SDK's own three attempts: no false budget error. whoami
		// reports a 429 answer as "identity unknown" (exit 0), as without the flag.
		{"3", 3, "", exitOK},
		{"10", 3, "", exitOK},
	} {
		t.Run("limit "+tc.limit, func(t *testing.T) {
			f := newFlakyServer(t, "429", 0)
			code, stdout, _ := runCLI(t, f.deps(), "whoami", "--max-requests", tc.limit, "-o", "json")
			if code != tc.wantExit || f.count() != tc.served {
				t.Fatalf("exit=%d served=%d, want %d and %d", code, f.count(), tc.wantExit, tc.served)
			}
			e := envOf(t, stdout).Error
			if tc.wantCode == "" && e != nil || tc.wantCode != "" && (e == nil || e.Code != tc.wantCode) {
				t.Errorf("error = %+v, want %q", e, tc.wantCode)
			}
		})
	}
}

func TestMaxRequestsEOFRetriesCount(t *testing.T) {
	// Three connection drops, then success: four attempts are needed.
	f := newFlakyServer(t, "eof", 3)
	code, stdout, _ := runCLI(t, f.deps(), "whoami", "--max-requests", "3", "-o", "json")
	if code != exitError || f.count() != 3 {
		t.Fatalf("exit=%d served=%d, want 2 and 3", code, f.count())
	}
	if e := envOf(t, stdout).Error; e == nil || e.Code != codeRequestBudget {
		t.Errorf("error = %+v", e)
	}
	f = newFlakyServer(t, "eof", 3)
	code, stdout, stderr := runCLI(t, f.deps(), "whoami", "--max-requests", "4", "-o", "json")
	if code != exitOK || f.count() != 4 {
		t.Fatalf("exact budget: exit=%d served=%d stderr=%s stdout=%s", code, f.count(), stderr, stdout)
	}
}

// ---- streaming: logs failures --follow ------------------------------------

func TestMaxRequestsFollowStopsWithErrorKeepingPrintedRows(t *testing.T) {
	_, ctx := setupFollow(t)
	c := newCostServer(t)
	c.emptyLogs = true
	d := costRoot(c, func(*okta.SDKReader) {})
	var out, errOut bytes.Buffer
	code := run(ctx, []string{"logs", "failures", "--user", "alice@example.com", "--follow", "--for", "5m", "--max-requests", "2"}, d, &out, &errOut)
	if code != exitError {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	if n, _ := c.snapshot(); n != 2 {
		t.Errorf("server received %d requests, want exactly the budget (2)", n)
	}
	if !strings.Contains(out.String(), "Following FAILED sign-ins") || !strings.Contains(out.String(), "! stopping after error REQUEST_BUDGET_EXCEEDED") {
		t.Errorf("output already printed must stay, and the stop must be named:\n%s", out.String())
	}
	if !strings.Contains(errOut.String(), "Error [REQUEST_BUDGET_EXCEEDED]") {
		t.Errorf("stderr: %q", errOut.String())
	}
}
