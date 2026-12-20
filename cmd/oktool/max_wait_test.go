package main

// --max-wait CLI tests. Retry delays run on virtual time (testing/synctest)
// over an in-memory RoundTripper: no network, no sleeping, no tenant. Readers
// are built before the bubble starts (the SDK's cache janitor must not live
// inside it) and handed to run() through deps.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

const waitDate = "Mon, 02 Jan 2006 15:04:05 GMT"

var waitDateUnix = func() int64 {
	d, err := time.Parse(http.TimeFormat, waitDate)
	if err != nil {
		panic(err)
	}
	return d.Unix()
}()

// waitRT answers attempt n with 429 (SDK delay waits[n-1] seconds) while n is
// within waits, then with a synthetic user (or [] for list endpoints).
type waitRT struct {
	mu    sync.Mutex
	waits []int
	n     int
}

func (w *waitRT) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	w.n++
	n := w.n
	w.mu.Unlock()
	h := http.Header{"Content-Type": {"application/json"}}
	status, body := 200, "[]"
	if strings.HasSuffix(req.URL.Path, "/users/me") {
		b, _ := json.Marshal(costUser("00u1abcd2EFGH3ij4k5L", "alice@example.com", "ACTIVE"))
		body = string(b)
	}
	if n <= len(w.waits) {
		status, body = 429, `{"errorCode":"E0000047","errorSummary":"synthetic"}`
		h.Set("Date", waitDate)
		h.Set("X-Rate-Limit-Reset", strconv.FormatInt(waitDateUnix+int64(w.waits[n-1])-1, 10))
	}
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func (w *waitRT) calls() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

func waitDeps(t *testing.T, rt http.RoundTripper) deps {
	t.Helper()
	r, err := okta.NewSDKReader("https://dev-1.okta.com", "SYNTH-WAIT-TOKEN", okta.Options{HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{config.EnvOrgURL: "https://dev-1.okta.com", config.EnvAPIToken: "SYNTH-WAIT-TOKEN"}
	d := depsWith(func(k string) string { return env[k] }, r)
	d.lookupEnv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	return d
}

// runVirtual runs the CLI inside a bubble and reports the virtual time spent.
func runVirtual(t *testing.T, d deps, args ...string) (code int, stdout, stderr string, elapsed time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		code, stdout, stderr = runCLI(t, d, args...)
		elapsed = time.Since(start)
	})
	return
}

func TestMaxWaitValueValidation(t *testing.T) {
	valid := map[string]time.Duration{"0": 0, "0s": 0, "1s": time.Second, "1m30s": 90 * time.Second, "1.5s": 1500 * time.Millisecond, "250ms": 250 * time.Millisecond}
	for in, want := range valid {
		var v waitLimitValue
		if err := v.Set(in); err != nil || !v.set || v.limit != want {
			t.Errorf("%q: v=%+v err=%v", in, v, err)
		}
	}
	for _, in := range []string{"", "-1s", "-0s", "+1s", " 1s", "1s ", "10", "abc", "1x", "9223372036854775807h", "NaN", "1e3s"} {
		var v waitLimitValue
		if err := v.Set(in); err == nil || v.set {
			t.Errorf("%q must be rejected, got v=%+v err=%v", in, v, err)
		}
	}
	if (&waitLimitValue{}).budget() != nil {
		t.Error("an absent flag must mean no budget")
	}
	if b := (&waitLimitValue{set: true}).budget(); b == nil || b.Limit() != 0 {
		t.Error("an explicit 0 must be a real budget of zero")
	}
}

func TestMaxWaitUsageErrorsBeforeNetwork(t *testing.T) {
	for _, bad := range []string{"-1s", "abc", "10", "", "+5s"} {
		rt := &waitRT{}
		code, stdout, _ := runCLI(t, waitDeps(t, rt), "whoami", "--max-wait", bad, "-o", "json")
		if code != exitError || rt.calls() != 0 {
			t.Errorf("%q: exit %d calls %d", bad, code, rt.calls())
			continue
		}
		if env := decodeEnvelope(t, stdout); env.OK || env.Error == nil || env.Error.Code != codeUsage {
			t.Errorf("%q: %+v", bad, env.Error)
		}
	}
}

func TestMaxWaitRejectsFollowBeforeNetwork(t *testing.T) {
	for _, args := range [][]string{
		{"logs", "failures", "--user", "alice@example.com", "--follow", "--max-wait", "30s"},
		{"logs", "failures", "--user", "alice@example.com", "--follow", "--max-wait", "0"},
		{"logs", "failures", "--user", "alice@example.com", "--follow", "--with-success", "--max-wait=1m", "--max-requests", "5"},
	} {
		rt := &waitRT{}
		code, stdout, stderr := runCLI(t, waitDeps(t, rt), args...)
		if code != exitError || rt.calls() != 0 || !strings.Contains(stderr, "Error [USAGE]") || !strings.Contains(stderr, "--follow") || strings.TrimSpace(stdout) != "" {
			t.Errorf("%v: exit=%d calls=%d stdout=%q stderr=%q", args, code, rt.calls(), stdout, stderr)
		}
	}
	// Without --follow the flag is accepted on logs failures.
	rt := &waitRT{}
	if code, _, stderr := runCLI(t, waitDeps(t, rt), "logs", "failures", "--help", "--max-wait", "1s"); code != exitOK {
		t.Errorf("help: %d %s", code, stderr)
	}
}

func TestMaxWaitLocalCommandsHelpAndDescribe(t *testing.T) {
	for _, args := range [][]string{
		{"config", "--max-wait", "0"},
		{"describe", "--max-wait", "0", "-o", "json"},
		{"--max-wait", "0", "--help"},
	} {
		if code, _, stderr := runCLI(t, depsWith(validEnv, nil), args...); code != exitOK {
			t.Errorf("%v: exit %d %s", args, code, stderr)
		}
	}
	_, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	for _, want := range []string{`"max-wait"`, `"duration"`, codeWaitBudget} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
	if _, help, _ := runCLI(t, depsWith(emptyEnv, nil), "--help"); !strings.Contains(help, "--max-wait") {
		t.Error("help lacks the flag")
	}
}

func TestClassifyWaitBudget(t *testing.T) {
	e := classify(fmt.Errorf("get user: %w", okta.ErrWaitBudgetExceeded))
	if e.Code != codeWaitBudget || e.Hint == "" || codeWaitBudget != "WAIT_BUDGET_EXCEEDED" {
		t.Errorf("%+v", e)
	}
}

func TestMaxWaitExactFitAndRefusal(t *testing.T) {
	rt := &waitRT{waits: []int{5}}
	code, stdout, stderr, el := runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "5s", "-o", "json")
	if code != exitOK || el != 5*time.Second || rt.calls() != 2 {
		t.Fatalf("exact fit: exit=%d elapsed=%v calls=%d\n%s\n%s", code, el, rt.calls(), stdout, stderr)
	}

	rt = &waitRT{waits: []int{5}}
	code, stdout, _, el = runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "4s", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || el != 0 || rt.calls() != 1 || env.OK || env.Result != nil || env.Error == nil || env.Error.Code != codeWaitBudget {
		t.Fatalf("refusal: exit=%d elapsed=%v calls=%d env=%+v", code, el, rt.calls(), env)
	}

	// Text mode: stderr names the code; stdout holds no partial report.
	rt = &waitRT{waits: []int{5}}
	code, stdout, stderr, _ = runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "0")
	if code != exitError || !strings.Contains(stderr, "Error [WAIT_BUDGET_EXCEEDED]") || !strings.Contains(stderr, "--max-wait 0s") && !strings.Contains(stderr, "retry wait") {
		t.Errorf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if strings.Contains(stdout, "alice@example.com") {
		t.Errorf("partial output: %q", stdout)
	}
}

// Without the flag nothing changes; a past reset costs nothing even with 0.
func TestMaxWaitAbsentAndPastReset(t *testing.T) {
	rt := &waitRT{waits: []int{7}}
	code, _, _, el := runVirtual(t, waitDeps(t, rt), "whoami", "-o", "json")
	if code != exitOK || el != 7*time.Second || rt.calls() != 2 {
		t.Errorf("absent: exit=%d elapsed=%v calls=%d", code, el, rt.calls())
	}
	rt = &waitRT{waits: []int{-30}}
	code, _, _, el = runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "0s", "-o", "json")
	if code != exitOK || el != 0 || rt.calls() != 2 {
		t.Errorf("past reset: exit=%d elapsed=%v calls=%d", code, el, rt.calls())
	}
}

// A run of several calls shares one budget (doctor probes every area).
func TestMaxWaitRepeatedCumulativeAcrossCalls(t *testing.T) {
	rt := &waitRT{waits: []int{3, 3, 3}}
	// Each of the first three attempts is answered 429; a single call retries
	// them one after another: 3 + 3 delays fit 6 s, the third is terminal.
	code, stdout, stderr, el := runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "6s", "-o", "json")
	if code != exitOK || el != 6*time.Second {
		t.Fatalf("exit=%d elapsed=%v\n%s\n%s", code, el, stdout, stderr)
	}
	rt = &waitRT{waits: []int{3, 3, 3}}
	code, stdout, _, el = runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "5s", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || el != 3*time.Second || env.Error == nil || env.Error.Code != codeWaitBudget {
		t.Fatalf("exit=%d elapsed=%v env=%+v", code, el, env)
	}

	// doctor: several sequential probes draw from the same run budget.
	rt = &waitRT{waits: []int{4}}
	code, stdout, _, _ = runVirtual(t, waitDeps(t, rt), "doctor", "--max-wait", "3s", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || env.Error == nil || env.Error.Code != codeWaitBudget {
		t.Fatalf("doctor: exit=%d stdout=%s", code, stdout)
	}
}

func TestMaxWaitDoctorTimeoutDoesNotResetBudget(t *testing.T) {
	// Probe one times out after 15s of its scheduled 20s delay. Only 5s
	// remain, so the next probe's 6s delay must not start.
	rt := &waitRT{waits: []int{20, 6}}
	code, stdout, _, elapsed := runVirtual(t, waitDeps(t, rt), "doctor", "--max-wait", "25s", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeWaitBudget || elapsed != probeTimeout || rt.calls() != 2 {
		t.Fatalf("exit=%d elapsed=%v attempts=%d stdout=%s", code, elapsed, rt.calls(), stdout)
	}
}

// --api-stats stays one stderr line and still shows the 429 that was refused.
func TestMaxWaitWithAPIStats(t *testing.T) {
	rt := &waitRT{waits: []int{5}}
	code, stdout, stderr, _ := runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "1s", "--api-stats", "-o", "json")
	if code != exitError || decodeEnvelope(t, stdout).Error.Code != codeWaitBudget {
		t.Fatalf("exit=%d stdout=%s", code, stdout)
	}
	m := oneStatsLine(t, stderr)
	if string(m["attempts"]) != "1" || string(m["rate_limited"]) != "1" {
		t.Errorf("stats: %s", stderr)
	}
}

// --max-requests keeps working next to --max-wait.
func TestMaxWaitWithMaxRequests(t *testing.T) {
	rt := &waitRT{waits: []int{3}}
	code, stdout, _, _ := runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "10s", "--max-requests", "1", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || env.Error == nil || env.Error.Code != codeRequestBudget || rt.calls() != 1 {
		t.Fatalf("exit=%d calls=%d stdout=%s", code, rt.calls(), stdout)
	}
	rt = &waitRT{waits: []int{3}}
	code, stdout, _, _ = runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "1s", "--max-requests", "5", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || env.Error == nil || env.Error.Code != codeWaitBudget || rt.calls() != 1 {
		t.Fatalf("exit=%d calls=%d stdout=%s", code, rt.calls(), stdout)
	}
}

// A command that swallows the reader error cannot turn the stop into success.
func TestMaxWaitSafetyNetAgainstSwallowedError(t *testing.T) {
	rt := &waitRT{waits: []int{5}}
	d := waitDeps(t, rt)
	inner, _ := d.newReader(config.Config{})
	d.newReader = func(config.Config) (okta.Reader, error) { return swallowingReader{inner}, nil }
	code, stdout, _, _ := runVirtual(t, d, "user", "get", "alice@example.com", "--max-wait", "1s", "-o", "json")
	if env := decodeEnvelope(t, stdout); code != exitError || env.OK || env.Result != nil || env.Error == nil || env.Error.Code != codeWaitBudget {
		t.Fatalf("exit=%d stdout=%s", code, stdout)
	}
}

// Caller cancellation still wins over the stop and the safety net.
func TestMaxWaitCancelWins(t *testing.T) {
	rt := &waitRT{waits: []int{25}}
	d := waitDeps(t, rt)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var out, errOut bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- run(ctx, []string{"whoami", "--max-wait", "30s", "-o", "json"}, d, &out, &errOut)
		}()
		synctest.Wait() // parked in the SDK's 25 s delay
		cancel()
		if code := <-done; code != exitError {
			t.Fatalf("exit %d", code)
		}
		if env := decodeEnvelope(t, out.String()); env.Error == nil || env.Error.Code != codeCancelled {
			t.Errorf("want CANCELLED, got %+v", env.Error)
		}
	})
}

// Two invocations never share a budget.
func TestMaxWaitInvocationsAreIndependent(t *testing.T) {
	for i := 0; i < 3; i++ {
		rt := &waitRT{waits: []int{4}}
		if code, _, stderr, _ := runVirtual(t, waitDeps(t, rt), "whoami", "--max-wait", "4s", "-o", "json"); code != exitOK {
			t.Fatalf("run %d: %d %s", i, code, stderr)
		}
	}
}
