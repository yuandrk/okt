package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

// followReader serves scripted polls; the last step repeats.
type followReader struct {
	*fakeReader
	steps   []func(q okta.SessionFailuresQuery) (okta.SessionFailures, error)
	queries []okta.SessionFailuresQuery
}

func (f *followReader) ListSessionStartFailures(_ context.Context, q okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	f.queries = append(f.queries, q)
	i := len(f.queries) - 1
	if i >= len(f.steps) {
		i = len(f.steps) - 1
	}
	return f.steps[i](q)
}

func evs(es ...okta.SessionFailureEvent) func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	return func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
		return okta.SessionFailures{Events: es}, nil
	}
}

func failing(err error) func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
	return func(okta.SessionFailuresQuery) (okta.SessionFailures, error) { return okta.SessionFailures{}, err }
}

func fev(id, ts string) okta.SessionFailureEvent {
	e := failureEvent(ts, "INVALID_CREDENTIALS")
	e.ID = id
	return e
}

type followEnv struct {
	cur    time.Time
	sleeps []time.Duration
	onWait func(n int, cancel context.CancelFunc)
	cancel context.CancelFunc
}

// setupFollow fakes the clock and the sleeper: nothing really sleeps.
func setupFollow(t *testing.T) (*followEnv, context.Context) {
	t.Helper()
	env := &followEnv{cur: time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)}
	ctx, cancel := context.WithCancel(context.Background())
	env.cancel = cancel
	oldNow, oldSleep := logsNow, followSleep
	logsNow = func() time.Time { return env.cur }
	followSleep = func(c context.Context, d time.Duration) error {
		env.sleeps = append(env.sleeps, d)
		if env.onWait != nil {
			env.onWait(len(env.sleeps), cancel)
		}
		if err := c.Err(); err != nil {
			return err
		}
		env.cur = env.cur.Add(d)
		return nil
	}
	t.Cleanup(func() { logsNow, followSleep = oldNow, oldSleep; cancel() })
	return env, ctx
}

func runFollow(ctx context.Context, r *followReader, args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	d := depsWith(validEnv, r)
	code := run(ctx, append([]string{"logs", "failures"}, args...), d, &out, &errOut)
	return code, out.String(), errOut.String()
}

func newFollowReader(steps ...func(okta.SessionFailuresQuery) (okta.SessionFailures, error)) *followReader {
	return &followReader{fakeReader: &fakeReader{}, steps: steps}
}

func TestFollowDedupeOrderAndForStop(t *testing.T) {
	_, ctx := setupFollow(t)
	a, b, c := fev("uuid-a", "2026-05-02T11:58:00Z"), fev("uuid-b", "2026-05-02T11:59:00Z"), fev("uuid-c", "2026-05-02T12:00:10Z")
	r := newFollowReader(evs(b, a), evs(c, b, a), evs(c, b, a))
	code, out, errOut := runFollow(ctx, r, "--user", "alice@example.com", "--follow", "--for", "1m")
	if code != exitOK || errOut != "" {
		t.Fatalf("code=%d err=%q out=%s", code, errOut, out)
	}
	ia, ib, ic := strings.Index(out, a.Published), strings.Index(out, b.Published), strings.Index(out, c.Published)
	if !(ia >= 0 && ia < ib && ib < ic) {
		t.Errorf("want oldest-first a<b<c:\n%s", out)
	}
	for _, p := range []string{a.Published, b.Published, c.Published} {
		if n := strings.Count(out, p); n != 1 {
			t.Errorf("%s printed %d times:\n%s", p, n, out)
		}
	}
	if strings.Contains(out, "uuid-") {
		t.Errorf("uuid leaked:\n%s", out)
	}
	if !strings.HasSuffix(out, "stopped after 1m\n") {
		t.Errorf("tail:\n%s", out)
	}
	if len(r.queries) != 4 { // t=0,15,30,45; deadline reached at 60 without polling
		t.Fatalf("polls = %d", len(r.queries))
	}
	q0, q1 := r.queries[0], r.queries[1]
	if q0.Until.Sub(q0.Since) != 5*time.Minute || q1.Until.Sub(q1.Since) != followOverlap+followInterval || q1.Limit != okta.MaxLogLimit {
		t.Errorf("windows: %v..%v, %v..%v", q0.Since, q0.Until, q1.Since, q1.Until)
	}
	if q1.Actor != "alice@example.com" || q1.Outcome != okta.OutcomeAll {
		t.Errorf("filter inputs changed: %+v", q1)
	}
}

func TestFollowSinceAndFlagsPassThrough(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs())
	code, _, _ := runFollow(ctx, r, "--app", "0oa1abcd2EFGH3ij4k5L", "--outcome", "deny", "--details", "--since", "1h", "--follow", "--for", "15s")
	q := r.queries[0]
	if code != exitOK || q.Until.Sub(q.Since) != time.Hour || q.AppID != "0oa1abcd2EFGH3ij4k5L" || q.Outcome != okta.OutcomeDeny || !q.Details {
		t.Errorf("code=%d q=%+v", code, q)
	}
}

func TestFollowCtrlC(t *testing.T) {
	env, ctx := setupFollow(t)
	env.onWait = func(n int, cancel context.CancelFunc) {
		if n == 2 {
			cancel()
		}
	}
	r := newFollowReader(evs(fev("u1", "2026-05-02T11:59:00Z")))
	code, out, errOut := runFollow(ctx, r, "--user", "a", "--follow")
	if code != exitOK || errOut != "" || !strings.HasSuffix(out, "stopped (interrupted)\n") {
		t.Errorf("code=%d err=%q out=%s", code, errOut, out)
	}
}

func TestFollowJSONAndCSVAreUsage(t *testing.T) {
	setupFollow(t)
	for _, o := range []string{"json", "csv"} {
		r := newFollowReader(evs())
		code, out, errOut := runFollow(context.Background(), r, "--user", "a", "--follow", "-o", o)
		if code != exitError || len(r.queries) != 0 {
			t.Errorf("%s: code=%d polls=%d", o, code, len(r.queries))
		}
		if o == "json" && !strings.Contains(out, `"USAGE"`) || o == "csv" && !strings.Contains(errOut, "USAGE") {
			t.Errorf("%s: out=%s err=%s", o, out, errOut)
		}
	}
}

func TestFollowBadFlags(t *testing.T) {
	setupFollow(t)
	for _, args := range [][]string{
		{"--user", "a", "--follow", "--for", "3h"},
		{"--user", "a", "--follow", "--for", "0s"},
		{"--user", "a", "--follow", "--for", "nope"},
		{"--user", "a", "--follow", "--limit", "5"},
		{"--user", "a", "--for", "10m"},
	} {
		r := newFollowReader(evs())
		if code, out, errOut := runFollow(context.Background(), r, args...); code != exitError || !strings.Contains(out+errOut, "USAGE") || len(r.queries) != 0 {
			t.Errorf("%v: code=%d err=%s", args, code, errOut)
		}
	}
}

func TestFollowRateLimitBackoff(t *testing.T) {
	env, ctx := setupFollow(t)
	rl := failing(okta.ErrRateLimited)
	r := newFollowReader(evs(), rl, rl, rl, rl, rl, evs())
	code, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "10m")
	if code != exitOK || strings.Count(out, "RATE_LIMITED") != 5 {
		t.Fatalf("code=%d out=%s", code, out)
	}
	want := []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 2 * time.Minute, 2 * time.Minute, 2 * time.Minute, 15 * time.Second}
	for i, w := range want {
		if env.sleeps[i] != w {
			t.Fatalf("sleeps = %v, want prefix %v", env.sleeps, want)
		}
	}
}

func TestFollowPageBudgetWarnsAndContinues(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(failing(okta.ErrLogPageBudget), evs(fev("u", "2026-05-02T12:00:10Z")))
	code, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "1m")
	if code != exitOK || !strings.Contains(out, "LOG_PAGE_LIMIT") || !strings.Contains(out, "may be missed") || !strings.Contains(out, "2026-05-02T12:00:10Z") {
		t.Errorf("code=%d out=%s", code, out)
	}
}

func TestFollowTruncatedWarns(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
		return okta.SessionFailures{Events: []okta.SessionFailureEvent{fev("u", "2026-05-02T12:00:10Z")}, Truncated: true}, nil
	})
	_, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "15s")
	if !strings.Contains(out, "some may be missed") {
		t.Errorf("out=%s", out)
	}
}

func TestFollowAPIErrorStopsWithExit2(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs(), failing(okta.ErrAPI))
	code, out, errOut := runFollow(ctx, r, "--user", "a", "--follow")
	if code != exitError || !strings.Contains(out, "OKTA_API_ERROR") || !strings.Contains(errOut, "OKTA_API_ERROR") || len(r.queries) != 2 {
		t.Errorf("code=%d out=%s err=%s polls=%d", code, out, errOut, len(r.queries))
	}
}

func TestFollowHeartbeat(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs())
	_, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "5m")
	// polls at 0..285s: heartbeats at 120s and 240s.
	if n := strings.Count(out, "still watching: no new failures"); n != 2 {
		t.Errorf("heartbeats = %d:\n%s", n, out)
	}
}

func TestNonFollowPathUnchanged(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{{ID: "x", Published: "2026-05-02T10:00:00Z", EventType: "user.session.start", Outcome: "FAILURE"}}}}
	code, out, _ := runCLI(t, depsWith(validEnv, r), "logs", "failures", "--user", "a", "-o", "json")
	if code != exitOK || strings.Contains(out, `"x"`) || strings.Contains(out, `"id"`) || r.logQuery.Limit != 20 {
		t.Errorf("code=%d q=%+v out=%s", code, r.logQuery, out)
	}
}

func TestFollowRateLimitLeavesNoGap(t *testing.T) {
	_, ctx := setupFollow(t)
	rl := failing(okta.ErrRateLimited)
	mid := fev("during-backoff", "2026-05-02T12:00:40Z")
	r := newFollowReader(evs(), rl, rl, rl, rl, evs(mid), evs(mid))
	code, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "10m")
	if code != exitOK || strings.Count(out, "2026-05-02T12:00:40Z") != 1 || strings.Contains(out, "gap of") {
		t.Fatalf("code=%d out=%s", code, out)
	}
	prev, succ := r.queries[0], r.queries[5]
	if succ.Since.After(prev.Until.Add(-followOverlap)) {
		t.Errorf("success Since %v > previous Until-overlap %v", succ.Since, prev.Until.Add(-followOverlap))
	}
	if succ.Until.Sub(succ.Since) > maxFollowLookback {
		t.Errorf("window too wide: %v", succ.Until.Sub(succ.Since))
	}
}

func TestFollowSlowPollNextWindowStartsAtPreviousUntil(t *testing.T) {
	env, ctx := setupFollow(t)
	var r *followReader
	slow := func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
		env.cur = env.cur.Add(3 * time.Minute) // the call itself takes 3m
		return okta.SessionFailures{}, nil
	}
	r = newFollowReader(slow, evs())
	runFollow(ctx, r, "--user", "a", "--follow", "--for", "6m")
	prev, next := r.queries[0], r.queries[1]
	if !next.Since.Equal(prev.Until.Add(-followOverlap)) {
		t.Errorf("next Since %v, want %v", next.Since, prev.Until.Add(-followOverlap))
	}
}

func TestFollowGapBeyondCapWarns(t *testing.T) {
	env, ctx := setupFollow(t)
	slow := func(okta.SessionFailuresQuery) (okta.SessionFailures, error) {
		env.cur = env.cur.Add(20 * time.Minute)
		return okta.SessionFailures{}, nil
	}
	r := newFollowReader(slow, evs())
	_, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--for", "2h")
	if !strings.Contains(out, "! gap of 10m15s: some events may be missed") {
		t.Errorf("out=%s", out)
	}
	if w := r.queries[1]; w.Until.Sub(w.Since) != maxFollowLookback {
		t.Errorf("window = %v", w.Until.Sub(w.Since))
	}
}

func TestFollowHeaderWording(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs(), evs())
	_, out, _ := runFollow(ctx, r, "--user", "alice@example.com", "--follow", "--for", "30s")
	want := "Following FAILED sign-ins and sign-on policy denials for alice@example.com (successful sign-ins are not shown); polling every 15s for up to 30s (Ctrl+C to stop). New events can take up to a minute to appear."
	if !strings.Contains(out, want) {
		t.Errorf("header:\n%s", out)
	}
}

func sev(id, ts string) okta.SessionFailureEvent {
	return okta.SessionFailureEvent{ID: id, Published: ts, EventType: "user.session.start", Outcome: "SUCCESS"}
}

func TestFollowWithSuccess(t *testing.T) {
	_, ctx := setupFollow(t)
	f1, s1, f2 := fev("f1", "2026-05-02T11:59:00Z"), sev("s1", "2026-05-02T11:59:30Z"), fev("f2", "2026-05-02T12:00:10Z")
	r := newFollowReader(evs(s1, f1), evs(f2, s1, f1), evs(f2, s1, f1))
	code, out, errOut := runFollow(ctx, r, "--user", "alice@example.com", "--follow", "--with-success", "--for", "1m")
	if code != exitOK || errOut != "" {
		t.Fatalf("code=%d err=%q out=%s", code, errOut, out)
	}
	if !r.queries[0].IncludeSuccess || !r.queries[1].IncludeSuccess {
		t.Errorf("IncludeSuccess not set: %+v", r.queries[0])
	}
	if !strings.Contains(out, "Following sign-ins (successes and failures) and sign-on policy denials for alice@example.com;") {
		t.Errorf("header:\n%s", out)
	}
	for _, p := range []string{f1.Published, s1.Published, f2.Published} {
		if n := strings.Count(out, p); n != 1 {
			t.Errorf("%s printed %d times:\n%s", p, n, out)
		}
	}
	if !strings.Contains(out, "2026-05-02T11:59:30Z  user.session.start  SUCCESS  sign-in") || !strings.Contains(out, "FAILURE") {
		t.Errorf("marking:\n%s", out)
	}
	if strings.Index(out, f1.Published) > strings.Index(out, s1.Published) || strings.Index(out, s1.Published) > strings.Index(out, f2.Published) {
		t.Errorf("order:\n%s", out)
	}
}

func TestFollowWithSuccessHeartbeat(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs())
	_, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--with-success", "--for", "3m")
	if !strings.Contains(out, "… still watching: no new sign-ins") || strings.Contains(out, "no new failures") {
		t.Errorf("heartbeat:\n%s", out)
	}
}

func TestFollowWithoutSuccessUnchanged(t *testing.T) {
	_, ctx := setupFollow(t)
	r := newFollowReader(evs())
	runFollow(ctx, r, "--user", "a", "--follow", "--for", "15s")
	if r.queries[0].IncludeSuccess {
		t.Errorf("IncludeSuccess set by default")
	}
}

func TestWithSuccessUsageCombos(t *testing.T) {
	setupFollow(t)
	for _, args := range [][]string{
		{"--user", "a", "--with-success"},
		{"--user", "a", "--with-success", "-o", "json"},
		{"--user", "a", "--follow", "--with-success", "--outcome", "failure"},
		{"--user", "a", "--follow", "--with-success", "--outcome", "deny"},
		{"--app", "0oa1abcd2EFGH3ij4k5L", "--follow", "--with-success"},
		{"--user", "a", "--app", "0oa1abcd2EFGH3ij4k5L", "--follow", "--with-success"},
	} {
		r := newFollowReader(evs())
		if code, out, errOut := runFollow(context.Background(), r, args...); code != exitError || !strings.Contains(out+errOut, "USAGE") || len(r.queries) != 0 {
			t.Errorf("%v: code=%d out=%s err=%s", args, code, out, errOut)
		}
	}
}

func TestFollowWithSuccessAndDetails(t *testing.T) {
	_, ctx := setupFollow(t)
	s := sev("s1", "2026-05-02T11:59:30Z")
	s.Details = &okta.EventDetails{Client: &okta.ClientDetails{IP: "203.0.113.9", City: "Paris"}}
	r := newFollowReader(evs(s))
	code, out, _ := runFollow(ctx, r, "--user", "a", "--follow", "--with-success", "--details", "--for", "15s")
	if code != exitOK || !r.queries[0].Details || !r.queries[0].IncludeSuccess ||
		!strings.Contains(out, "SUCCESS  sign-in") || !strings.Contains(out, "ip=203.0.113.9") {
		t.Errorf("code=%d q=%+v out=%s", code, r.queries[0], out)
	}
}
