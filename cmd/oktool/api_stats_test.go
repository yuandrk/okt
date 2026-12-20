package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

// statsFake is a fake reader that also reports synthetic transport stats.
type statsFake struct {
	*fakeReader
	st okta.HTTPStats
}

func (s statsFake) HTTPStats() okta.HTTPStats { return s.st }

func synthStats() okta.HTTPStats {
	return okta.HTTPStats{Attempts: 3, RateLimited: 1, TransportFailures: 0, Last: &okta.AttemptObservation{
		HasResponse: true, Status: 200,
		Limit:     okta.HeaderValue{State: okta.HeaderValid, Value: 0}, // real zero
		Remaining: okta.HeaderValue{State: okta.HeaderMalformed},       // unknown
		Reset:     okta.HeaderValue{State: okta.HeaderValid, Value: 1700000000},
	}}
}

type statsLine struct {
	APIStats map[string]json.RawMessage `json:"api_stats"`
}

// oneStatsLine requires stderr to contain exactly one JSON object line with api_stats.
func oneStatsLine(t *testing.T, stderr string) map[string]json.RawMessage {
	t.Helper()
	var found map[string]json.RawMessage
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(stderr), "\n") {
		if strings.HasPrefix(l, "{") && strings.Contains(l, `"api_stats"`) {
			var s statsLine
			if err := json.Unmarshal([]byte(l), &s); err != nil {
				t.Fatalf("bad stats line %q: %v", l, err)
			}
			found = s.APIStats
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly one api_stats line, got %d in %q", n, stderr)
	}
	return found
}

func checkSynth(t *testing.T, m map[string]json.RawMessage) {
	t.Helper()
	if string(m["attempts"]) != "3" || string(m["rate_limited"]) != "1" || string(m["transport_failures"]) != "0" {
		t.Errorf("counters: %v", m)
	}
	var last map[string]json.RawMessage
	if err := json.Unmarshal(m["last"], &last); err != nil {
		t.Fatal(err)
	}
	if string(last["status"]) != "200" || string(last["limit"]) != "0" || string(last["remaining"]) != "null" || string(last["reset"]) != "1700000000" {
		t.Errorf("last: %v", last)
	}
}

func TestAPIStatsOffByDefault(t *testing.T) {
	r := statsFake{aliceReader(), synthStats()}
	_, _, stderr := runCLI(t, depsWith(validEnv, r), "user", "get", "alice@example.com", "-o", "json")
	if strings.Contains(stderr, "api_stats") {
		t.Errorf("stats without flag: %q", stderr)
	}
}

func TestAPIStatsFormatsKeepStdout(t *testing.T) {
	for _, args := range [][]string{
		{"user", "get", "alice@example.com"},
		{"user", "get", "alice@example.com", "-o", "json"},
		{"user", "alice@example.com", "-o", "json"}, // shortcut
		{"--api-stats", "user", "alice@example.com"},
	} {
		base := statsFake{aliceReader(), synthStats()}
		c0, o0, e0 := runCLI(t, depsWith(validEnv, base), withoutFlag(args)...)
		c1, o1, e1 := runCLI(t, depsWith(validEnv, statsFake{aliceReader(), synthStats()}), append([]string{"--api-stats"}, withoutFlag(args)...)...)
		if c0 != c1 || o0 != o1 {
			t.Errorf("%v: code/stdout changed: %d/%d\n%q\n%q", args, c0, c1, o0, o1)
		}
		if strings.Contains(e0, "api_stats") {
			t.Errorf("%v: stats without flag", args)
		}
		checkSynth(t, oneStatsLine(t, e1))
	}
}

func withoutFlag(args []string) []string {
	var out []string
	for _, a := range args {
		if a != "--api-stats" {
			out = append(out, a)
		}
	}
	return out
}

func TestAPIStatsFlagPositionAndShortcut(t *testing.T) {
	for _, args := range [][]string{
		{"user", "alice@example.com", "--api-stats"},
		{"user", "--api-stats", "alice@example.com"},
		{"user", "get", "alice@example.com", "--api-stats"},
	} {
		code, out, stderr := runCLI(t, depsWith(validEnv, statsFake{aliceReader(), synthStats()}), args...)
		if code != exitOK || !strings.Contains(out, "alice@example.com") {
			t.Errorf("%v: %d %q", args, code, out)
		}
		checkSynth(t, oneStatsLine(t, stderr))
	}
}

func TestAPIStatsCSVMergesIntoExistingMetadata(t *testing.T) {
	_, plainOut, plainMeta := runCLI(t, depsWith(validEnv, usersWorld()), "users", "--status", "LOCKED_OUT", "-o", "csv")
	r := statsFake{usersWorld(), synthStats()}
	code, out, meta := runCLI(t, depsWith(validEnv, r), "users", "--status", "LOCKED_OUT", "-o", "csv", "--api-stats")
	if code != exitOK || out != plainOut {
		t.Fatalf("csv stdout changed: %d %q vs %q", code, out, plainOut)
	}
	if lines := strings.Split(strings.TrimSpace(meta), "\n"); len(lines) != 1 {
		t.Fatalf("want one metadata object, got %q", meta)
	}
	var old, merged map[string]json.RawMessage
	if err := json.Unmarshal([]byte(plainMeta), &old); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(meta), &merged); err != nil {
		t.Fatal(err)
	}
	for k, v := range old {
		if string(merged[k]) != string(v) {
			t.Errorf("metadata %q changed: %s vs %s", k, merged[k], v)
		}
	}
	if string(merged["next_cursor"]) == "" || string(merged["next_cursor"]) == `""` {
		t.Errorf("cursor lost: %s", meta)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(merged["api_stats"], &m); err != nil {
		t.Fatal(err)
	}
	checkSynth(t, m)
	if len(merged) != len(old)+1 {
		t.Errorf("only api_stats may be added: %v", merged)
	}
}

func TestAPIStatsAppCSVCommandsMerge(t *testing.T) {
	// Every CSV writer goes through writeCSVPage; check the app/group ones too.
	for _, tc := range []struct {
		r    *fakeReader
		args []string
	}{
		{appMembersReader(), []string{"app", "members", slackID, "-o", "csv"}},
		{unusedReader(), []string{"app", "unused", slackID, "-o", "csv"}},
		{groupReader(), []string{"group", "members", adminsID, "-o", "csv"}},
		{appsWorld(), []string{"apps", "-o", "csv"}},
		{userAccessWorld(), []string{"user", "access", "alice@example.com", "-o", "csv"}},
		{searchWorld(), []string{"user", "search", "alice", "-o", "csv"}},
	} {
		code, _, meta := runCLI(t, depsWith(validEnv, statsFake{tc.r, synthStats()}), append(tc.args, "--api-stats")...)
		if code != exitOK || strings.Count(strings.TrimSpace(meta), "\n") != 0 {
			t.Fatalf("%v: %d %q", tc.args, code, meta)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(meta), &m); err != nil || m["api_stats"] == nil {
			t.Errorf("%v: %v %q", tc.args, err, meta)
		}
	}
}

func TestAPIStatsSDKCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"doctor", []string{"doctor", "-o", "json"}, 5},
		{"whoami", []string{"whoami", "-o", "json"}, 1},
		{"follow", []string{"logs", "failures", "--user", "alice@example.com", "--follow", "--for", "1m"}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCostServer(t)
			if tc.name == "follow" {
				setupFollow(t)
				c.emptyLogs = true
			}
			code, _, stderr := runCLI(t, costRoot(c, func(*okta.SDKReader) {}), append(tc.args, "--api-stats")...)
			total, _ := c.snapshot()
			m := oneStatsLine(t, stderr)
			if code != exitOK || total != tc.want || string(m["attempts"]) != fmt.Sprint(total) {
				t.Fatalf("exit=%d server=%d want=%d stderr=%s", code, total, tc.want, stderr)
			}
		})
	}
}

func TestAPIStatsBearer(t *testing.T) {
	w := newWorld(t)
	prev := logsNow
	logsNow = func() time.Time { return w.now }
	t.Cleanup(func() { logsNow = prev })
	if code, _, _ := runCLI(t, w.deps(nil), w.initArgs()...); code != exitOK {
		t.Fatalf("synthetic init: %d", code)
	}
	code, _, stderr := runCLI(t, w.deps(nil), append(logsArgs(), "--api-stats")...)
	assertNoLeak(t, stderr)
	m := oneStatsLine(t, stderr)
	if code != exitOK || len(w.logAuth) != 1 || string(m["attempts"]) != "1" {
		t.Fatalf("exit=%d requests=%d stderr=%s", code, len(w.logAuth), stderr)
	}
}

func TestAPIStatsSnapshotKeepsStdout(t *testing.T) {
	_, want, _ := runCLI(t, depsWith(validEnv, groupReader()), "group", "members", adminsID, "--snapshot")
	code, out, stderr := runCLI(t, depsWith(validEnv, statsFake{groupReader(), synthStats()}), "group", "members", adminsID, "--snapshot", "--api-stats")
	if code != exitOK || out != want {
		t.Fatalf("snapshot stdout changed: %d %q", code, out)
	}
	checkSynth(t, oneStatsLine(t, stderr))
}

func TestAPIStatsErrorAndFindingAndLocal(t *testing.T) {
	// Tool error: JSON envelope stays on stdout, stats on stderr.
	r := statsFake{&fakeReader{err: fmt.Errorf("get user: %w", okta.ErrUnauthorized)}, okta.HTTPStats{Attempts: 1}}
	code, out, stderr := runCLI(t, depsWith(validEnv, r), "user", "get", "x", "-o", "json", "--api-stats")
	if code != exitError || errCode(t, out) != codeUnauthorized || strings.Contains(out, "api_stats") {
		t.Errorf("error: %d %s", code, out)
	}
	m := oneStatsLine(t, stderr)
	if string(m["attempts"]) != "1" || string(m["last"]) != "null" || string(m["rate_limited"]) != "0" {
		t.Errorf("error stats: %v", m)
	}
	// Usage error after the flag parsed: zero stats, no reader.
	code, _, stderr = runCLI(t, depsWith(validEnv, nil), "nope", "--api-stats")
	if code != exitError {
		t.Errorf("usage: %d", code)
	}
	if m := oneStatsLine(t, stderr); string(m["attempts"]) != "0" || string(m["last"]) != "null" {
		t.Errorf("usage stats: %v", m)
	}
	// Local command, no reader built.
	code, _, stderr = runCLI(t, depsWith(validEnv, nil), "config", "--api-stats")
	if code != exitOK {
		t.Errorf("config: %d", code)
	}
	if m := oneStatsLine(t, stderr); string(m["attempts"]) != "0" {
		t.Errorf("config stats: %v", m)
	}
	// Missing config in text mode: diagnostics and stats are separate lines.
	code, _, stderr = runCLI(t, depsWith(emptyEnv, nil), "config", "--api-stats")
	if code != exitError || !strings.Contains(stderr, "Error [") {
		t.Errorf("missing config: %d %q", code, stderr)
	}
	oneStatsLine(t, stderr)
}

func TestAPIStatsFindingKeepsExitCode(t *testing.T) {
	r := statsFake{aliceReader(), synthStats()}
	for _, args := range [][]string{{"why", "alice@example.com", "Slack", "-o", "json"}} {
		c0, o0, _ := runCLI(t, depsWith(validEnv, aliceReader()), args...)
		c1, o1, e1 := runCLI(t, depsWith(validEnv, r), append(args, "--api-stats")...)
		if c0 != c1 || o0 != o1 {
			t.Errorf("%v: %d/%d", args, c0, c1)
		}
		oneStatsLine(t, e1)
	}
}

func TestAPIStatsTotalsAcrossReaders(t *testing.T) {
	// whoami builds one reader; doctor/follow build one. Totals add up across
	// every reader built in a single invocation.
	c := &apiStatsCollector{}
	c.track(statsFake{aliceReader(), okta.HTTPStats{Attempts: 2, RateLimited: 1}})
	c.track(statsFake{aliceReader(), okta.HTTPStats{Attempts: 4, TransportFailures: 2, Last: &okta.AttemptObservation{}}})
	c.track(aliceReader()) // no HTTPStats: contributes nothing
	d := c.doc()
	if d.Attempts != 6 || d.RateLimited != 1 || d.TransportFailures != 2 || d.Last == nil || d.Last.Status != nil || d.Last.Limit != nil {
		t.Errorf("%+v", d)
	}
}

func TestAPIStatsPrivacy(t *testing.T) {
	r := statsFake{aliceReader(), synthStats()}
	_, _, stderr := runCLI(t, depsWith(validEnv, r), "user", "get", "alice@example.com", "--api-stats")
	for _, bad := range []string{fakeToken, "oktapreview", "alice", "00u1", "https://"} {
		if strings.Contains(stderr, bad) {
			t.Errorf("stats leaked %q: %s", bad, stderr)
		}
	}
}

func TestAPIStatsHelpAndDescribeListFlag(t *testing.T) {
	_, help, _ := runCLI(t, depsWith(emptyEnv, nil), "--help")
	if !strings.Contains(help, "--api-stats") {
		t.Error("help lacks --api-stats")
	}
	_, desc, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if !strings.Contains(desc, `"api-stats"`) {
		t.Error("describe lacks api-stats")
	}
}
