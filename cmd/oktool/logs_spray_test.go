package main

import (
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

func sprayWorld() *fakeReader {
	return &fakeReader{spray: okta.SprayResult{
		ScannedEvents: 321, UnknownIPFailures: 4, More: true,
		IPs: []okta.SprayIP{
			{IP: "203.0.113.9", Users: 12, Failures: 40, FirstSeen: "2026-05-02T09:00:00Z", LastSeen: "2026-05-02T10:00:00Z",
				TopReasons: []okta.SprayReason{{Reason: "INVALID_CREDENTIALS", Count: 30}, {Reason: "LOCKED_OUT", Count: 10}}, City: "Leeds", Country: "United Kingdom"},
			{IP: "198.51.100.1", Users: 6, Failures: 6, FirstSeen: "2026-05-02T09:30:00Z", LastSeen: "2026-05-02T09:40:00Z"},
		},
	}}
}

func TestLogsSprayJSONEnvelopeAndDefaults(t *testing.T) {
	withFixedClock(t)
	r := sprayWorld()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "spray", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	q := r.sprayQuery
	if q == nil || q.MinUsers != 5 || q.Top != 20 || q.Details || q.Until.Sub(q.Since) != 24*time.Hour || r.logQuery != nil {
		t.Fatalf("query = %+v", q)
	}
	env := decodeEnvelope(t, stdout)
	res, _ := env.Result.(map[string]any)
	if !env.OK || env.Command != "logs spray" || len(res) != 8 || res["scanned_events"] != float64(321) || res["truncated"] != false ||
		res["min_users"] != float64(5) || res["more"] != true || res["unknown_ip_failures"] != float64(4) {
		t.Fatalf("result = %v", res)
	}
	ips, _ := res["ips"].([]any)
	first, _ := ips[0].(map[string]any)
	if len(ips) != 2 || first["ip"] != "203.0.113.9" || first["users"] != float64(12) || first["failures"] != float64(40) {
		t.Errorf("ips = %v", ips)
	}
}

func TestLogsSprayFlagsPassThroughAndEmpty(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "spray", "--since", "7d", "--min-users", "2", "--top", "100", "--details", "-o", "json")
	q := r.sprayQuery
	if code != exitOK || q == nil || q.MinUsers != 2 || q.Top != 100 || !q.Details || q.Until.Sub(q.Since) != 7*24*time.Hour {
		t.Fatalf("%d query=%+v", code, q)
	}
	if !strings.Contains(stdout, `"ips": []`) {
		t.Errorf("ips must be an empty list: %s", stdout)
	}
	code, stdout, _ = runCLI(t, depsWith(validEnv, &fakeReader{spray: okta.SprayResult{ScannedEvents: 7}}), "logs", "spray", "--min-users", "8")
	if code != exitOK || !strings.Contains(stdout, "No IP with ≥ 8 distinct failing usernames.") || !strings.Contains(stdout, "7 events scanned") {
		t.Errorf("%d %s", code, stdout)
	}
}

func sprayText(t *testing.T, r *fakeReader, args ...string) string {
	t.Helper()
	withFixedClock(t)
	code, out, errOut := runCLI(t, depsWith(validEnv, r), append([]string{"logs", "spray"}, args...)...)
	if code != exitOK || errOut != "" {
		t.Fatalf("code=%d err=%q", code, errOut)
	}
	return out
}

func sprayIP(ip string, users, failures int, first, last string, reasons ...okta.SprayReason) okta.SprayIP {
	return okta.SprayIP{IP: ip, Users: users, Failures: failures, FirstSeen: first, LastSeen: last, TopReasons: reasons}
}

func TestLogsSprayTextGolden(t *testing.T) {
	ic := okta.SprayReason{Reason: "INVALID_CREDENTIALS", Count: 6}
	cases := []struct {
		name string
		res  okta.SprayResult
		args []string
		want string
	}{
		{"normal", okta.SprayResult{ScannedEvents: 7, IPs: []okta.SprayIP{
			sprayIP("45.150.144.231", 2, 6, "2026-12-08T12:39:10Z", "2026-12-08T12:44:50Z", ic, okta.SprayReason{Reason: "LOCKED_OUT", Count: 2}),
			sprayIP("2001:db8::1", 5, 1, "2026-12-08T12:39:10Z", "2026-12-08T12:39:10Z")}},
			nil, `Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)
Failed sign-ins by IP · last 24 hours · 7 events scanned · times UTC

  45.150.144.231  2 users  6 failures  Dec 8 12:39 → 12:44 (5 min)  INVALID_CREDENTIALS ×6, LOCKED_OUT ×2
  2001:db8::1     5 users  1 failure   Dec 8 12:39                  -

2 IPs with ≥ 5 distinct usernames.
`},
		{"cross day, hours, days", okta.SprayResult{ScannedEvents: 1, IPs: []okta.SprayIP{
			sprayIP("198.51.100.1", 5, 3, "2026-12-08T23:50:00Z", "2026-12-09T00:10:59Z", ic),
			sprayIP("198.51.100.2", 5, 3, "2026-12-08T09:00:00Z", "2026-12-08T12:10:00Z", ic),
			sprayIP("198.51.100.3", 5, 3, "2026-12-05T09:00:00Z", "2026-12-07T13:00:00Z", ic),
			sprayIP("198.51.100.4", 5, 3, "2026-12-08T09:00:10Z", "2026-12-08T09:00:20Z", ic)}},
			[]string{"--since", "90m"}, `Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)
Failed sign-ins by IP · last 90 minutes · 1 event scanned · times UTC

  198.51.100.1  5 users  3 failures  Dec 8 23:50 → Dec 9 00:10 (20 min)   INVALID_CREDENTIALS ×6
  198.51.100.2  5 users  3 failures  Dec 8 09:00 → 12:10 (3 h 10 min)     INVALID_CREDENTIALS ×6
  198.51.100.3  5 users  3 failures  Dec 5 09:00 → Dec 7 13:00 (2 d 4 h)  INVALID_CREDENTIALS ×6
  198.51.100.4  5 users  3 failures  Dec 8 09:00 (<1 min)                 INVALID_CREDENTIALS ×6

4 IPs with ≥ 5 distinct usernames.
`},
		{"truncated unknown more", okta.SprayResult{ScannedEvents: 10000, Truncated: true, UnknownIPFailures: 4, More: true, IPs: []okta.SprayIP{
			sprayIP("203.0.113.9", 12, 40, "2026-12-08T09:00:00Z", "2026-12-08T10:00:00Z")}},
			[]string{"--since", "7d"}, `Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)
Failed sign-ins by IP · last 7 days · 10000 events scanned · times UTC
4 failures without a client IP (not counted)
Scan limit reached: counts are lower bounds; narrow --since.

  203.0.113.9  12 users  40 failures  Dec 8 09:00 → 10:00 (1 h)  -

1 IP with ≥ 5 distinct usernames.
Showing top 1 of more; raise --top.
`},
		{"empty", okta.SprayResult{ScannedEvents: 0}, []string{"--min-users", "3"}, `Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)
Failed sign-ins by IP · last 24 hours · 0 events scanned · times UTC

No IP with ≥ 3 distinct failing usernames.
`},
		{"details", okta.SprayResult{ScannedEvents: 2, IPs: []okta.SprayIP{{IP: "203.0.113.9", Users: 5, Failures: 5, FirstSeen: "2026-12-08T09:00:00Z", LastSeen: "2026-12-08T09:01:00Z",
			TopReasons: []okta.SprayReason{ic}, City: "Leeds", Country: "GB"}}},
			[]string{"--details"}, `Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)
Failed sign-ins by IP · last 24 hours · 2 events scanned · times UTC

  203.0.113.9  5 users  5 failures  Dec 8 09:00 → 09:01 (1 min)  INVALID_CREDENTIALS ×6 · Leeds, GB

1 IP with ≥ 5 distinct usernames.
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sprayText(t, &fakeReader{spray: c.res}, c.args...); got != c.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, c.want)
			}
		})
	}
}

func TestLogsSprayTextYearBoundaryAndNoGeoWithoutDetails(t *testing.T) {
	r := &fakeReader{spray: okta.SprayResult{IPs: []okta.SprayIP{{IP: "203.0.113.9", Users: 5, Failures: 2,
		FirstSeen: "2026-12-31T23:50:00Z", LastSeen: "2027-01-01T00:10:00Z", City: "Leeds", Country: "GB"}}}}
	old := logsNow
	logsNow = func() time.Time { return time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC) }
	defer func() { logsNow = old }()
	_, out, _ := runCLI(t, depsWith(validEnv, r), "logs", "spray", "--since", "7d")
	if !strings.Contains(out, "Dec 31 2026 23:50 → Jan 1 2027 00:10 (20 min)") || strings.Contains(out, "Leeds") {
		t.Errorf("%s", out)
	}
}

func TestLogsSprayStyledAndPlain(t *testing.T) {
	withFixedClock(t)
	_, out, _ := runCLI(t, styledDeps(sprayWorld(), nil), "logs", "spray")
	if !strings.Contains(out, "\x1b[1m203.0.113.9\x1b[0m") || !strings.Contains(out, "\x1b[31m12 users\x1b[0m") || !strings.Contains(out, "\x1b[2m") {
		t.Errorf("styled:\n%q", out)
	}
	_, plain, _ := runCLI(t, styledDeps(sprayWorld(), nil), "--plain", "logs", "spray")
	if strings.Contains(plain, "\x1b") || sgrRE.ReplaceAllString(out, "") != strings.TrimPrefix(plain, "") {
		t.Errorf("plain differs from styled minus SGR: %q", plain)
	}
}

func TestLogsSprayStyledOutputHasNoRawESCFromData(t *testing.T) {
	withFixedClock(t)
	r := &fakeReader{spray: okta.SprayResult{IPs: []okta.SprayIP{{IP: "203.0.113.9", Users: 5, Failures: 5,
		FirstSeen: "x", LastSeen: "y", TopReasons: []okta.SprayReason{{Reason: "\x1b[31mEVIL\x1b[0m\u202e", Count: 1}}, City: "\x1b[2J"}}}}
	_, out, _ := runCLI(t, styledDeps(r, nil), "logs", "spray", "--details")
	plain := sgrRE.ReplaceAllString(out, "")
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\u202e") || !strings.Contains(plain, `\x1b[31mEVIL`) {
		t.Errorf("unsafe output: %q", out)
	}
}

func TestLogsSprayUsageErrors(t *testing.T) {
	withFixedClock(t)
	for name, args := range map[string][]string{
		"min-users 1":    {"--min-users", "1"},
		"min-users 1001": {"--min-users", "1001"},
		"top 0":          {"--top", "0"},
		"top 101":        {"--top", "101"},
		"since 8d":       {"--since", "8d"},
		"since zero":     {"--since", "0h"},
		"since junk":     {"--since", "secret-junk"},
		"bad flag value": {"--top", "secret-junk"},
		"positional":     {"secret-arg"},
	} {
		t.Run(name, func(t *testing.T) {
			r := sprayWorld()
			code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"logs", "spray", "-o", "json"}, args...)...)
			env := decodeEnvelope(t, stdout)
			if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.sprayQuery != nil || strings.Contains(stdout, "secret") {
				t.Errorf("%d %s", code, stdout)
			}
		})
	}
}

func TestLogsSprayErrorsMapToCodes(t *testing.T) {
	withFixedClock(t)
	for err, want := range map[error]string{okta.ErrLogPageBudget: codeLogPageLimit, okta.ErrForbidden: codeForbidden} {
		code, stdout, _ := runCLI(t, depsWith(validEnv, &fakeReader{sprayErr: err}), "logs", "spray", "-o", "json")
		if code != exitError || errCode(t, stdout) != want {
			t.Errorf("%v: %d %s", err, code, stdout)
		}
	}
}

func TestLogsSprayNeverOutputsUsernames(t *testing.T) {
	// The result type has no field for names: check the JSON shape of a row.
	withFixedClock(t)
	_, stdout, _ := runCLI(t, depsWith(validEnv, sprayWorld()), "logs", "spray", "-o", "json")
	for _, k := range []string{"user\"", "login", "alternate", "username", "actor"} {
		if strings.Contains(stdout, k) {
			t.Errorf("unexpected key %q: %s", k, stdout)
		}
	}
}

func TestLogsSprayHelpMentionsProxiesAndIPChain(t *testing.T) {
	_, out, _ := runCLI(t, depsWith(validEnv, &fakeReader{}), "logs", "spray", "--help")
	for _, want := range []string{"ipChain", "NAT", "not proof"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}
