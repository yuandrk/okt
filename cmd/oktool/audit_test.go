package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

func auditWorld() *fakeReader {
	r := staleWorld()
	r.evidence = map[string]bool{"00u1": true, "00u2": true, "00u5": true}
	return r
}

func runAudit(t *testing.T, r *fakeReader, args ...string) (int, string, string) {
	t.Helper()
	logsNow = func() time.Time { return staleNow }
	t.Cleanup(func() { logsNow = time.Now })
	return runCLI(t, depsWith(validEnv, r), append([]string{"audit"}, args...)...)
}

func decodeAudit(t *testing.T, out string) auditResult {
	t.Helper()
	var env struct{ Result auditResult }
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return env.Result
}

func recIDs[T any](rows []T, id func(T) string) string {
	var ids []string
	for _, r := range rows {
		ids = append(ids, id(r))
	}
	return strings.Join(ids, ",")
}

func TestAuditOverlapUnknownSkippedAndContract(t *testing.T) {
	r := auditWorld()
	code, out, _ := runAudit(t, r, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	res := decodeAudit(t, out)
	if len(r.usersCalls) != 1 || r.usersCalls[0] != "ACTIVE//10" {
		t.Fatalf("calls %v", r.usersCalls)
	}
	// Sequential, ACTIVE rows only (SUSPENDED 00u6 skipped), unknown login still checked.
	if strings.Join(r.evidenceCalls, ",") != "00u1,00u2,00u3,00u4,00u5,00u7" {
		t.Fatalf("evidence calls %v", r.evidenceCalls)
	}
	stale := recIDs(res.StaleUsers, func(u usersStaleRecord) string { return u.ID })
	nof := recIDs(res.NoActiveFactor, func(u usersNoMFARecord) string { return u.ID })
	if stale != "00u1,00u3,00u7" || nof != "00u3,00u4,00u7" {
		t.Fatalf("stale %s nof %s", stale, nof)
	}
	if res.Days != 90 || res.Cutoff != staleCutoff || res.Scanned != 7 || res.UnknownLastLogin != 2 || res.SkippedStatus != 1 ||
		!res.Truncated || res.NextCursor == "" || res.Caveat != auditCaveat {
		t.Fatalf("%+v", res)
	}
	if res.StaleUsers[0] != (usersStaleRecord{ID: "00u1", Login: "old@example.com", Status: "ACTIVE", LastLogin: "2026-01-01T00:00:00.000Z"}) {
		t.Fatalf("%+v", res.StaleUsers[0])
	}
	var raw map[string]json.RawMessage
	var env struct{ Result json.RawMessage }
	_ = json.Unmarshal([]byte(out), &env)
	_ = json.Unmarshal(env.Result, &raw)
	for _, k := range []string{"days", "cutoff", "scanned", "skipped_status", "unknown_last_login", "stale_users", "no_active_factor_reported", "truncated", "next_cursor", "caveat"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing key %s", k)
		}
	}
	if len(raw) != 10 {
		t.Errorf("unexpected keys: %v", raw)
	}
	for key, fields := range map[string][]string{
		"stale_users":               {"id", "login", "status", "last_login"},
		"no_active_factor_reported": {"id", "login", "status"},
	} {
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(raw[key], &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if len(row) != len(fields) {
				t.Errorf("unexpected %s fields: %v", key, row)
			}
			for _, field := range fields {
				if _, ok := row[field]; !ok {
					t.Errorf("%s missing %s", key, field)
				}
			}
		}
	}
	for _, want := range []string{"NOT proof of missing MFA", "client context", "enrollment policy", "not the whole tenant", "not an MFA or compliance verdict", "not \\\"never logged in\\\""} {
		if !strings.Contains(out, want) {
			t.Errorf("caveat lacks %q", want)
		}
	}
}

func TestAuditEmptyArraysNeverNull(t *testing.T) {
	r := &fakeReader{usersPages: map[string]okta.UsersStatusPage{"ACTIVE/": {NextAfter: "n", Users: []okta.StatusUser{{ID: "00u1", Login: "a@example.com", Status: "ACTIVE", LastLogin: "2026-12-17T00:00:00Z"}}}}, evidence: map[string]bool{"00u1": true}}
	code, out, _ := runAudit(t, r, "-o", "json")
	res := decodeAudit(t, out)
	c := compact(out)
	if code != exitOK || !strings.Contains(c, `"stale_users":[]`) || !strings.Contains(c, `"no_active_factor_reported":[]`) || !res.Truncated || res.NextCursor == "" || res.Scanned != 1 {
		t.Fatalf("%d %s", code, out)
	}
	code, out, _ = runAudit(t, &fakeReader{}, "-o", "json")
	c = compact(out)
	if code != exitOK || !strings.Contains(c, `"stale_users":[]`) || !strings.Contains(c, `"no_active_factor_reported":[]`) || strings.Contains(c, "next_cursor") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestAuditValidationAndBoundaries(t *testing.T) {
	for _, args := range [][]string{{"--days", "0"}, {"--days", "3651"}, {"--days", "x"}, {"--limit", "0"}, {"--limit", "21"}, {"extra"}} {
		r := auditWorld()
		code, out, _ := runAudit(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != 0 || len(r.evidenceCalls) != 0 {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	for _, tc := range []struct{ days, cutoff string }{{"1", "2026-12-17T12:00:00Z"}, {"3650", "2016-12-20T12:00:00Z"}} {
		code, out, _ := runAudit(t, auditWorld(), "--days", tc.days, "-o", "json")
		if code != exitOK || decodeAudit(t, out).Cutoff != tc.cutoff {
			t.Errorf("days %s: %d %s", tc.days, code, out)
		}
	}
	r := auditWorld()
	if code, _, _ := runAudit(t, r, "--limit", "20", "-o", "json"); code != exitOK || r.usersCalls[0] != "ACTIVE//20" {
		t.Errorf("limit 20: %v", r.usersCalls)
	}
	r = auditWorld()
	if code, _, _ := runAudit(t, r, "--limit", "1", "-o", "json"); code != exitOK || r.usersCalls[0] != "ACTIVE//1" {
		t.Errorf("limit 1: %v", r.usersCalls)
	}
}

func TestAuditCSVRejectedAndTextAndReadOnly(t *testing.T) {
	r := auditWorld()
	code, out, stderr := runAudit(t, r, "-o", "csv")
	if code != exitError || out != "" || !strings.Contains(stderr, "[USAGE]") || len(r.usersCalls) != 0 {
		t.Fatalf("csv: %d stdout=%q stderr=%q calls=%v", code, out, stderr, r.usersCalls)
	}
	code, out, _ = runAudit(t, auditWorld())
	for _, want := range []string{"this page only", "STALE LAST LOGIN (3)", "NO ACTIVE FACTOR REPORTED (3)", "LOGIN ID STATUS LAST LOGIN", "old@example.com", "=evil@example.com", "SCANNED 7", "UNKNOWN LAST LOGIN 2", "SKIPPED (NOT ACTIVE) 1", "(90 days, UTC)", "NOT proof of missing MFA", "not the whole tenant", "TRUNCATED", "resume with --after (next_cursor: uad1.", "not \"never logged in\""} {
		if code != exitOK || !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("text lacks %q (code %d): %s", want, code, out)
		}
	}
	_, help, _ := runCLI(t, depsWith(emptyEnv, nil), "audit", "--help")
	for _, want := range []string{"not the whole tenant", "not \"never logged in\"", "client context", "NOT proof of missing MFA", "--limit 1..20"} {
		if !strings.Contains(strings.Join(strings.Fields(help), " "), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}

func TestAuditPaginationFrozenCutoffAndFlags(t *testing.T) {
	r := auditWorld()
	_, out, _ := runAudit(t, r, "--days", "30", "--limit", "7", "-o", "json")
	first := decodeAudit(t, out)
	if !strings.HasPrefix(first.NextCursor, "uad1.") {
		t.Fatalf("cursor %q", first.NextCursor)
	}
	logsNow = func() time.Time { return staleNow.Add(48 * time.Hour) }
	code, out, _ := runCLI(t, depsWith(validEnv, r), "audit", "--after", first.NextCursor, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	second := decodeAudit(t, out)
	if r.usersCalls[1] != "ACTIVE/p2/7" || second.Days != 30 || second.Cutoff != first.Cutoff || second.Truncated || second.NextCursor != "" ||
		second.Scanned != 1 || len(second.StaleUsers) != 0 || len(second.NoActiveFactor) != 1 || second.NoActiveFactor[0].ID != "00u8" {
		t.Fatalf("calls %v %+v", r.usersCalls, second)
	}
	if code, _, _ = runCLI(t, depsWith(validEnv, r), "audit", "--after", first.NextCursor, "--days", "30", "--limit", "7", "-o", "json"); code != exitOK {
		t.Fatalf("matching flags: %d", code)
	}
}

func TestAuditCursorRejected(t *testing.T) {
	r := auditWorld()
	_, out, _ := runAudit(t, r, "-o", "json")
	good := decodeAudit(t, out).NextCursor
	parts := strings.Split(good, ".")
	enc := func(prefix, days, cutoff, limit, after string) string {
		return prefix + "." + days + "." + cutoff + "." + limit + "." + after
	}
	// Cross-command cursors, built from real ones of the other commands.
	sr := staleWorld()
	_, sout, _ := runStale(t, sr, "--limit", "10", "-o", "json")
	staleCur := decodeStale(t, sout).NextCursor
	nr := noMFAWorld()
	_, nout, _ := runNoMFA(t, nr, "-o", "json")
	noMFACur := decodeNoMFA(t, nout).NextCursor
	n, ne := len(r.usersCalls), len(r.evidenceCalls)
	for name, args := range map[string][]string{
		"days mismatch":  {"--after", good, "--days", "91"},
		"limit mismatch": {"--after", good, "--limit", "5"},
		"junk":           {"--after", "junk"},
		"empty":          {"--after", ""},
		"wrong version":  {"--after", "uad2." + strings.TrimPrefix(good, "uad1.")},
		"users stale":    {"--after", staleCur},
		"stale prefix":   {"--after", "ust1." + strings.TrimPrefix(good, "uad1.")},
		"users no-mfa":   {"--after", noMFACur},
		"future cutoff":  {"--after", enc("uad1", "90", "1900000000", "10", parts[4])},
		"cutoff vs days": {"--after", enc("uad1", "3650", parts[2], "10", parts[4])},
		"zero days":      {"--after", enc("uad1", "0", parts[2], "10", parts[4])},
		"days too big":   {"--after", enc("uad1", "3651", "1", "10", parts[4])},
		"limit too big":  {"--after", enc("uad1", "90", parts[2], "21", parts[4])},
		"limit zero":     {"--after", enc("uad1", "90", parts[2], "0", parts[4])},
		"non canonical":  {"--after", enc("uad1", "090", parts[2], "10", parts[4])},
		"plus sign":      {"--after", enc("uad1", "+90", parts[2], "10", parts[4])},
		"bad payload":    {"--after", enc("uad1", "90", parts[2], "10", "!!")},
		"oversize":       {"--after", good + strings.Repeat("A", 3000)},
	} {
		code, out, _ := runAudit(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != n || len(r.evidenceCalls) != ne {
			t.Errorf("%s: %d %s calls=%v", name, code, out, r.usersCalls)
		}
	}
	// The audit cursor is not accepted by the other commands either.
	if code, out, _ := runStale(t, sr, "--after", good, "-o", "json"); code != exitError || errCode(t, out) != codeUsage {
		t.Errorf("users stale accepted audit cursor: %d %s", code, out)
	}
	if code, out, _ := runNoMFA(t, nr, "--after", good, "-o", "json"); code != exitError || errCode(t, out) != codeUsage {
		t.Errorf("users no-mfa accepted audit cursor: %d %s", code, out)
	}
}

func TestAuditUnsafeIDAborts(t *testing.T) {
	for _, id := range []string{"00u1/../x", "00u1?x=1", "", "00u 1", "00u1%2f"} {
		r := auditWorld()
		r.usersPages["ACTIVE/"] = okta.UsersStatusPage{Users: []okta.StatusUser{{ID: id, Login: "a@example.com", Status: "ACTIVE", LastLogin: "2020-01-01T00:00:00Z"}}}
		code, out, _ := runAudit(t, r, "-o", "json")
		if code != exitError || strings.Contains(out, `"ok":true`) || len(r.evidenceCalls) != 0 {
			t.Errorf("%q: %d %s calls=%v", id, code, out, r.evidenceCalls)
		}
	}
}

func TestAuditAnyErrorAbortsWithoutPartial(t *testing.T) {
	for name, err := range map[string]error{"404": okta.ErrNotFound, "403": okta.ErrForbidden, "api": okta.ErrAPI, "budget": okta.ErrRequestBudgetExceeded} {
		for _, mode := range []string{"json", "text"} {
			r := auditWorld()
			r.evidenceErr = map[string]error{"00u7": fmt.Errorf("read factors: %w", err)} // after matches were found
			code, out, _ := runAudit(t, r, "-o", mode)
			if code != exitError || strings.Contains(out, "old@example.com") || strings.Contains(out, "stale_users") || strings.Contains(out, `"ok":true`) {
				t.Errorf("%s/%s: %d %q", name, mode, code, out)
			}
			if strings.Join(r.evidenceCalls, ",") != "00u1,00u2,00u3,00u4,00u5,00u7" {
				t.Errorf("%s/%s: calls %v", name, mode, r.evidenceCalls)
			}
		}
	}
	r := auditWorld()
	r.err = okta.ErrAPI
	if code, _, _ := runAudit(t, r, "-o", "json"); code != exitError || len(r.evidenceCalls) != 0 {
		t.Errorf("page error: %d %v", code, r.evidenceCalls)
	}
}

func TestAuditExistingCommandsKeepTheirCursors(t *testing.T) {
	_, sout, _ := runStale(t, staleWorld(), "-o", "json")
	if c := decodeStale(t, sout).NextCursor; !strings.HasPrefix(c, "ust1.") {
		t.Errorf("stale cursor %q", c)
	}
}

func TestAuditTextPlainAndStyled(t *testing.T) {
	const esc = "\x1b["
	withFixedClock(t)
	run := func(d deps) string {
		_, out, _ := runCLI(t, d, "audit")
		return out
	}
	plain := run(depsWith(validEnv, auditWorld()))
	styled := run(styledDeps(auditWorld(), nil))
	if stripSGR(styled) != plain {
		t.Errorf("styled minus SGR differs from plain:\n%q\n%q", stripSGR(styled), plain)
	}
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "RESULT") {
		t.Errorf("observation report must have no verdict row or SGR in plain:\n%s", plain)
	}
	for _, want := range []string{"\nLOGIN              ID    STATUS  LAST LOGIN\n", "\nLOGIN                   ID    STATUS\n", "SKIPPED (NOT ACTIVE)   1\n"} {
		if !strings.Contains(plain, want) {
			t.Errorf("plain lacks %q:\n%s", want, plain)
		}
	}
	for _, want := range []string{esc + "1mSTALE LAST LOGIN (2)" + esc + "0m", esc + "1mLAST LOGIN" + esc + "0m", esc + "32mACTIVE" + esc + "0m", esc + "1mCAVEAT" + esc + "0m"} {
		if !strings.Contains(styled, want) {
			t.Errorf("styled lacks %q:\n%q", want, styled)
		}
	}
}
