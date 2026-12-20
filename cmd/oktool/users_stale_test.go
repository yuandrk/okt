package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

var staleNow = time.Date(2026, 12, 18, 12, 0, 0, 900, time.UTC)

// staleCutoff is staleNow (whole seconds) minus 90 days.
const staleCutoff = "2026-09-19T12:00:00Z"

func staleWorld() *fakeReader {
	r := &fakeReader{}
	r.usersPages = map[string]okta.UsersStatusPage{
		"ACTIVE/": {NextAfter: "p2", Users: []okta.StatusUser{
			{ID: "00u1", Login: "old@example.com", Status: "ACTIVE", LastLogin: "2026-01-01T00:00:00.000Z"},
			{ID: "00u2", Login: "edge@example.com", Status: "ACTIVE", LastLogin: "2026-09-19T12:00:00Z"},           // exactly the cutoff: excluded
			{ID: "00u3", Login: "justbefore@example.com", Status: "ACTIVE", LastLogin: "2026-09-19T11:59:59.999Z"}, // strictly before
			{ID: "00u4", Login: "never@example.com", Status: "ACTIVE"},
			{ID: "00u5", Login: "junk@example.com", Status: "ACTIVE", LastLogin: "not-a-date"},
			{ID: "00u6", Login: "lagging@example.com", Status: "SUSPENDED", LastLogin: "2020-01-01T00:00:00Z"},
			{ID: "00u7", Login: "=evil@example.com", Status: "ACTIVE", LastLogin: "2020-01-01T00:00:00Z"},
		}},
		"ACTIVE/p2": {Users: []okta.StatusUser{{ID: "00u8", Login: "recent@example.com", Status: "ACTIVE", LastLogin: "2026-12-01T00:00:00Z"}}},
	}
	return r
}

func runStale(t *testing.T, r *fakeReader, args ...string) (int, string, string) {
	t.Helper()
	logsNow = func() time.Time { return staleNow }
	t.Cleanup(func() { logsNow = time.Now })
	return runCLI(t, depsWith(validEnv, r), append([]string{"users", "stale"}, args...)...)
}

func decodeStale(t *testing.T, out string) usersStaleResult {
	t.Helper()
	var env struct{ Result usersStaleResult }
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return env.Result
}

func TestUsersStaleFilterAndContract(t *testing.T) {
	r := staleWorld()
	code, out, _ := runStale(t, r, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	res := decodeStale(t, out)
	if len(r.usersCalls) != 1 || r.usersCalls[0] != "ACTIVE//50" {
		t.Fatalf("calls %v", r.usersCalls)
	}
	var ids []string
	for _, u := range res.Users {
		ids = append(ids, u.ID)
	}
	if strings.Join(ids, ",") != "00u1,00u3,00u7" || res.Days != 90 || res.Cutoff != staleCutoff || res.Scanned != 7 ||
		res.UnknownLastLogin != 2 || res.SkippedStatus != 1 || !res.Truncated || res.NextCursor == "" {
		t.Fatalf("%+v", res)
	}
	if res.Users[0].Status != "ACTIVE" || res.Users[0].LastLogin != "2026-01-01T00:00:00.000Z" {
		t.Fatalf("%+v", res.Users[0])
	}
	if strings.Contains(out, "display_name") || strings.Contains(out, "status_changed") {
		t.Fatalf("extra fields: %s", out)
	}
}

func TestUsersStaleDaysBoundaries(t *testing.T) {
	for _, tc := range []struct {
		days, cutoff string
	}{{"1", "2026-12-17T12:00:00Z"}, {"3650", "2016-12-20T12:00:00Z"}} {
		r := staleWorld()
		code, out, _ := runStale(t, r, "--days", tc.days, "-o", "json")
		if code != exitOK || decodeStale(t, out).Cutoff != tc.cutoff {
			t.Errorf("days %s: %d %s", tc.days, code, out)
		}
	}
	for _, args := range [][]string{{"--days", "0"}, {"--days", "3651"}, {"--days", "x"}, {"--limit", "0"}, {"--limit", "201"}, {"extra"}} {
		r := staleWorld()
		code, out, _ := runStale(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != 0 {
			t.Errorf("%v: %d %s calls=%v", args, code, out, r.usersCalls)
		}
	}
	r := staleWorld()
	if code, _, _ := runStale(t, r, "--limit", "200", "-o", "json"); code != exitOK || r.usersCalls[0] != "ACTIVE//200" {
		t.Errorf("limit 200: %v", r.usersCalls)
	}
}

func TestUsersStalePaginationAndCursor(t *testing.T) {
	r := staleWorld()
	_, out, _ := runStale(t, r, "--days", "30", "--limit", "7", "-o", "json")
	first := decodeStale(t, out)
	// The clock moves on: the frozen cutoff and days are reused, flags omitted.
	logsNow = func() time.Time { return staleNow.Add(48 * time.Hour) }
	code, out, _ := runCLI(t, depsWith(validEnv, r), "users", "stale", "--after", first.NextCursor, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	second := decodeStale(t, out)
	if r.usersCalls[1] != "ACTIVE/p2/7" || second.Days != 30 || second.Cutoff != first.Cutoff || second.Truncated || second.NextCursor != "" ||
		second.Scanned != 1 || len(second.Users) != 0 || second.Users == nil {
		t.Fatalf("calls %v %+v", r.usersCalls, second)
	}
	// Matching explicit flags are accepted.
	if code, _, _ = runCLI(t, depsWith(validEnv, r), "users", "stale", "--after", first.NextCursor, "--days", "30", "--limit", "7", "-o", "json"); code != exitOK {
		t.Fatalf("matching flags: %d", code)
	}
}

func TestUsersStaleEmptyMatchesStillTruncate(t *testing.T) {
	r := &fakeReader{usersPages: map[string]okta.UsersStatusPage{"ACTIVE/": {NextAfter: "n", Users: []okta.StatusUser{{ID: "00u1", Login: "a@example.com", Status: "ACTIVE", LastLogin: "2026-12-17T00:00:00Z"}}}}}
	code, out, _ := runStale(t, r, "-o", "json")
	res := decodeStale(t, out)
	if code != exitOK || len(res.Users) != 0 || !strings.Contains(compact(out), `"users":[]`) || !res.Truncated || res.NextCursor == "" || res.Scanned != 1 {
		t.Fatalf("%d %s", code, out)
	}
}

func TestUsersStaleCursorRejected(t *testing.T) {
	r := staleWorld()
	_, out, _ := runStale(t, r, "-o", "json")
	good := decodeStale(t, out).NextCursor
	parts := strings.Split(good, ".")
	enc := func(days, cutoff, limit, after string) string {
		return "ust1." + days + "." + cutoff + "." + limit + "." + after
	}
	n := len(r.usersCalls)
	for name, args := range map[string][]string{
		"days mismatch":     {"--after", good, "--days", "91"},
		"limit mismatch":    {"--after", good, "--limit", "10"},
		"junk":              {"--after", "junk"},
		"empty":             {"--after", ""},
		"wrong version":     {"--after", "ust2." + strings.TrimPrefix(good, "ust1.")},
		"users cursor":      {"--after", "us1.ACTIVE.50." + parts[4]},
		"future cutoff":     {"--after", enc("90", "1900000000", "50", parts[4])},
		"cutoff vs days":    {"--after", enc("3650", parts[2], "50", parts[4])},
		"zero days":         {"--after", enc("0", parts[2], "50", parts[4])},
		"days too big":      {"--after", enc("3651", "1", "50", parts[4])},
		"limit too big":     {"--after", enc("90", parts[2], "201", parts[4])},
		"non canonical":     {"--after", enc("090", parts[2], "50", parts[4])},
		"plus sign":         {"--after", enc("+90", parts[2], "50", parts[4])},
		"bad after payload": {"--after", enc("90", parts[2], "50", "!!")},
		"oversize":          {"--after", good + strings.Repeat("A", 3000)},
	} {
		code, out, _ := runStale(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != n {
			t.Errorf("%s: %d %s calls=%v", name, code, out, r.usersCalls)
		}
	}
}

func TestUsersStaleErrorsAndExit(t *testing.T) {
	r := staleWorld()
	r.err = okta.ErrAPI
	if code, out, _ := runStale(t, r, "-o", "json"); code != exitError || strings.Contains(out, `"ok":true`) {
		t.Fatalf("%d %s", code, out)
	}
	if len(r.usersCalls) != 1 {
		t.Fatalf("calls %v", r.usersCalls)
	}
}

func TestUsersStaleCSVAndText(t *testing.T) {
	r := staleWorld()
	code, out, meta := runStale(t, r, "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,login,status,last_login\n") || !strings.Contains(out, "'=evil@example.com") || strings.Contains(out, "edge@example.com") {
		t.Fatalf("%d %s", code, out)
	}
	for _, want := range []string{`"days":90`, `"cutoff":"` + staleCutoff + `"`, `"scanned":7`, `"unknown_last_login":2`, `"skipped_status":1`, `"truncated":true`, `"next_cursor":"ust1.`} {
		if !strings.Contains(meta, want) {
			t.Errorf("meta lacks %s: %s", want, meta)
		}
	}
	code, out, _ = runStale(t, staleWorld())
	for _, want := range []string{"old@example.com", "Scanned: 7", "Unknown last login: 2", "Skipped (not ACTIVE): 1", "Truncated: ", "not proof"} {
		if code != exitOK || !strings.Contains(out, want) {
			t.Errorf("text lacks %q: %s", want, out)
		}
	}
}

func TestUsersStatusStillRunnableAndDescribed(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, usersWorld()), "users", "--status", "LOCKED_OUT", "-o", "json")
	if code != exitOK || !strings.Contains(out, "a@example.com") {
		t.Fatalf("%d %s", code, out)
	}
	_, out, _ = runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	var d struct{ Result describeResult }
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	got := map[string]commandSpec{}
	for _, c := range d.Result.Commands {
		got[c.Command] = c
	}
	var names []string
	for _, f := range got["users"].Flags {
		names = append(names, f.Name)
	}
	var stale []string
	for _, f := range got["users stale"].Flags {
		stale = append(stale, f.Name)
	}
	if strings.Join(names, ",") != "after,limit,status" || strings.Join(stale, ",") != "after,days,limit" ||
		strings.Join(got["users"].RequiredScopes, ",") != "okta.users.read" || strings.Join(got["users stale"].RequiredScopes, ",") != "okta.users.read" || !got["users stale"].ReadOnly {
		t.Fatalf("%+v %+v", got["users"], got["users stale"])
	}
}
