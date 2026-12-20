package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListUsersByStatusPage(_ context.Context, status, after string, limit int) (okta.UsersStatusPage, error) {
	f.usersCalls = append(f.usersCalls, status+"/"+after+"/"+strconv.Itoa(limit))
	return f.usersPages[status+"/"+after], f.err
}

func usersWorld() *fakeReader {
	r := &fakeReader{}
	r.usersPages = map[string]okta.UsersStatusPage{
		"LOCKED_OUT/": {NextAfter: "p2", Users: []okta.StatusUser{
			{ID: "00u1", Login: "a@example.com", DisplayName: "Al", Status: "LOCKED_OUT", StatusChanged: "2026-12-10T08:00:00Z", LastLogin: "2026-12-09T09:00:00Z"},
			{ID: "00u2", Login: "=evil@example.com", Status: "LOCKED_OUT"},
		}},
		"LOCKED_OUT/p2": {Users: []okta.StatusUser{{ID: "00u3", Login: "z@example.com", Status: "LOCKED_OUT"}}},
	}
	return r
}

func TestUsersStatusValidation(t *testing.T) {
	for name, args := range map[string][]string{
		"missing":    {"users"},
		"lowercase":  {"users", "--status", "locked_out"},
		"unknown":    {"users", "--status", "SECRET-VALUE"},
		"limit 0":    {"users", "--status", "ACTIVE", "--limit", "0"},
		"limit 201":  {"users", "--status", "ACTIVE", "--limit", "201"},
		"bad after":  {"users", "--status", "ACTIVE", "--after", "junk"},
		"positional": {"users", "--status", "ACTIVE", "x"},
	} {
		r := usersWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != 0 {
			t.Errorf("%s: %d %s %s calls=%v", name, code, out, errOut, r.usersCalls)
		}
		if strings.Contains(out, "SECRET-VALUE") {
			t.Errorf("%s: raw status echoed: %s", name, out)
		}
	}
}

func TestUsersStatusJSONAndCursor(t *testing.T) {
	r := usersWorld()
	d := depsWith(validEnv, r)
	code, out, _ := runCLI(t, d, "users", "--status", "LOCKED_OUT", "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	var env struct {
		Command string
		Result  usersResult
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatal(err)
	}
	res := env.Result
	if res.Status != "LOCKED_OUT" || len(res.Users) != 2 || !res.Truncated || res.NextCursor == "" || res.Users[0].DisplayName != "Al" || strings.Contains(out, "email") {
		t.Fatalf("%s", out)
	}
	if r.usersCalls[0] != "LOCKED_OUT//50" {
		t.Fatalf("calls %v", r.usersCalls)
	}
	// Resume: limit is reused; the cursor round-trips.
	_, out, _ = runCLI(t, d, "users", "--status", "LOCKED_OUT", "--after", res.NextCursor, "-o", "json")
	if len(r.usersCalls) != 2 || r.usersCalls[1] != "LOCKED_OUT/p2/50" || !strings.Contains(compact(out), `"truncated":false`) || strings.Contains(out, "next_cursor") {
		t.Fatalf("calls %v\n%s", r.usersCalls, out)
	}
	// Mismatches are USAGE and send nothing.
	n := len(r.usersCalls)
	for name, args := range map[string][]string{
		"status": {"--status", "SUSPENDED", "--after", res.NextCursor},
		"limit":  {"--status", "LOCKED_OUT", "--limit", "7", "--after", res.NextCursor},
		"forged": {"--status", "LOCKED_OUT", "--after", strings.Replace(res.NextCursor, "us1.", "us1.x", 1)},
	} {
		code, out, _ := runCLI(t, d, append([]string{"users", "-o", "json"}, args...)...)
		if code != exitError || errCode(t, out) != codeUsage {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if len(r.usersCalls) != n {
		t.Errorf("mismatched cursors reached Okta: %v", r.usersCalls)
	}
	// Same limit explicitly is fine.
	_, lim, _ := runCLI(t, d, "users", "--status", "LOCKED_OUT", "--limit", "10", "-o", "json")
	var e2 struct{ Result usersResult }
	json.Unmarshal([]byte(lim), &e2)
	if c, err := parseUsersCursor(e2.Result.NextCursor); err != nil || c.limit != 10 || c.status != "LOCKED_OUT" {
		t.Errorf("cursor %+v %v", c, err)
	}
}

func TestUsersStatusEmptyTextAndCSV(t *testing.T) {
	r := usersWorld()
	d := depsWith(validEnv, r)
	code, out, _ := runCLI(t, d, "users", "--status", "STAGED", "-o", "json")
	if code != exitOK || !strings.Contains(compact(out), `"users":[]`) || !strings.Contains(compact(out), `"truncated":false`) {
		t.Fatalf("%d %s", code, out)
	}
	code, out, _ = runCLI(t, d, "users", "--status", "LOCKED_OUT")
	if code != exitOK || !strings.Contains(out, "a@example.com") || !strings.Contains(out, "next_cursor: us1.") {
		t.Fatalf("%d %s", code, out)
	}
	code, out, meta := runCLI(t, d, "users", "--status", "LOCKED_OUT", "-o", "csv")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != exitOK || lines[0] != "id,login,display_name,status,status_changed,last_login" || len(lines) != 3 || !strings.Contains(lines[2], "'=evil@example.com") || !strings.Contains(meta, `"truncated":true`) {
		t.Fatalf("%d %q %q", code, out, meta)
	}
	code, out, _ = runCLI(t, d, "users", "--status", "STAGED", "-o", "csv")
	if code != exitOK || strings.TrimSpace(out) != "id,login,display_name,status,status_changed,last_login" {
		t.Fatalf("empty csv: %q", out)
	}
}

func TestUsersStatusErrorExits2(t *testing.T) {
	r := usersWorld()
	r.err = okta.ErrAPI
	if code, _, _ := runCLI(t, depsWith(validEnv, r), "users", "--status", "ACTIVE"); code != exitError {
		t.Fatalf("code %d", code)
	}
}
