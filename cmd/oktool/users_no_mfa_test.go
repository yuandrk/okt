package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListActiveFactorEvidence(_ context.Context, id string) (bool, error) {
	f.evidenceCalls = append(f.evidenceCalls, id)
	if err := f.evidenceErr[id]; err != nil {
		return false, err
	}
	return f.evidence[id], nil
}

func noMFAWorld() *fakeReader {
	r := &fakeReader{}
	r.usersPages = map[string]okta.UsersStatusPage{
		"ACTIVE/": {NextAfter: "p2", Users: []okta.StatusUser{
			{ID: "00u1", Login: "nofactor@example.com", Status: "ACTIVE"},
			{ID: "00u2", Login: "enrolled@example.com", Status: "ACTIVE"},
			{ID: "00u3", Login: "lagging@example.com", Status: "SUSPENDED"},
			{ID: "00u4", Login: "=evil@example.com", Status: "ACTIVE"},
		}},
		"ACTIVE/p2": {Users: []okta.StatusUser{{ID: "00u5", Login: "last@example.com", Status: "ACTIVE"}}},
	}
	r.evidence = map[string]bool{"00u2": true}
	return r
}

func runNoMFA(t *testing.T, r *fakeReader, args ...string) (int, string, string) {
	t.Helper()
	return runCLI(t, depsWith(validEnv, r), append([]string{"users", "no-mfa"}, args...)...)
}

func decodeNoMFA(t *testing.T, out string) usersNoMFAResult {
	t.Helper()
	var env struct{ Result usersNoMFAResult }
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return env.Result
}

func TestUsersNoMFAFilterAndContract(t *testing.T) {
	r := noMFAWorld()
	code, out, _ := runNoMFA(t, r, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	res := decodeNoMFA(t, out)
	if len(r.usersCalls) != 1 || r.usersCalls[0] != "ACTIVE//10" {
		t.Fatalf("calls %v", r.usersCalls)
	}
	// Sequential, ACTIVE rows only, in page order, no extra lookups.
	if strings.Join(r.evidenceCalls, ",") != "00u1,00u2,00u4" {
		t.Fatalf("evidence calls %v", r.evidenceCalls)
	}
	var ids []string
	for _, u := range res.Users {
		ids = append(ids, u.ID)
	}
	if strings.Join(ids, ",") != "00u1,00u4" || res.Scanned != 4 || res.SkippedStatus != 1 || !res.Truncated || res.NextCursor == "" || res.Caveat != noMFACaveat {
		t.Fatalf("%+v", res)
	}
	if res.Users[0] != (usersNoMFARecord{ID: "00u1", Login: "nofactor@example.com", Status: "ACTIVE"}) {
		t.Fatalf("%+v", res.Users[0])
	}
	for _, bad := range []string{"display_name", "factor_type", "provider", "last_login", "has_mfa", "factors"} {
		if strings.Contains(out, bad) {
			t.Errorf("extra field %s: %s", bad, out)
		}
	}
	for _, want := range []string{"NOT proof of missing MFA", "enrollment policy", "client context"} {
		if !strings.Contains(out, want) {
			t.Errorf("caveat lacks %q", want)
		}
	}
}

func TestUsersNoMFAValidation(t *testing.T) {
	for _, args := range [][]string{{"--limit", "0"}, {"--limit", "21"}, {"--limit", "x"}, {"extra"}, {"--days", "5"}} {
		r := noMFAWorld()
		code, out, _ := runNoMFA(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != 0 || len(r.evidenceCalls) != 0 {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	r := noMFAWorld()
	if code, _, _ := runNoMFA(t, r, "--limit", "20", "-o", "json"); code != exitOK || r.usersCalls[0] != "ACTIVE//20" {
		t.Errorf("limit 20: %v", r.usersCalls)
	}
	r = noMFAWorld()
	if code, _, _ := runNoMFA(t, r, "--limit", "1", "-o", "json"); code != exitOK || r.usersCalls[0] != "ACTIVE//1" {
		t.Errorf("limit 1: %v", r.usersCalls)
	}
}

func TestUsersNoMFAUnsafeIDAborts(t *testing.T) {
	for _, id := range []string{"00u1/../x", "00u1?x=1", "", "00u 1", "00u1%2f"} {
		r := noMFAWorld()
		r.usersPages["ACTIVE/"] = okta.UsersStatusPage{Users: []okta.StatusUser{{ID: id, Login: "a@example.com", Status: "ACTIVE"}}}
		code, out, _ := runNoMFA(t, r, "-o", "json")
		if code != exitError || strings.Contains(out, `"ok":true`) || len(r.evidenceCalls) != 0 {
			t.Errorf("%q: %d %s calls=%v", id, code, out, r.evidenceCalls)
		}
	}
}

func TestUsersNoMFAAnyErrorAbortsWithoutPartial(t *testing.T) {
	for name, err := range map[string]error{"404": okta.ErrNotFound, "403": okta.ErrForbidden, "api": okta.ErrAPI, "budget": okta.ErrRequestBudgetExceeded} {
		for _, mode := range []string{"json", "csv", "text"} {
			r := noMFAWorld()
			r.evidenceErr = map[string]error{"00u4": fmt.Errorf("read factors: %w", err)} // after a match was already found
			code, out, _ := runNoMFA(t, r, "-o", mode)
			if code != exitError || strings.Contains(out, "nofactor@example.com") || strings.Contains(out, `"ok":true`) || strings.Contains(out, "id,login") {
				t.Errorf("%s/%s: %d %q", name, mode, code, out)
			}
			if strings.Join(r.evidenceCalls, ",") != "00u1,00u2,00u4" {
				t.Errorf("%s/%s: calls %v", name, mode, r.evidenceCalls)
			}
		}
	}
	r := noMFAWorld()
	r.err = okta.ErrAPI // the page read itself fails
	if code, _, _ := runNoMFA(t, r, "-o", "json"); code != exitError || len(r.evidenceCalls) != 0 {
		t.Errorf("page error: %d %v", code, r.evidenceCalls)
	}
}

func TestUsersNoMFAPaginationAndCursor(t *testing.T) {
	r := noMFAWorld()
	_, out, _ := runNoMFA(t, r, "--limit", "7", "-o", "json")
	first := decodeNoMFA(t, out)
	code, out, _ := runCLI(t, depsWith(validEnv, r), "users", "no-mfa", "--after", first.NextCursor, "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	second := decodeNoMFA(t, out)
	if r.usersCalls[1] != "ACTIVE/p2/7" || second.Truncated || second.NextCursor != "" || second.Scanned != 1 || len(second.Users) != 1 || second.Users[0].ID != "00u5" {
		t.Fatalf("calls %v %+v", r.usersCalls, second)
	}
	if code, _, _ = runCLI(t, depsWith(validEnv, r), "users", "no-mfa", "--after", first.NextCursor, "--limit", "7", "-o", "json"); code != exitOK {
		t.Fatalf("matching limit: %d", code)
	}
}

func TestUsersNoMFAEmptyMatchesStillTruncate(t *testing.T) {
	r := &fakeReader{usersPages: map[string]okta.UsersStatusPage{"ACTIVE/": {NextAfter: "n", Users: []okta.StatusUser{{ID: "00u1", Login: "a@example.com", Status: "ACTIVE"}}}}, evidence: map[string]bool{"00u1": true}}
	code, out, _ := runNoMFA(t, r, "-o", "json")
	res := decodeNoMFA(t, out)
	if code != exitOK || len(res.Users) != 0 || !strings.Contains(compact(out), `"users":[]`) || !res.Truncated || res.NextCursor == "" || res.Scanned != 1 {
		t.Fatalf("%d %s", code, out)
	}
	// No page at all: users still [] (never null).
	code, out, _ = runNoMFA(t, &fakeReader{}, "-o", "json")
	if code != exitOK || !strings.Contains(compact(out), `"users":[]`) {
		t.Fatalf("%d %s", code, out)
	}
}

func TestUsersNoMFACursorRejected(t *testing.T) {
	r := noMFAWorld()
	_, out, _ := runNoMFA(t, r, "-o", "json")
	good := decodeNoMFA(t, out).NextCursor
	parts := strings.SplitN(good, ".", 3)
	n, ne := len(r.usersCalls), len(r.evidenceCalls)
	for name, args := range map[string][]string{
		"limit mismatch": {"--after", good, "--limit", "5"},
		"junk":           {"--after", "junk"},
		"empty":          {"--after", ""},
		"wrong version":  {"--after", "unm2." + parts[1] + "." + parts[2]},
		"stale cursor":   {"--after", "ust1.90.1.50." + parts[2]},
		"limit too big":  {"--after", "unm1.21." + parts[2]},
		"limit zero":     {"--after", "unm1.0." + parts[2]},
		"non canonical":  {"--after", "unm1.0" + parts[1] + "." + parts[2]},
		"plus sign":      {"--after", "unm1.+" + parts[1] + "." + parts[2]},
		"bad payload":    {"--after", "unm1." + parts[1] + ".!!"},
		"oversize":       {"--after", good + strings.Repeat("A", 3000)},
	} {
		code, out, _ := runNoMFA(t, r, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.usersCalls) != n || len(r.evidenceCalls) != ne {
			t.Errorf("%s: %d %s calls=%v", name, code, out, r.usersCalls)
		}
	}
}

func TestUsersNoMFACSVAndText(t *testing.T) {
	code, out, meta := runNoMFA(t, noMFAWorld(), "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,login,status\n") || !strings.Contains(out, "'=evil@example.com") || strings.Contains(out, "enrolled@example.com") {
		t.Fatalf("%d %s", code, out)
	}
	for _, want := range []string{`"scanned":4`, `"skipped_status":1`, `"truncated":true`, `"next_cursor":"unm1.`, `"caveat":"No ACTIVE factor`, "NOT proof of missing MFA"} {
		if !strings.Contains(meta, want) {
			t.Errorf("meta lacks %s: %s", want, meta)
		}
	}
	code, out, _ = runNoMFA(t, noMFAWorld())
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"nofactor@example.com", "Scanned: 4", "Skipped (not ACTIVE): 1", "Truncated: ", "NOT proof of missing MFA", "enrollment policy"} {
		if code != exitOK || !strings.Contains(flat, want) {
			t.Errorf("text lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "enrolled@example.com") {
		t.Errorf("enrolled user listed: %s", out)
	}
}

func TestUsersNoMFAHelpAndDescribe(t *testing.T) {
	_, help, _ := runCLI(t, depsWith(emptyEnv, nil), "users", "no-mfa", "--help")
	flat := strings.Join(strings.Fields(help), " ")
	for _, want := range []string{"NOT proof of missing MFA", "enrollment policy", "client context", "1..20"} {
		if !strings.Contains(flat, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	_, out, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	var d struct{ Result describeResult }
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatal(err)
	}
	for _, c := range d.Result.Commands {
		if c.Command != "users no-mfa" {
			continue
		}
		var names []string
		for _, f := range c.Flags {
			names = append(names, f.Name)
		}
		if strings.Join(names, ",") != "after,limit" || strings.Join(c.RequiredScopes, ",") != "okta.users.read" || !c.ReadOnly {
			t.Fatalf("%+v", c)
		}
		return
	}
	t.Fatal("users no-mfa missing from describe")
}

func TestUsersParentsIntactWithNoMFA(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, usersWorld()), "users", "--status", "LOCKED_OUT", "-o", "json")
	if code != exitOK || !strings.Contains(out, "a@example.com") {
		t.Fatalf("users --status: %d %s", code, out)
	}
	code, out, _ = runStale(t, staleWorld(), "-o", "json")
	if code != exitOK || len(decodeStale(t, out).Users) != 3 {
		t.Fatalf("users stale: %d %s", code, out)
	}
}
