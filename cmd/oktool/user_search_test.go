package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListUsersBySearchPage(_ context.Context, term, after string, limit int) (okta.UserSearchPage, error) {
	f.searchCalls = append(f.searchCalls, term+"/"+after+"/"+strconv.Itoa(limit))
	return f.searchPages[term+"/"+after], f.err
}

func searchWorld() *fakeReader {
	r := &fakeReader{}
	r.searchPages = map[string]okta.UserSearchPage{
		"alice/": {NextAfter: "p2", Users: []okta.SearchUser{
			{ID: "00u1", Login: "alice@example.com", DisplayName: "Alice A", Status: "ACTIVE"},
			{ID: "00u2", Login: "=alice2@example.com", Status: "SUSPENDED"},
		}},
		"alice/p2": {Users: []okta.SearchUser{{ID: "00u3", Login: "alicia@example.com", Status: "ACTIVE"}}},
	}
	return r
}

func TestUserSearchValidation(t *testing.T) {
	cases := map[string][]string{
		"missing":      {"user", "search"},
		"two args":     {"user", "search", "abc", "abd"},
		"one char":     {"user", "search", "a"},
		"two chars":    {"user", "search", "ab"},
		"two runes":    {"user", "search", "日本"},
		"at sign":      {"user", "search", "a@"},
		"blank":        {"user", "search", ""},
		"surrounding":  {"user", "search", " alice"},
		"control":      {"user", "search", "al\tice"},
		"too long":     {"user", "search", strings.Repeat("a", 129)},
		"limit 0":      {"user", "search", "alice", "--limit", "0"},
		"limit 201":    {"user", "search", "alice", "--limit", "201"},
		"bad after":    {"user", "search", "alice", "--after", "junk"},
		"other term":   {"user", "search", "bob", "--after", ""},
		"bad digest":   {"user", "search", "alice", "--after", "se1.20." + strings.Repeat("0", 64) + ".cDI"},
		"short digest": {"user", "search", "alice", "--after", "se1.20.abc.cDI"},
	}
	for name, args := range cases {
		r := searchWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.searchCalls) != 0 {
			t.Errorf("%s: %d %s %s calls=%v", name, code, out, errOut, r.searchCalls)
		}
	}
}

func TestUserSearchJSONAndCursor(t *testing.T) {
	r := searchWorld()
	d := depsWith(validEnv, r)
	code, out, _ := runCLI(t, d, "user", "search", "alice", "-o", "json")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	var env struct {
		Command string
		Result  userSearchResult
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatal(err)
	}
	res := env.Result
	if env.Command != "user search" || len(res.Users) != 2 || !res.Truncated || !strings.HasPrefix(res.NextCursor, "se1.20.") || r.searchCalls[0] != "alice//20" {
		t.Fatalf("%+v %v", env, r.searchCalls)
	}
	if strings.Contains(res.NextCursor, "alice") || strings.Contains(out, `"query"`) || strings.Contains(out, `"term"`) {
		t.Errorf("search text leaked: %s", out)
	}
	_, out, _ = runCLI(t, d, "user", "search", "alice", "--after", res.NextCursor, "-o", "json")
	if r.searchCalls[1] != "alice/p2/20" || !strings.Contains(compact(out), `"truncated":false`) || strings.Contains(out, "next_cursor") {
		t.Fatalf("%v %s", r.searchCalls, out)
	}
	// A cursor is bound to the original text and limit.
	for name, args := range map[string][]string{
		"other text": {"user", "search", "alicf", "--after", res.NextCursor},
		"limit":      {"user", "search", "alice", "--after", res.NextCursor, "--limit", "10"},
	} {
		n := len(r.searchCalls)
		code, out, _ := runCLI(t, d, append(args, "-o", "json")...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.searchCalls) != n {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	_, _, _ = runCLI(t, d, "user", "search", "alice", "--limit", "5", "-o", "json")
	if r.searchCalls[len(r.searchCalls)-1] != "alice//5" {
		t.Errorf("limit not passed: %v", r.searchCalls)
	}
}

func TestUserSearchEmptyTextAndCSV(t *testing.T) {
	r := searchWorld()
	d := depsWith(validEnv, r)
	code, out, _ := runCLI(t, d, "user", "search", "nobody", "-o", "json")
	if code != exitOK || !strings.Contains(compact(out), `"users":[]`) || !strings.Contains(compact(out), `"truncated":false`) {
		t.Fatalf("%d %s", code, out)
	}
	code, out, _ = runCLI(t, d, "user", "search", "alice")
	if code != exitOK || !strings.Contains(out, "alice@example.com") || !strings.Contains(out, "00u1") || !strings.Contains(out, "next_cursor: se1.") {
		t.Fatalf("%d %s", code, out)
	}
	code, out, meta := runCLI(t, d, "user", "search", "alice", "-o", "csv")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != exitOK || lines[0] != "id,login,display_name,status" || len(lines) != 3 || !strings.Contains(lines[2], "'=alice2@example.com") || !strings.Contains(meta, `"truncated":true`) {
		t.Fatalf("%d %q %q", code, out, meta)
	}
	code, out, _ = runCLI(t, d, "user", "search", "nobody", "-o", "csv")
	if code != exitOK || strings.TrimSpace(out) != "id,login,display_name,status" {
		t.Fatalf("empty csv: %q", out)
	}
}

func TestUserSearchErrorExits2(t *testing.T) {
	r := searchWorld()
	r.err = okta.ErrAPI
	if code, _, _ := runCLI(t, depsWith(validEnv, r), "user", "search", "alice"); code != exitError {
		t.Fatalf("code %d", code)
	}
}

func TestUserSearchTermIsNotAShortcut(t *testing.T) {
	// "search" as a login is shadowed by the subcommand; this documents the rule.
	r := searchWorld()
	code, _, _ := runCLI(t, depsWith(validEnv, r), "user", "search", "alice")
	if code != exitOK || len(r.searchCalls) != 1 {
		t.Fatalf("%d %v", code, r.searchCalls)
	}
}

func TestUserSearchMinLengthAccepted(t *testing.T) {
	for _, term := range []string{"abc", "日本語", "😀😀😀", "a@b", strings.Repeat("é", 64)} {
		r := searchWorld()
		r.searchPages = map[string]okta.UserSearchPage{term + "/": {}}
		if code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "search", term, "-o", "json"); code != exitOK || len(r.searchCalls) != 1 {
			t.Errorf("%q: %d %s %v", term, code, out, r.searchCalls)
		}
	}
}

func TestUserSearchShortTermNoEchoNoIO(t *testing.T) {
	const term = "zq"
	r := searchWorld()
	code, out, errOut := runCLI(t, depsWith(validEnv, r), "user", "search", term, "--debug", "--api-stats", "-o", "json")
	if code != exitError || errCode(t, out) != codeUsage || len(r.searchCalls) != 0 {
		t.Fatalf("%d %s %s %v", code, out, errOut, r.searchCalls)
	}
	var meta struct {
		Stats *apiStatsDoc `json:"api_stats"`
	}
	if strings.Contains(out+errOut, term) || json.Unmarshal([]byte(lastLine(errOut)), &meta) != nil || meta.Stats == nil || meta.Stats.Attempts != 0 {
		t.Errorf("echo or attempts: %s | %s", out, errOut)
	}
	for _, args := range [][]string{{"user", "search", "--help"}, {"describe", "-o", "json"}} {
		_, h, _ := runCLI(t, depsWith(emptyEnv, nil), args...)
		if !strings.Contains(h, "3 characters") {
			t.Errorf("%v lacks min length", args)
		}
	}
}
