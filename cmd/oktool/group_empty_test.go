package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) ListGroupStatsPage(_ context.Context, after string, limit int) (okta.GroupStatsPage, error) {
	f.groupStatsCall = append(f.groupStatsCall, after+"|"+strconv.Itoa(limit))
	if f.err != nil {
		return okta.GroupStatsPage{}, f.err
	}
	return f.groupStats[after], nil
}

func i32(n int32) *int32 { return &n }

func gs(id, name string, n *int32) okta.GroupStats {
	return okta.GroupStats{Group: okta.GroupRef{ID: id, Name: name, Type: "OKTA_GROUP"}, UsersCount: n}
}

func groupEmptyWorld() *fakeReader {
	return &fakeReader{groupStats: map[string]okta.GroupStatsPage{
		"": {NextAfter: "p2", Groups: []okta.GroupStats{
			gs("00g1aaaaaaaaaaaaaaaa", "=Evil\x1b[31m", i32(0)),
			gs("00g2aaaaaaaaaaaaaaaa", "Full", i32(3)),
			gs("00g3aaaaaaaaaaaaaaaa", "Unknown", nil),
			gs("00g4aaaaaaaaaaaaaaaa", "Zero", i32(0)),
		}},
		"p2": {Groups: []okta.GroupStats{gs("00g5aaaaaaaaaaaaaaaa", "Zed", i32(0))}},
	}}
}

type groupEmptyEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		Scanned      int             `json:"scanned"`
		UnknownCount int             `json:"unknown_count"`
		Groups       json.RawMessage `json:"groups"`
		Truncated    bool            `json:"truncated"`
		NextCursor   string          `json:"next_cursor"`
	} `json:"result"`
}

func runGroupEmpty(t *testing.T, r okta.Reader, args ...string) (int, groupEmptyEnv, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"group", "empty"}, args...)...)
	var env groupEmptyEnv
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("bad JSON: %v\n%s", err, out)
		}
	}
	return code, env, out
}

func TestGroupEmptyUnknownIsNotZero(t *testing.T) {
	r := groupEmptyWorld()
	code, env, out := runGroupEmpty(t, r, "-o", "json")
	if code != exitOK || !env.OK || env.Result.Scanned != 4 || env.Result.UnknownCount != 1 || !env.Result.Truncated || env.Result.NextCursor == "" {
		t.Fatalf("%d\n%s", code, out)
	}
	c := compact(string(env.Result.Groups))
	if strings.Contains(c, "Unknown") || strings.Contains(c, "Full") || !strings.Contains(c, `"name":"Zero"`) || !strings.Contains(c, `"type":"OKTA_GROUP"`) {
		t.Errorf("groups %s", c)
	}
	if strings.Index(c, "Evil") > strings.Index(c, "Zero") {
		t.Errorf("order changed: %s", c)
	}
	if len(r.groupStatsCall) != 1 || r.groupStatsCall[0] != "|50" {
		t.Errorf("calls %v", r.groupStatsCall)
	}
}

func TestGroupEmptyPagingAndCursorBinding(t *testing.T) {
	r := groupEmptyWorld()
	_, env, _ := runGroupEmpty(t, r, "--limit", "7", "-o", "json")
	cur := env.Result.NextCursor
	if !strings.HasPrefix(cur, "ge1.7.") {
		t.Fatalf("cursor %q", cur)
	}
	code, env, out := runGroupEmpty(t, r, "--after", cur, "-o", "json")
	if code != exitOK || r.groupStatsCall[1] != "p2|7" || env.Result.Truncated || strings.Contains(out, "next_cursor") || env.Result.Scanned != 1 || !strings.Contains(string(env.Result.Groups), "Zed") {
		t.Fatalf("%d %v\n%s", code, r.groupStatsCall, out)
	}
	if code, _, _ := runGroupEmpty(t, r, "--after", cur, "--limit", "7", "-o", "json"); code != exitOK {
		t.Errorf("repeated limit: %d", code)
	}
	n := len(r.groupStatsCall)
	code, out2, _ := runCLI(t, depsWith(validEnv, r), "group", "empty", "--after", cur, "--limit", "8", "-o", "json")
	if code != exitError || errCode(t, out2) != codeUsage || len(r.groupStatsCall) != n {
		t.Errorf("limit mismatch: %d %s", code, out2)
	}
}

func TestGroupEmptyInvalidInputNeverReachesOkta(t *testing.T) {
	good := groupEmptyCursor{after: "p2", limit: 50}.encode()
	for name, args := range map[string][]string{
		"arg":           {"extra"},
		"limit 0":       {"--limit", "0"},
		"limit 201":     {"--limit", "201"},
		"limit neg":     {"--limit", "-1"},
		"junk after":    {"--after", "junk"},
		"empty after":   {"--after", ""},
		"app cursor":    {"--after", groupAppsCursor{groupID: adminsID, after: "p2", limit: 50}.encode()},
		"other version": {"--after", strings.Replace(good, "ge1", "ge2", 1)},
		"limit 0 tok":   {"--after", "ge1.0." + b64("p2")},
		"limit 201 tok": {"--after", "ge1.201." + b64("p2")},
		"empty after t": {"--after", "ge1.5." + b64("")},
		"bad base64":    {"--after", "ge1.5.!!"},
		"control after": {"--after", "ge1.5." + b64("a\nb")},
		"noncanonical":  {"--after", "ge1.050." + b64("p2")},
		"too long":      {"--after", "ge1.5." + strings.Repeat("A", 5000)},
	} {
		r := groupEmptyWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append([]string{"group", "empty"}, append(args, "-o", "json")...)...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.groupStatsCall) != 0 {
			t.Errorf("%s: %d %s %s calls=%v", name, code, out, errOut, r.groupStatsCall)
		}
	}
}

func TestGroupEmptyNoMatchesAndTruncated(t *testing.T) {
	r := &fakeReader{groupStats: map[string]okta.GroupStatsPage{"": {NextAfter: "n", Groups: []okta.GroupStats{gs("00g1aaaaaaaaaaaaaaaa", "A", i32(1)), gs("00g2aaaaaaaaaaaaaaaa", "B", nil)}}}}
	code, env, out := runGroupEmpty(t, r, "-o", "json")
	if code != exitOK || string(env.Result.Groups) != "[]" || !env.Result.Truncated || env.Result.NextCursor == "" || env.Result.Scanned != 2 || env.Result.UnknownCount != 1 {
		t.Fatalf("%d\n%s", code, out)
	}
	r = &fakeReader{}
	code, env, out = runGroupEmpty(t, r, "-o", "json")
	if code != exitOK || string(env.Result.Groups) != "[]" || env.Result.Truncated || strings.Contains(out, "next_cursor") || strings.Contains(compact(out), `"groups":null`) {
		t.Fatalf("empty org: %d\n%s", code, out)
	}
}

func TestGroupEmptyTextAndCSV(t *testing.T) {
	r := groupEmptyWorld()
	code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "empty")
	if code != exitOK || strings.Contains(out, "\x1b") || !strings.Contains(out, "Zero") || strings.Contains(out, "Full") ||
		!strings.Contains(out, "Count unknown: 1") || !strings.Contains(out, "not proof") || !strings.Contains(out, "Truncated: resume with --after") {
		t.Fatalf("text %d\n%s", code, out)
	}
	code, out, meta := runCLI(t, depsWith(validEnv, r), "group", "empty", "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,name,type\n") || strings.Contains(out, "Unknown") || !strings.Contains(out, "'=Evil") && !strings.Contains(out, "\"'=Evil") {
		t.Fatalf("csv %d\n%s", code, out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(meta)), &m); err != nil || m["scanned"] != float64(4) || m["unknown_count"] != float64(1) || m["truncated"] != true || m["next_cursor"] == "" {
		t.Errorf("meta %v %q", err, meta)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "group", "empty", "-o", "csv")
	if out != "id,name,type\n" {
		t.Errorf("empty csv %q", out)
	}
}

func TestGroupEmptyErrorsAreNotPartial(t *testing.T) {
	bad := map[string]okta.GroupStatsPage{
		"negative":   {Groups: []okta.GroupStats{gs("00g1aaaaaaaaaaaaaaaa", "A", i32(0)), gs("00g2aaaaaaaaaaaaaaaa", "B", i32(-1))}},
		"duplicate":  {Groups: []okta.GroupStats{gs("00g1aaaaaaaaaaaaaaaa", "A", i32(0)), gs("00g1aaaaaaaaaaaaaaaa", "B", i32(0))}},
		"unsafe id":  {Groups: []okta.GroupStats{gs("00g1/../x", "A", i32(0))}},
		"bad next":   {NextAfter: "has space", Groups: []okta.GroupStats{gs("00g1aaaaaaaaaaaaaaaa", "A", i32(0))}},
		"over limit": {Groups: []okta.GroupStats{gs("00g1aaaaaaaaaaaaaaaa", "A", i32(0)), gs("00g2aaaaaaaaaaaaaaaa", "B", i32(0))}},
	}
	for name, p := range bad {
		args := []string{"group", "empty", "-o", "json"}
		if name == "over limit" {
			args = append(args, "--limit", "1")
		}
		code, out, _ := runCLI(t, depsWith(validEnv, &fakeReader{groupStats: map[string]okta.GroupStatsPage{"": p}}), args...)
		env := decodeEnvelope(t, out)
		if code != exitError || env.OK || env.Error == nil || env.Result != nil {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	for _, mode := range []string{"text", "csv"} {
		r := &fakeReader{err: errors.New("boom")}
		code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "empty", "-o", mode)
		if code != exitError || strings.Contains(out, "id,name") || strings.Contains(out, "Scanned") {
			t.Errorf("%s: %d %q", mode, code, out)
		}
	}
}

func TestGroupEmptyHelpStatesLimits(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(emptyEnv, nil), "group", "empty", "--help")
	if code != exitOK {
		t.Fatal(code)
	}
	for _, w := range []string{"zero users", "not proof", "safe to delete", "lag", "caller", "--limit", "1..200", "default 50", "--after", "truncated"} {
		if !strings.Contains(out, w) {
			t.Errorf("help lacks %q", w)
		}
	}
}
