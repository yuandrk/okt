package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

type groupDiffEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		GroupA      okta.GroupRef   `json:"group_a"`
		GroupB      okta.GroupRef   `json:"group_b"`
		OnlyA       json.RawMessage `json:"only_a"`
		OnlyB       json.RawMessage `json:"only_b"`
		CommonCount int             `json:"common_count"`
	} `json:"result"`
	Error *struct {
		Code string `json:"code"`
	} `json:"error"`
}

func runGroupDiff(t *testing.T, r okta.Reader, args ...string) (int, groupDiffEnv, string, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), append([]string{"group", "diff"}, args...)...)
	var env groupDiffEnv
	if strings.HasPrefix(strings.TrimSpace(stdout), "{") {
		if err := json.Unmarshal([]byte(stdout), &env); err != nil {
			t.Fatalf("bad JSON: %v\n%s", err, stdout)
		}
	}
	return code, env, stdout, stderr
}

func pad(s string) string { return (s + "xxxxxxxxxxxxxxxxxxxx")[:20] }

// compactGroupDiffJSON removes the indentation of a pretty-printed JSON fragment.
func compactGroupDiffJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		t.Fatalf("bad JSON %s: %v", raw, err)
	}
	return b.String()
}

func diffWorld() *fakeReader {
	r := groupReader()
	r.grpMembers[opsID] = []okta.GroupMember{
		{ID: "00u2", Login: "bob@example.com", Status: "SUSPENDED"},
		{ID: "00u9", Login: "zed@example.com", Status: "ACTIVE"},
	}
	return r
}

func TestGroupDiffByIDAndName(t *testing.T) {
	for _, refs := range [][]string{{adminsID, opsID}, {"Admins", opsID}, {"admins", opsID}} {
		r := diffWorld()
		code, env, stdout, _ := runGroupDiff(t, r, refs[0], refs[1], "-o", "json")
		if code != exitOK || !env.OK {
			t.Fatalf("%v: code=%d %s", refs, code, stdout)
		}
		if env.Result.GroupA.ID != adminsID || env.Result.GroupB.ID != opsID || env.Result.CommonCount != 1 {
			t.Errorf("%v: %+v", refs, env.Result)
		}
		if got := compactGroupDiffJSON(t, env.Result.OnlyA); got != `[{"id":"00u1","login":"alice@example.com"},{"id":"00u3","login":"carol@example.com"}]` {
			t.Errorf("only_a = %s", got)
		}
		if got := compactGroupDiffJSON(t, env.Result.OnlyB); got != `[{"id":"00u9","login":"zed@example.com"}]` {
			t.Errorf("only_b = %s", got)
		}
		if strings.Contains(stdout, "status") || strings.Contains(stdout, "SUSPENDED") {
			t.Errorf("status leaked: %s", stdout)
		}
	}
}

func TestGroupDiffDifferentIsExitZeroAndEmptyListsAreNotNull(t *testing.T) {
	r := diffWorld()
	code, env, stdout, _ := runGroupDiff(t, r, adminsID, emptyGrpID, "-o", "json")
	if code != exitOK || compactGroupDiffJSON(t, env.Result.OnlyB) != "[]" || env.Result.CommonCount != 0 || !strings.Contains(stdout, `"only_b": []`) {
		t.Fatalf("code=%d %s", code, stdout)
	}
	code, env, _, _ = runGroupDiff(t, r, emptyGrpID, emptyGrpID, "-o", "json")
	if code != exitOK || compactGroupDiffJSON(t, env.Result.OnlyA) != "[]" || compactGroupDiffJSON(t, env.Result.OnlyB) != "[]" {
		t.Fatalf("empty/empty: %d %+v", code, env.Result)
	}
}

func TestGroupDiffTextOutput(t *testing.T) {
	code, _, stdout, _ := runGroupDiff(t, diffWorld(), "Admins", opsID)
	if code != exitOK {
		t.Fatalf("code %d", code)
	}
	for _, want := range []string{"A: Admins (" + adminsID + ")", "B: Ops (" + opsID + ")", "Only A: 2", "  - alice@example.com (00u1)", "Only B: 1", "In both: 1", "not atomic", "not effective access"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in\n%s", want, stdout)
		}
	}
}

func TestGroupDiffSameGroupReadsOnce(t *testing.T) {
	for _, args := range [][]string{{adminsID, adminsID}, {"Admins", "Admins"}, {"Admins", "ADMINS"}, {adminsID, "Admins"}} {
		r := diffWorld()
		code, env, stdout, _ := runGroupDiff(t, r, append(args, "-o", "json")...)
		if code != exitOK || env.Result.CommonCount != 3 || compactGroupDiffJSON(t, env.Result.OnlyA) != "[]" || compactGroupDiffJSON(t, env.Result.OnlyB) != "[]" {
			t.Fatalf("%v: %d %s", args, code, stdout)
		}
		if r.memberCalls != 1 {
			t.Errorf("%v: %d membership reads, want 1", args, r.memberCalls)
		}
	}
	r := diffWorld()
	runGroupDiff(t, r, "Admins", "Admins", "-o", "json")
	if r.groupLists != 1 {
		t.Errorf("same literal ref: %d name lookups, want 1", r.groupLists)
	}
	r = diffWorld()
	runGroupDiff(t, r, adminsID, adminsID, "-o", "json")
	if r.groupGets != 1 {
		t.Errorf("same literal ID: %d lookups, want 1", r.groupGets)
	}
}

func TestGroupDiffAmbiguousAndNotFound(t *testing.T) {
	for _, tc := range []struct{ a, b, code string }{{"Ops", "Admins", "AMBIGUOUS"}, {"Admins", "ops", "AMBIGUOUS"}, {"Adm", "Admins", "AMBIGUOUS"}, {"Nope", "Admins", "NOT_FOUND"}, {adminsID, "00gdoesnotexist000000", "NOT_FOUND"}} {
		r := diffWorld()
		code, env, stdout, _ := runGroupDiff(t, r, tc.a, tc.b, "-o", "json")
		if code != exitError || env.OK || env.Error == nil || env.Error.Code != tc.code || env.Result.CommonCount != 0 || r.memberCalls != 0 {
			t.Errorf("%v: code=%d reads=%d %s", tc, code, r.memberCalls, stdout)
		}
	}
}

func TestGroupDiffUnsafeAndBlankRefsFailBeforeIO(t *testing.T) {
	bad := []string{"", "   ", " Admins", "Admins ", "Adm\x00ins", "Adm\nins", "Adm\u202eins", "\xff\xfe", strings.Repeat("x", 300),
		pad("00g/../users/"), pad("00g1?x=1&y="), pad("00g1%2e%2e/"), pad("00g1 "), pad("00g\\..\\users\\"), pad("00g1#frag")}
	for _, ref := range bad {
		for _, args := range [][]string{{ref, "Admins"}, {"Admins", ref}} {
			r := diffWorld()
			code, _, stdout, stderr := runGroupDiff(t, r, append(args, "-o", "json")...)
			if code != exitError || r.groupGets+r.groupLists+r.memberCalls != 0 {
				t.Errorf("%q: code=%d io=%d/%d/%d\n%s%s", ref, code, r.groupGets, r.groupLists, r.memberCalls, stdout, stderr)
			}
		}
	}
	// A legitimate name may contain slashes and still resolves by name.
	r := diffWorld()
	r.grpList = append(r.grpList, okta.GroupRef{ID: "00g1slash000000000006", Name: "Eng/Platform", Type: "OKTA_GROUP"})
	code, env, stdout, _ := runGroupDiff(t, r, "Eng/Platform", "Admins", "-o", "json")
	if code != exitOK || env.Result.GroupA.Name != "Eng/Platform" || r.groupLists != 2 {
		t.Fatalf("slash name: %d lookups=%d %s", code, r.groupLists, stdout)
	}
}

// groupDiffReader overrides lookups and membership reads of the fake world.
type groupDiffReader struct {
	*fakeReader
	get     func(id string) (okta.GroupRef, error)
	members func(id string) (okta.GroupMembers, error)
}

func (g groupDiffReader) GetGroup(ctx context.Context, id string) (okta.GroupRef, error) {
	if g.get != nil {
		return g.get(id)
	}
	return g.fakeReader.GetGroup(ctx, id)
}

func (g groupDiffReader) ListGroupMembers(ctx context.Context, id string, max int) (okta.GroupMembers, error) {
	if g.members != nil {
		g.fakeReader.memberCalls++
		return g.members(id)
	}
	return g.fakeReader.ListGroupMembers(ctx, id, max)
}

func TestGroupDiffFailsClosed(t *testing.T) {
	ok := func(ms ...okta.GroupMember) func(string) (okta.GroupMembers, error) {
		return func(string) (okta.GroupMembers, error) { return okta.GroupMembers{Members: ms}, nil }
	}
	good := okta.GroupMember{ID: "00u1", Login: "a@example.com"}
	big := make([]okta.GroupMember, 10001)
	for i := range big {
		big[i] = okta.GroupMember{ID: fmt.Sprintf("00u%d", i), Login: fmt.Sprintf("u%d@example.com", i)}
	}
	tests := map[string]struct {
		r    groupDiffReader
		code string
	}{
		"more": {groupDiffReader{members: func(string) (okta.GroupMembers, error) {
			return okta.GroupMembers{Members: []okta.GroupMember{good}, More: true}, nil
		}}, "GROUP_TOO_LARGE"},
		"cap exceeded": {groupDiffReader{members: ok(big...)}, "GROUP_TOO_LARGE"},
		"continuation": {groupDiffReader{members: func(string) (okta.GroupMembers, error) {
			return okta.GroupMembers{Members: []okta.GroupMember{good}, NextCursor: "5"}, nil
		}}, "OKTA_API_ERROR"},
		"duplicate ids": {groupDiffReader{members: ok(good, okta.GroupMember{ID: "00u1", Login: "other@example.com"})}, "OKTA_API_ERROR"},
		"empty id":      {groupDiffReader{members: ok(okta.GroupMember{Login: "a@example.com"})}, "OKTA_API_ERROR"},
		"padded id":     {groupDiffReader{members: ok(okta.GroupMember{ID: " 00u1", Login: "a@example.com"})}, "OKTA_API_ERROR"},
		"control id":    {groupDiffReader{members: ok(okta.GroupMember{ID: "00u\n1", Login: "a@example.com"})}, "OKTA_API_ERROR"},
		"slash id":      {groupDiffReader{members: ok(okta.GroupMember{ID: "00u/1", Login: "a@example.com"})}, "OKTA_API_ERROR"},
		"read error": {groupDiffReader{members: func(string) (okta.GroupMembers, error) {
			return okta.GroupMembers{}, fmt.Errorf("boom: %w", okta.ErrAPI)
		}}, "OKTA_API_ERROR"},
		"forbidden":       {groupDiffReader{members: func(string) (okta.GroupMembers, error) { return okta.GroupMembers{}, okta.ErrForbidden }}, "FORBIDDEN"},
		"mismatched ID":   {groupDiffReader{get: func(string) (okta.GroupRef, error) { return okta.GroupRef{ID: opsID, Name: "Admins"}, nil }}, "OKTA_API_ERROR"},
		"malformed group": {groupDiffReader{get: func(string) (okta.GroupRef, error) { return okta.GroupRef{ID: "00g/../x", Name: "Admins"}, nil }}, "OKTA_API_ERROR"},
		"empty group ID":  {groupDiffReader{get: func(string) (okta.GroupRef, error) { return okta.GroupRef{Name: "Admins"}, nil }}, "OKTA_API_ERROR"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tc.r.fakeReader = diffWorld()
			code, env, stdout, _ := runGroupDiff(t, tc.r, adminsID, opsID, "-o", "json")
			if code != exitError || env.OK || env.Error == nil || env.Error.Code != tc.code || strings.Contains(stdout, `"group_a"`) || strings.Contains(stdout, "only_a") {
				t.Fatalf("code=%d want %s\n%s", code, tc.code, stdout)
			}
		})
	}
	// Only the second membership is bad: still no partial result.
	r := groupDiffReader{fakeReader: diffWorld(), members: func(id string) (okta.GroupMembers, error) {
		if id == opsID {
			return okta.GroupMembers{}, errors.New("second read failed")
		}
		return okta.GroupMembers{Members: []okta.GroupMember{good}}, nil
	}}
	code, env, stdout, _ := runGroupDiff(t, r, adminsID, opsID, "-o", "json")
	if code != exitError || env.OK || strings.Contains(stdout, "only_a") {
		t.Fatalf("second read: %d %s", code, stdout)
	}
	// Exactly 10000 members is allowed and requested with the shared cap.
	r = groupDiffReader{fakeReader: diffWorld(), members: ok(big[:10000]...)}
	code, env, _, _ = runGroupDiff(t, r, adminsID, adminsID, "-o", "json")
	if code != exitOK || env.Result.CommonCount != 10000 {
		t.Fatalf("10000 members: %d %+v", code, env.Result)
	}
}

func TestGroupDiffRequestsTheSnapshotCap(t *testing.T) {
	r := diffWorld()
	runGroupDiff(t, r, adminsID, opsID, "-o", "json")
	if r.memberMax != maxSnapshotMembers {
		t.Errorf("max = %d, want %d", r.memberMax, maxSnapshotMembers)
	}
}

func TestGroupDiffComparesByIDNotLogin(t *testing.T) {
	r := diffWorld()
	// Same login, different IDs: two different members. Same ID, changed login: one.
	r.grpMembers[adminsID] = []okta.GroupMember{{ID: "00u1", Login: "same@example.com"}, {ID: "00u5", Login: "old@example.com"}}
	r.grpMembers[opsID] = []okta.GroupMember{{ID: "00u2", Login: "same@example.com"}, {ID: "00u5", Login: "new@example.com"}}
	code, env, stdout, _ := runGroupDiff(t, r, adminsID, opsID, "-o", "json")
	if code != exitOK || env.Result.CommonCount != 1 ||
		compactGroupDiffJSON(t, env.Result.OnlyA) != `[{"id":"00u1","login":"same@example.com"}]` ||
		compactGroupDiffJSON(t, env.Result.OnlyB) != `[{"id":"00u2","login":"same@example.com"}]` {
		t.Fatalf("%d %s", code, stdout)
	}
	if strings.Contains(stdout, "old@example.com") || strings.Contains(stdout, "new@example.com") {
		t.Errorf("common member must not be listed: %s", stdout)
	}
}

func TestGroupDiffSortedByIDAndTextSanitized(t *testing.T) {
	r := diffWorld()
	r.grpMembers[adminsID] = []okta.GroupMember{{ID: "00uC", Login: "a"}, {ID: "00uA", Login: "z"}, {ID: "00uB", Login: "m\x1b[31m"}}
	r.grpMembers[opsID] = nil
	code, env, _, _ := runGroupDiff(t, r, adminsID, opsID, "-o", "json")
	if code != exitOK || !strings.HasPrefix(compactGroupDiffJSON(t, env.Result.OnlyA), `[{"id":"00uA"`) || !strings.Contains(compactGroupDiffJSON(t, env.Result.OnlyA), `"00uB"`) {
		t.Fatalf("%d %s", code, env.Result.OnlyA)
	}
	_, _, stdout, _ := runGroupDiff(t, r, adminsID, opsID)
	if strings.Contains(stdout, "\x1b") || strings.Index(stdout, "00uA") > strings.Index(stdout, "00uC") {
		t.Errorf("unsanitized or unsorted text:\n%q", stdout)
	}
}

func TestGroupDiffUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {adminsID}, {adminsID, opsID, "extra"}} {
		code, _, _, _ := runGroupDiff(t, diffWorld(), args...)
		if code != exitError {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestGroupDiffHelpStatesLimits(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "group", "diff", "--help")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	stdout = strings.Join(strings.Fields(stdout), " ")
	for _, want := range []string{"visible", "not an atomic", "not effective access", "GROUP_TOO_LARGE", "10000", "user ID", "no partial result"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help lacks %q", want)
		}
	}
}
