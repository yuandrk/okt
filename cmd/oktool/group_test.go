package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/snapshot"
)

const (
	adminsID   = "00g1admins0000000001"
	adminsXID  = "00g1adminsx000000002"
	opsID      = "00g1ops0000000000003"
	dupOpsID   = "00g1opsdup0000000004"
	emptyGrpID = "00g1empty00000000005"
)

func groupReader() *fakeReader {
	return &fakeReader{
		grpList: []okta.GroupRef{
			{ID: adminsID, Name: "Admins", Type: "OKTA_GROUP"},
			{ID: adminsXID, Name: "Admins-Extended", Type: "OKTA_GROUP"},
			{ID: opsID, Name: "Ops", Type: "OKTA_GROUP"},
			{ID: dupOpsID, Name: "ops", Type: "APP_GROUP"},
			{ID: emptyGrpID, Name: "Empty", Type: "OKTA_GROUP"},
		},
		grpMembers: map[string][]okta.GroupMember{
			adminsID: {
				{ID: "00u3", Login: "carol@example.com", Status: "ACTIVE"},
				{ID: "00u1", Login: "alice@example.com", Status: "ACTIVE"},
				{ID: "00u2", Login: "bob@example.com", Status: "SUSPENDED"},
			},
		},
	}
}

type membersEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		Group      okta.GroupRef      `json:"group"`
		Members    []okta.GroupMember `json:"members"`
		Truncated  bool               `json:"truncated"`
		Total      *int32             `json:"total"`
		NextCursor string             `json:"next_cursor"`
	} `json:"result"`
	Error *struct {
		Code    string `json:"code"`
		Details struct {
			Candidates []okta.GroupRef `json:"candidates"`
		} `json:"details"`
	} `json:"error"`
}

func groupMembers(t *testing.T, r okta.Reader, args ...string) (int, membersEnv, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), append([]string{"group", "members"}, args...)...)
	var env membersEnv
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("bad JSON: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	return code, env, stderr
}

func TestGroupMembersByIDAndName(t *testing.T) {
	for _, ref := range []string{adminsID, "Admins", "aDMINS"} {
		r := groupReader()
		code, env, _ := groupMembers(t, r, ref, "-o", "json")
		if code != exitOK || !env.OK || env.Result.Group.ID != adminsID || env.Result.Group.Type != "OKTA_GROUP" {
			t.Fatalf("%q: code=%d env=%+v", ref, code, env)
		}
		var logins []string
		for _, m := range env.Result.Members {
			logins = append(logins, m.Login)
		}
		if strings.Join(logins, ",") != "alice@example.com,bob@example.com,carol@example.com" {
			t.Errorf("%q: not sorted by login: %v", ref, logins)
		}
		if env.Result.Truncated || r.memberMax != 20 {
			t.Errorf("%q: truncated=%v max=%d", ref, env.Result.Truncated, r.memberMax)
		}
		if looksLikeGroupID(ref) && (r.groupGets != 1 || r.groupLists != 0) {
			t.Errorf("ID must use GetGroup only: get=%d list=%d", r.groupGets, r.groupLists)
		}
		if !looksLikeGroupID(ref) && r.groupGets != 0 {
			t.Errorf("name must not use GetGroup")
		}
	}
}

func TestGroupMembersLimitTruncatedAndEmpty(t *testing.T) {
	r := groupReader()
	code, env, _ := groupMembers(t, r, "Admins", "--limit", "2", "-o", "json")
	if code != exitOK || !env.Result.Truncated || len(env.Result.Members) != 2 || r.memberMax != 2 {
		t.Errorf("code=%d env=%+v max=%d", code, env.Result, r.memberMax)
	}
	if env.Result.Total == nil || *env.Result.Total != 3 || env.Result.NextCursor != "2" {
		t.Fatalf("wrong count or cursor: %+v", env.Result)
	}
	code, page, _ := groupMembers(t, r, "Admins", "--limit", "2", "--after", env.Result.NextCursor, "-o", "json")
	if code != exitOK || page.Result.Truncated || page.Result.NextCursor != "" || len(page.Result.Members) != 1 || page.Result.Members[0].ID != "00u2" {
		t.Fatalf("resume: %d %+v", code, page.Result)
	}
	_, stdout, _ := runCLI(t, depsWith(validEnv, groupReader()), "group", "members", "Empty", "-o", "json")
	if !strings.Contains(compactJSON(stdout), `"total":null`) {
		t.Fatalf("missing stats must be null: %s", stdout)
	}
	if !strings.Contains(stdout, `"members":[]`) && !strings.Contains(compactJSON(stdout), `"members":[]`) {
		t.Errorf("empty group must encode members as []: %s", stdout)
	}
}

func compactJSON(s string) string { return strings.NewReplacer(" ", "", "\n", "").Replace(s) }

func TestGroupMembersLimitValidation(t *testing.T) {
	for _, l := range []string{"0", "-1", "1001"} {
		r := groupReader()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "group", "members", "Admins", "--limit", l, "-o", "json")
		if code != exitError || errCode(t, stdout) != codeUsage || r.groupLists+r.groupGets+r.memberCalls != 0 {
			t.Errorf("limit %s: code=%d %s", l, code, stdout)
		}
	}
	if code, _, _ := groupMembers(t, groupReader(), "Admins", "--limit", "1000", "-o", "json"); code != exitOK {
		t.Error("limit 1000 must be accepted")
	}
}

func TestGroupMembersResolutionErrors(t *testing.T) {
	cases := []struct {
		name, ref, code string
		cands           int
	}{
		{"several exact", "ops", codeAmbiguous, 2},
		{"prefix only", "Admin", codeAmbiguous, 2},
		{"not found", "Nope", codeNotFound, 0},
		{"unknown ID", "00g1unknown000000009", codeNotFound, 0},
	}
	for _, c := range cases {
		r := groupReader()
		code, env, _ := groupMembers(t, r, c.ref, "-o", "json")
		if code != exitError || env.Error == nil || env.Error.Code != c.code || len(env.Error.Details.Candidates) != c.cands || r.memberCalls != 0 {
			t.Errorf("%s: code=%d env=%+v", c.name, code, env)
		}
	}
	for _, ref := range []string{"", "   "} {
		r := groupReader()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "group", "members", ref, "-o", "json")
		if code != exitError || errCode(t, stdout) != codeUsage || r.groupLists+r.groupGets != 0 {
			t.Errorf("blank %q: code=%d %s lists=%d", ref, code, stdout, r.groupLists)
		}
	}
}

func TestGroupFixtureIDsAreValid(t *testing.T) {
	for _, id := range []string{adminsID, adminsXID, opsID, dupOpsID, emptyGrpID, "00g1unknown000000009"} {
		if !looksLikeGroupID(id) {
			t.Errorf("%q is not a valid 20-char group ID", id)
		}
	}
	// Unknown ID: GetGroup -> NOT_FOUND, no member read.
	r := groupReader()
	code, env, _ := groupMembers(t, r, "00g1unknown000000009", "-o", "json")
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound || r.groupGets != 1 || r.groupLists != 0 || r.memberCalls != 0 {
		t.Errorf("code=%d env=%+v gets=%d lists=%d", code, env.Error, r.groupGets, r.groupLists)
	}
}

func TestGroupMembersAPIErrorFailsClosed(t *testing.T) {
	r := groupReader()
	r.grpErr = errors.Join(okta.ErrAPI, errors.New("boom"))
	code, env, _ := groupMembers(t, r, adminsID, "-o", "json")
	if code != exitError || env.Error == nil || env.Error.Code != codeOktaAPI || len(env.Result.Members) != 0 {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestGroupMembersText(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, groupReader()), "group", "members", "Admins", "--limit", "2")
	if code != exitOK || !strings.Contains(out, "Group: Admins (") || !strings.Contains(out, "alice@example.com") || !strings.Contains(out, "Truncated") {
		t.Errorf("code=%d\n%s", code, out)
	}
	if strings.Contains(out, "bob") {
		t.Errorf("limit not applied:\n%s", out)
	}
}

func TestGroupMembersSnapshotBytes(t *testing.T) {
	want, err := snapshot.Marshal(adminsID, []string{"00u1", "00u2", "00u3"})
	if err != nil {
		t.Fatal(err)
	}
	var first string
	for i, args := range [][]string{
		{"group", "members", adminsID, "--snapshot"},
		{"group", "members", "Admins", "--snapshot", "-o", "json"},
		{"group", "members", "Admins", "--snapshot", "--limit", "1"}, // --limit ignored
	} {
		r := groupReader()
		code, stdout, stderr := runCLI(t, depsWith(validEnv, r), args...)
		if code != exitOK || stdout != string(want) || stderr != "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
		if r.memberMax != maxSnapshotMembers {
			t.Errorf("snapshot must read up to the cap, got %d", r.memberMax)
		}
		if i == 0 {
			first = stdout
		} else if stdout != first {
			t.Errorf("snapshot differs across runs")
		}
	}
}

func TestGroupMembersSnapshotErrorsLeaveStdoutEmpty(t *testing.T) {
	big := groupReader()
	for i := 0; i <= maxSnapshotMembers; i++ {
		big.grpMembers[opsID] = append(big.grpMembers[opsID], okta.GroupMember{ID: "u" + itoa(i), Login: "x"})
	}
	apiErr := groupReader()
	apiErr.grpErr = okta.ErrAPI
	badMember := groupReader()
	badMember.grpMembers[adminsID] = append(badMember.grpMembers[adminsID], okta.GroupMember{ID: ""})

	cases := []struct {
		name string
		r    *fakeReader
		args []string
		want string
	}{
		{"too large", big, []string{"group", "members", opsID, "--snapshot", "-o", "json"}, "GROUP_TOO_LARGE"},
		{"api error", apiErr, []string{"group", "members", adminsID, "--snapshot", "-o", "json"}, "OKTA_API_ERROR"},
		{"not found", groupReader(), []string{"group", "members", "Nope", "--snapshot", "-o", "json"}, "NOT_FOUND"},
		{"ambiguous", groupReader(), []string{"group", "members", "ops", "--snapshot", "-o", "json"}, "AMBIGUOUS"},
		{"malformed member", badMember, []string{"group", "members", adminsID, "--snapshot"}, "OKTA_API_ERROR"},
		{"blank", groupReader(), []string{"group", "members", " ", "--snapshot", "-o", "json"}, "USAGE"},
		{"usage: extra flag", groupReader(), []string{"group", "members", "a", "--snapshot", "--nope", "-o", "json"}, "USAGE"},
		{"unparsable snapshot spelling", groupReader(), []string{"group", "members", "Admins", "--snapshot=yes", "-o", "json"}, "USAGE"},
		{"missing config", nil, []string{"group", "members", "Admins", "--snapshot", "-o", "json"}, "MISSING_CONFIG"},
	}
	for _, c := range cases {
		d := depsWith(validEnv, c.r)
		if c.r == nil {
			d = depsWith(emptyEnv, nil)
		}
		code, stdout, stderr := runCLI(t, d, c.args...)
		if code != exitError || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", c.name, code, stdout, stderr)
		}
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestGroupMembersDescribeAndReadOnly(t *testing.T) {
	d := testDescribe()
	var found bool
	for _, c := range d.Commands {
		if c.Command != "group members" {
			continue
		}
		found = true
		flags := map[string]string{}
		for _, f := range c.Flags {
			flags[f.Name] = f.Type + "=" + f.Default
		}
		if !c.ReadOnly || flags["limit"] != "int=20" || flags["after"] != "string=" || flags["user"] != "string=" || flags["snapshot"] != "bool=false" {
			t.Errorf("describe: %+v flags=%v", c, flags)
		}
	}
	for _, c := range d.Commands {
		if c.Command == "group members" {
			for _, f := range c.Flags {
				if f.Name == "snapshot" && (!strings.Contains(f.Usage, "ignores --output") || !strings.Contains(f.Usage, "not the JSON envelope") || !strings.Contains(f.Usage, "stderr")) {
					t.Errorf("snapshot usage incomplete: %q", f.Usage)
				}
			}
		}
	}
	if !found {
		t.Fatal("group members missing from describe")
	}
	if !strings.Contains(strings.Join(d.AuthModes[0].Commands, ","), "group members") || !strings.Contains(strings.Join(d.AuthModes[1].Commands, ","), "group members") {
		t.Errorf("auth modes: %+v", d.AuthModes)
	}
}

func TestGroupTooLargeIsDistinctCode(t *testing.T) {
	e := classify(fmtWrap(okta.ErrGroupTooLarge))
	if e.Code != codeGroupTooLarge || !strings.Contains(e.Hint, "not an outage") || strings.Contains(e.Hint, "Retry later") {
		t.Errorf("%+v", e)
	}
	found := false
	for _, s := range errorSpecs {
		found = found || s.Code == "GROUP_TOO_LARGE"
	}
	if !found {
		t.Error("GROUP_TOO_LARGE missing from describe error codes")
	}
	if classify(okta.ErrAPI).Code != codeOktaAPI {
		t.Error("plain ErrAPI must stay OKTA_API_ERROR")
	}
}

func fmtWrap(err error) error { return errors.Join(errors.New("ctx"), err) }

func TestArgsWantSnapshotExplicitFalse(t *testing.T) {
	for args, want := range map[string]bool{
		"group members X --snapshot":       true,
		"group members X --snapshot=yes":   true,
		"group members X --snapshot=true":  true,
		"group members X --snapshot=false": false,
		"group members X --snapshot=0":     false,
		"group members X --snapshot=F":     false,
		"user get X --snapshot":            false,
		"group members X -- --snapshot":    false,
	} {
		argv := strings.Fields(args)
		root := newRootCmd(&rootOptions{})
		cmd, _, err := root.Find(argv[:2])
		if err != nil {
			t.Fatal(err)
		}
		if _, got := requestedRouting(cmd.Flags(), argv, outputJSON); got != want {
			t.Errorf("%q = %v, want %v", args, got, want)
		}
	}
}

func (f *fakeReader) GetGroupMemberTotal(_ context.Context, id string) (*int32, error) {
	ms, reported := f.grpMembers[id]
	if !reported {
		return nil, nil
	}
	n := int32(len(ms))
	return &n, f.grpErr
}
func (f *fakeReader) GetGroupMemberMatch(_ context.Context, id, user string) (*okta.GroupMember, error) {
	for _, m := range f.grpMembers[id] {
		if m.ID == user || strings.EqualFold(m.Login, user) {
			return &m, f.grpErr
		}
	}
	return nil, f.grpErr
}
func (f *fakeReader) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	f.memberCalls++
	f.memberMax = max
	start := 0
	var err error
	if after != "" {
		start, err = strconv.Atoi(after)
	}
	ms := f.grpMembers[id]
	if err != nil || start < 0 || start > len(ms) {
		return okta.GroupMembers{}, okta.ErrAPI
	}
	end := min(start+max, len(ms))
	page := append([]okta.GroupMember(nil), ms[start:end]...)
	sort.Slice(page, func(i, j int) bool {
		a, b := page[i], page[j]
		return a.Login < b.Login || (a.Login == b.Login && a.ID < b.ID)
	})
	res := okta.GroupMembers{Members: page, More: end < len(ms)}
	if res.More {
		res.NextCursor = strconv.Itoa(end)
	}
	return res, f.grpErr
}

func TestGroupMemberFlagConflicts(t *testing.T) {
	for _, flags := range [][]string{{"--user", "a", "--after", "c"}, {"--user", "a", "--limit", "20"}, {"--user", "a", "--snapshot"}, {"--after", "c", "--snapshot"}, {"--after", ""}, {"--user", ""}, {"--after", "c\x1b"}, {"--user", "x\n"}} {
		r := groupReader()
		code, out, stderr := runCLI(t, depsWith(validEnv, r), append([]string{"group", "members", adminsID, "-o", "json"}, flags...)...)
		if code != exitError || !strings.Contains(out+stderr, codeUsage) || r.groupGets+r.groupLists != 0 || strings.Contains(out+stderr, "\x1b") {
			t.Errorf("%q: code=%d %q %q", flags, code, out, stderr)
		}
		if strings.Contains(strings.Join(flags, " "), "--snapshot") && out != "" {
			t.Fatalf("snapshot stdout: %q", out)
		}
	}
}
func TestGroupMemberSearchCLI(t *testing.T) {
	for _, tc := range []struct {
		group, user, want string
		code              int
	}{{adminsID, "ALICE@example.com", `"membership":"matched","member":`, exitOK}, {adminsID, "other", `"membership":"not_reported"`, exitOK}, {dupOpsID, "other", "APP_GROUP", exitError}} {
		r := groupReader()
		code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "members", tc.group, "--user", tc.user, "-o", "json")
		if code != tc.code || !strings.Contains(compactJSON(out), tc.want) || strings.Contains(out, `"members"`) || r.memberCalls != 0 {
			t.Errorf("%q: %d %s list calls=%d", tc.user, code, out, r.memberCalls)
		}
	}
}

func TestSnapshotErrorRoutingConsumedValues(t *testing.T) {
	for _, tc := range []struct {
		flags    []string
		snapshot bool
	}{
		{[]string{"--snapshot", "--after", "--snapshot=false"}, true},
		{[]string{"--limit=bad", "--snapshot", "-ho", "--snapshot=false", "-hojson", "--help=false"}, true},
		{[]string{"--snapshot=yes", "--snapshot=false"}, true},
		{[]string{"--bad", "--snapshot", "--after", "--snapshot=false"}, true},
		{[]string{"--snapshot", "--bad", "--after", "--snapshot=false"}, true},
		{[]string{"--snapshot", "--snapshot=false", "--bad"}, false},
		{[]string{"--bad", "--after", "--snapshot"}, false},
	} {
		r := groupReader()
		args := append([]string{"group", "members", adminsID, "-o", "json"}, tc.flags...)
		code, out, stderr := runCLI(t, depsWith(validEnv, r), args...)
		if code != exitError || (out == "") != tc.snapshot || strings.Contains(stderr, "Error [USAGE]") != tc.snapshot || (!tc.snapshot && errCode(t, out) != codeUsage) || r.groupGets != 0 {
			t.Fatalf("%q: code=%d stdout=%q stderr=%q", args, code, out, stderr)
		}
	}
}

type groupFixtureTransport http.HandlerFunc

func (f groupFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rw := httptest.NewRecorder()
	rw.Header().Set("Content-Type", "application/json")
	f(rw, req)
	return rw.Result(), nil
}
func TestSDKGroupSnapshotSparseAndUnicode(t *testing.T) {
	const name = "Ops\u00a0東京"
	calls := 0
	c := &http.Client{Transport: groupFixtureTransport(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/api/v1/groups":
			if r.URL.Query().Get("q") != name {
				t.Error("group lookup changed the name")
			}
			fmt.Fprintf(w, `[{"id":%q,"profile":{"name":%q},"type":"OKTA_GROUP"}]`, adminsID, name)
		case "/api/v1/groups/" + adminsID + "/users":
			fmt.Fprint(w, `[{"id":"u2"},{"id":"u1","profile":{"login":"left\u001b[2J"},"status":"with\nnewline"}]`)
		default:
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(500)
		}
	})}
	reader, err := okta.NewSDKReader("https://fixture.okta.invalid", "synthetic", okta.Options{HTTPClient: c, NoRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	code, out, stderr := runCLI(t, depsWith(validEnv, reader), "group", "members", name, "--snapshot")
	want, err := snapshot.Marshal(adminsID, []string{"u1", "u2"})
	if err != nil || calls != 2 || code != exitOK || stderr != "" || out != string(want) {
		t.Fatalf("calls=%d code=%d stdout=%q stderr=%q", calls, code, out, stderr)
	}
}

// Round-trip an opaque cursor, including characters that would be significant
// to a shell. The shell's --after="$cursor" becomes a single argv element.
func TestSDKGroupEmptyPageResumeAndSafeText(t *testing.T) {
	const token = `--snapshot=false +/%$()`
	const name = "Ops\u00a0東京"
	memberCalls := 0
	client := &http.Client{Transport: groupFixtureTransport(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/groups/" + adminsID:
			fmt.Fprintf(w, `{"id":%q,"profile":{"name":%q}}`, adminsID, name)
		case "/api/v1/groups":
			fmt.Fprintf(w, `[{"id":%q}]`, adminsID)
		case "/api/v1/groups/" + adminsID + "/users":
			memberCalls++
			q := r.URL.Query()
			if q.Get("limit") != "20" {
				t.Errorf("limit: %s", r.URL)
			}
			switch memberCalls {
			case 1:
				w.Header().Set("Link", `<https://not-followed.invalid/x?after=`+url.QueryEscape(token)+`>; rel="next"`)
				fmt.Fprint(w, `[]`)
			case 2:
				if q.Get("after") != token {
					t.Errorf("wrong cursor: %q", q.Get("after"))
				}
				fmt.Fprint(w, `[{"id":"u1","profile":{"login":"x\u001b[2J"},"status":"a\nb"}]`)
			default:
				t.Error("unexpected page")
				w.WriteHeader(500)
			}
		default:
			t.Errorf("unexpected path %v", r.URL)
			w.WriteHeader(500)
		}
	})}
	reader, err := okta.NewSDKReader("https://fixture.okta.invalid", "synthetic", okta.Options{HTTPClient: client, NoRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	code, env, stderr := groupMembers(t, reader, adminsID, "-o", "json")
	if code != exitOK || stderr != "" || !env.Result.Truncated || env.Result.NextCursor != token || env.Result.Members == nil || len(env.Result.Members) != 0 || memberCalls != 1 {
		t.Fatalf("page=%+v code=%d stderr=%q", env.Result, code, stderr)
	}
	code, out, stderr := runCLI(t, depsWith(validEnv, reader), "group", "members", adminsID, "--after="+env.Result.NextCursor)
	if code != exitOK || stderr != "" || memberCalls != 2 || !strings.Contains(out, name) || !strings.Contains(out, `\x1b`) || strings.ContainsAny(out, "\x1b") || strings.Contains(out, "a\nb") {
		t.Fatalf("page=%q code=%d stderr=%q", out, code, stderr)
	}
}
