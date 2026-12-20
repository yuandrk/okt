package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

type peersJSON struct {
	OK     bool            `json:"ok"`
	Result userPeersResult `json:"result"`
	Error  *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// peersProbe records the arguments of every group and member read.
type peersProbe struct {
	*fakeReader
	groupCalls  []string // "id|after|limit"
	memberCalls []string // "id|after|max"
	memberErr   map[string]error
}

func (p *peersProbe) ListUserGroupsPage(ctx context.Context, id, after string, n int) (okta.UserGroupsPage, error) {
	p.groupCalls = append(p.groupCalls, fmt.Sprintf("%s|%s|%d", id, after, n))
	return p.fakeReader.ListUserGroupsPage(ctx, id, after, n)
}

func (p *peersProbe) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	p.memberCalls = append(p.memberCalls, fmt.Sprintf("%s|%s|%d", id, after, max))
	if err := p.memberErr[id]; err != nil {
		return okta.GroupMembers{}, err
	}
	return p.fakeReader.ListGroupMembersPage(ctx, id, after, max)
}

func mem(id, login string) okta.GroupMember {
	return okta.GroupMember{ID: id, Login: login, Status: "ACTIVE"}
}

// peersWorld: alice (00u1) is in g1, g2, g3 and Everyone.
//
//	bob   in g1, g2, g3 (3 shared)
//	carol in g1, g2     (2)
//	dave  in g1, g2     (2, sorts after carol by login)
//	erin  in g1         (1)
func peersWorld() *peersProbe {
	f := &fakeReader{
		users: map[string]okta.User{"alice@example.com": {ID: "00u1", Login: "alice@example.com", Status: "ACTIVE"}},
		groups: map[string][]okta.Group{"00u1": {
			{ID: "g1", Name: "Eng"}, {ID: "g2", Name: "Oncall"}, {ID: "g3", Name: "Sec"}, {ID: "gE", Name: "Everyone"},
		}},
		grpMembers: map[string][]okta.GroupMember{
			"g1": {mem("00u1", "alice@example.com"), mem("00u5", "erin@example.com"), mem("00u4", "dave@example.com"), mem("00u3", "carol@example.com"), mem("00u2", "bob@example.com"), mem("00u2", "bob@example.com")},
			"g2": {mem("00u1", "alice@example.com"), mem("00u4", "dave@example.com"), mem("00u3", "carol@example.com"), mem("00u2", "bob@example.com")},
			"g3": {mem("00u2", "bob@example.com")},
			"gE": {mem("00u9", "everyone-only@example.com")},
		},
	}
	return &peersProbe{fakeReader: f}
}

func runPeers(t *testing.T, r okta.Reader, args ...string) (int, peersJSON, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "peers"}, append(args, "-o", "json")...)...)
	var env peersJSON
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	return code, env, out
}

func peerLogins(ps []peerEntry) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Login+":"+strconv.Itoa(p.SharedCount))
	}
	return out
}

func TestUserPeersRankingDedupeAndBounds(t *testing.T) {
	r := peersWorld()
	code, env, _ := runPeers(t, r, "alice@example.com")
	res := env.Result
	if code != exitOK || !env.OK {
		t.Fatalf("code = %d", code)
	}
	want := []string{"bob@example.com:3", "carol@example.com:2", "dave@example.com:2", "erin@example.com:1"}
	if !reflect.DeepEqual(peerLogins(res.Peers), want) {
		t.Errorf("peers = %v", peerLogins(res.Peers))
	}
	if res.GroupsScanned != 3 || res.GroupsSkippedEveryone != 1 || res.SourceIncomplete || res.DisplayTruncated || res.Truncated || res.PeersMatching != 4 {
		t.Errorf("result = %+v", res)
	}
	if res.MinShared != 1 || res.Top != 10 || res.Limits != (peersLimits{20, 200}) || res.Criterion == "" || !strings.Contains(res.Note, "not proof of equal access") {
		t.Errorf("echo = %+v", res)
	}
	if got := res.Peers[0].SharedGroups; !reflect.DeepEqual(got, []peerGroup{{"g1", "Eng"}, {"g2", "Oncall"}, {"g3", "Sec"}}) {
		t.Errorf("shared groups = %v", got)
	}
	if !reflect.DeepEqual(r.groupCalls, []string{"00u1||20"}) {
		t.Errorf("group calls = %v", r.groupCalls)
	}
	if !reflect.DeepEqual(r.memberCalls, []string{"g1||200", "g2||200", "g3||200"}) {
		t.Errorf("member calls = %v (Everyone must not be read)", r.memberCalls)
	}
	for _, p := range res.Peers {
		if p.ID == "00u1" || p.ID == "00u9" {
			t.Errorf("self or Everyone-only user in peers: %+v", p)
		}
	}
}

func TestUserPeersMinSharedAndTop(t *testing.T) {
	_, env, _ := runPeers(t, peersWorld(), "alice@example.com", "--min-shared", "2", "--top", "2")
	res := env.Result
	if !reflect.DeepEqual(peerLogins(res.Peers), []string{"bob@example.com:3", "carol@example.com:2"}) || res.PeersMatching != 3 || !res.DisplayTruncated || res.SourceIncomplete || !res.Truncated || res.MinShared != 2 || res.Top != 2 {
		t.Errorf("result = %+v", res)
	}
	_, env, _ = runPeers(t, peersWorld(), "alice@example.com", "--min-shared", "4")
	if env.Result.Peers == nil || len(env.Result.Peers) != 0 || env.Result.PeersMatching != 0 || env.Result.Truncated {
		t.Errorf("empty = %+v", env.Result)
	}
}

func TestUserPeersEmptyListIsNotNull(t *testing.T) {
	r := peersWorld()
	r.groups["00u1"] = nil
	_, out, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com", "-o", "json")
	if !strings.Contains(out, `"peers": []`) {
		t.Errorf("peers null: %s", out)
	}
}

func TestUserPeersTruncationLevels(t *testing.T) {
	t.Run("user groups", func(t *testing.T) {
		r := peersWorld()
		var gs []okta.Group
		for i := 0; i < 21; i++ {
			gs = append(gs, okta.Group{ID: "x" + strconv.Itoa(i), Name: "X" + strconv.Itoa(i)})
		}
		r.groups["00u1"] = gs
		r.grpMembers = map[string][]okta.GroupMember{"x0": {mem("00u2", "bob@example.com")}}
		_, env, _ := runPeers(t, r, "alice@example.com")
		res := env.Result
		if !res.UserGroupsIncomplete || !res.SourceIncomplete || !res.Truncated || res.DisplayTruncated || res.GroupsScanned != 20 || len(r.memberCalls) != 20 {
			t.Errorf("result = %+v calls=%d", res, len(r.memberCalls))
		}
	})
	t.Run("members", func(t *testing.T) {
		r := peersWorld()
		var ms []okta.GroupMember
		for i := 0; i < 201; i++ {
			ms = append(ms, mem(fmt.Sprintf("m%03d", i), fmt.Sprintf("m%03d@example.com", i)))
		}
		r.grpMembers["g3"] = ms
		_, env, _ := runPeers(t, r, "alice@example.com")
		res := env.Result
		if res.GroupsMemberPartial != 1 || !res.SourceIncomplete || !res.Truncated || res.UserGroupsIncomplete || res.PeersMatching != 204 || !res.DisplayTruncated {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("empty partial page with next cursor", func(t *testing.T) {
		r := &emptyPartialReader{peersWorld()}
		_, env, out := runPeers(t, r, "alice@example.com")
		if !env.Result.SourceIncomplete || env.Result.GroupsMemberPartial != 1 || !env.Result.Truncated {
			t.Errorf("result = %+v", env.Result)
		}
		code, text, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com")
		if code != exitOK || !strings.Contains(text, "lower bounds") || out == "" {
			t.Errorf("text = %s", text)
		}
	})
}

type emptyPartialReader struct{ *peersProbe }

func (e *emptyPartialReader) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	if id == "g3" {
		return okta.GroupMembers{Members: []okta.GroupMember{}, More: true, NextCursor: "c"}, nil
	}
	return e.peersProbe.ListGroupMembersPage(ctx, id, after, max)
}

func TestUserPeersFailClosed(t *testing.T) {
	boom := fmt.Errorf("members: %w", okta.ErrRateLimited)
	cases := map[string]struct {
		r    okta.Reader
		code string
	}{
		"unknown user":   {peersWorld(), codeNotFound},
		"member error":   {func() okta.Reader { r := peersWorld(); r.memberErr = map[string]error{"g2": boom}; return r }(), codeRateLimited},
		"missing member": {func() okta.Reader { r := peersWorld(); r.grpMembers["g2"] = []okta.GroupMember{mem("", "x")}; return r }(), codeOktaAPI},
		"missing group": {func() okta.Reader {
			r := peersWorld()
			r.groups["00u1"] = []okta.Group{{ID: "", Name: "x"}}
			return r
		}(), codeOktaAPI},
		"duplicate group": {func() okta.Reader {
			r := peersWorld()
			r.groups["00u1"] = []okta.Group{{ID: "g1", Name: "a"}, {ID: "g1", Name: "b"}}
			return r
		}(), codeOktaAPI},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			ref := "alice@example.com"
			if name == "unknown user" {
				ref = "nobody"
			}
			code, out, _ := runCLI(t, depsWith(validEnv, tt.r), "user", "peers", ref, "-o", "json")
			var env struct {
				OK     bool            `json:"ok"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Fatal(err)
			}
			if code != exitError || env.OK || env.Error == nil || env.Error.Code != tt.code || string(env.Result) != "null" {
				t.Errorf("code = %d\n%s", code, out)
			}
		})
	}
	t.Run("text prints no result", func(t *testing.T) {
		r := peersWorld()
		r.memberErr = map[string]error{"g3": errors.New("boom")}
		code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com")
		if code != exitError || out != "Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)\n" {
			t.Errorf("code = %d out = %q", code, out)
		}
	})
}

func TestUserPeersFlagValidation(t *testing.T) {
	for _, args := range [][]string{
		{"alice@example.com", "--min-shared", "0"}, {"alice@example.com", "--min-shared", "21"},
		{"alice@example.com", "--top", "0"}, {"alice@example.com", "--top", "101"},
		{"alice@example.com", "--limit", "5"}, {"alice@example.com", "--after", "x"},
		{}, {"a", "b"}, {" "}, {"a/b"},
	} {
		r := peersWorld()
		code, env, out := runPeers(t, r, args...)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || len(r.groupCalls)+len(r.memberCalls) != 0 {
			t.Errorf("%v: code = %d\n%s", args, code, out)
		}
	}
	for _, args := range [][]string{{"--min-shared", "20", "--top", "100"}, {"--min-shared", "1", "--top", "1"}} {
		code, _, out := runPeers(t, peersWorld(), append([]string{"alice@example.com"}, args...)...)
		if code != exitOK {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}

func TestUserPeersTextMatchesJSON(t *testing.T) {
	r := peersWorld()
	r.grpMembers["g2"] = append(r.grpMembers["g2"], mem("00u7", "evil\x1b[2J@example.com"))
	_, env, _ := runPeers(t, r, "alice@example.com", "--top", "2")
	code, text, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com", "--top", "2")
	if code != exitOK || strings.ContainsAny(text, "\x1b") {
		t.Fatalf("code = %d text = %q", code, text)
	}
	res := env.Result
	for _, want := range []string{
		"User: alice@example.com (00u1)", res.Criterion, "at least 1 shared group(s); showing top 2",
		"Groups scanned: 3", "1 \"Everyone\" skipped", "Peers matching: 5, shown: 2", "Display limit: only the top 2",
		"Truncated: yes", "bob@example.com", "Eng (g1), Oncall (g2), Sec (g3)", "not proof of equal access",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	if strings.Contains(text, "dave@example.com") || strings.Contains(text, "Source incomplete") {
		t.Errorf("unexpected content:\n%s", text)
	}
	_, env2, _ := runPeers(t, r, "alice@example.com")
	text2 := new(strings.Builder)
	if err := printUserPeersText(text2, env2.Result); err != nil || !strings.Contains(text2.String(), `evil\x1b[2J@example.com`) {
		t.Errorf("not sanitized: %q %v", text2.String(), err)
	}
	if err := printUserPeersText(failWriter{}, userPeersResult{}); err == nil {
		t.Error("want write error")
	}
}

func TestUserPeersTextExplainsIncomplete(t *testing.T) {
	r := peersWorld()
	var gs []okta.Group
	for i := 0; i < 21; i++ {
		gs = append(gs, okta.Group{ID: "x" + strconv.Itoa(i), Name: "X"})
	}
	r.groups["00u1"] = gs
	_, text, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com")
	for _, want := range []string{"Source incomplete: Okta indicated more user groups (continuation); subsequent pages were not read", "lower bounds", "Truncated: yes"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
}

func TestUserPeersScopesDescribedAndReadOnly(t *testing.T) {
	d := testDescribe()
	for _, c := range d.Commands {
		if c.Command != "user peers" {
			continue
		}
		scopes := append([]string(nil), c.RequiredScopes...)
		sort.Strings(scopes)
		if !c.ReadOnly || !strings.HasPrefix(c.Usage, "okt user peers <id|login>") || strings.Join(scopes, ",") != "okta.groups.read,okta.users.read" {
			t.Errorf("spec = %+v", c)
		}
		defaults := map[string]string{}
		for _, f := range c.Flags {
			defaults[f.Name] = f.Default
		}
		if defaults["min-shared"] != "1" || defaults["top"] != "10" {
			t.Errorf("flags = %v", defaults)
		}
		return
	}
	t.Error("user peers missing from describe")
}

// peersTransport is groupFixtureTransport plus the request on the response,
// which the real adapter needs to validate Link headers.
type peersTransport http.HandlerFunc

func (f peersTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, _ := groupFixtureTransport(f).RoundTrip(req)
	resp.Request = req
	return resp, nil
}

// Real adapter against an in-process Okta stand-in.
func peersAdapterReader(t *testing.T, handler http.HandlerFunc) okta.Reader {
	t.Helper()
	r, err := okta.NewSDKReader("https://fixture.okta.invalid", "synthetic", okta.Options{HTTPClient: &http.Client{Transport: peersTransport(handler)}, NoRetries: true})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUserPeersRealAdapterRequestsAndCounts(t *testing.T) {
	var reqs []string
	r := peersAdapterReader(t, func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		reqs = append(reqs, req.Method+" "+req.URL.Path+"?limit="+q.Get("limit")+"&after="+q.Get("after"))
		switch req.URL.Path {
		case "/api/v1/users/alice@example.com":
			fmt.Fprint(w, `{"id":"00u1","status":"ACTIVE","profile":{"login":"alice@example.com"}}`)
		case "/api/v1/users/00u1/groups":
			w.Header().Set("Link", `<?after=g9&limit=20>; rel="next"`)
			fmt.Fprint(w, `[{"id":"g1","profile":{"name":"Eng"}},{"id":"gE","profile":{"name":"Everyone"}},{"id":"g2","profile":{"name":"Ops"}}]`)
		case "/api/v1/groups/g1/users":
			fmt.Fprint(w, `[{"id":"00u1","profile":{"login":"alice@example.com"}},{"id":"00u3","status":"ACTIVE","profile":{"login":"carol@example.com"}},{"id":"00u2","status":"ACTIVE","profile":{"login":"bob@example.com"}}]`)
		case "/api/v1/groups/g2/users":
			w.Header().Set("Link", `<?after=`+url.QueryEscape("tok+1")+`&limit=200>; rel="next"`)
			fmt.Fprint(w, `[{"id":"00u2","status":"ACTIVE","profile":{"login":"bob@example.com"}}]`)
		default:
			t.Errorf("unexpected request %s", req.URL)
			w.WriteHeader(500)
		}
	})
	code, env, out := runPeers(t, r, "alice@example.com")
	res := env.Result
	wantReqs := []string{
		"GET /api/v1/users/alice@example.com?limit=&after=",
		"GET /api/v1/users/00u1/groups?limit=20&after=",
		"GET /api/v1/groups/g1/users?limit=200&after=",
		"GET /api/v1/groups/g2/users?limit=200&after=",
	}
	if code != exitOK || !reflect.DeepEqual(reqs, wantReqs) {
		t.Fatalf("code = %d reqs = %v\n%s", code, reqs, out)
	}
	if !reflect.DeepEqual(peerLogins(res.Peers), []string{"bob@example.com:2", "carol@example.com:1"}) ||
		res.GroupsScanned != 2 || res.GroupsSkippedEveryone != 1 || !res.UserGroupsIncomplete || res.GroupsMemberPartial != 1 || !res.SourceIncomplete || !res.Truncated || res.DisplayTruncated {
		t.Errorf("result = %+v", res)
	}
}

func TestUserPeersRealAdapterErrorsWithoutPartialOutput(t *testing.T) {
	r := peersAdapterReader(t, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/v1/users/alice@example.com":
			fmt.Fprint(w, `{"id":"00u1","status":"ACTIVE","profile":{"login":"alice@example.com"}}`)
		case "/api/v1/users/00u1/groups":
			fmt.Fprint(w, `[{"id":"g1","profile":{"name":"Eng"}},{"id":"g2","profile":{"name":"Ops"}}]`)
		case "/api/v1/groups/g1/users":
			fmt.Fprint(w, `[{"id":"00u2","profile":{"login":"bob@example.com"}}]`)
		default:
			w.WriteHeader(429)
			fmt.Fprint(w, `{"errorCode":"E0000047","errorSummary":"rate"}`)
		}
	})
	code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com", "-o", "json")
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitError || env.OK || string(env.Result) != "null" {
		t.Errorf("code = %d err = %v\n%s", code, err, out)
	}
}

// shortPartialReader serves short pages that still carry a next cursor.
type shortPartialReader struct{ *peersProbe }

func (s *shortPartialReader) ListUserGroupsPage(ctx context.Context, id, after string, n int) (okta.UserGroupsPage, error) {
	return okta.UserGroupsPage{Groups: []okta.Group{{ID: "g1", Name: "Eng"}, {ID: "g2", Name: "Ops"}}, NextAfter: "next"}, nil
}

func (s *shortPartialReader) ListGroupMembersPage(ctx context.Context, id, after string, max int) (okta.GroupMembers, error) {
	if id == "g2" {
		return okta.GroupMembers{Members: []okta.GroupMember{}, More: true, NextCursor: "c"}, nil
	}
	return okta.GroupMembers{Members: []okta.GroupMember{mem("00u2", "bob@example.com")}, More: true, NextCursor: "c"}, nil
}

func TestUserPeersPartialPagesDoNotAssertTotals(t *testing.T) {
	r := &shortPartialReader{peersWorld()}
	_, env, _ := runPeers(t, r, "alice@example.com")
	res := env.Result
	if !res.UserGroupsIncomplete || res.GroupsMemberPartial != 2 || !res.SourceIncomplete || !res.Truncated || len(res.Peers) != 1 {
		t.Fatalf("result = %+v", res)
	}
	code, text, _ := runCLI(t, depsWith(validEnv, r), "user", "peers", "alice@example.com")
	if code != exitOK {
		t.Fatalf("code = %d", code)
	}
	for _, want := range []string{"Okta indicated more user groups (continuation); subsequent pages were not read", "Okta indicated continuation for the members of 2 scanned group(s); subsequent pages were not read", "lower bounds"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, bad := range []string{"more than 20 groups", "more than 200 members", "have more than", "the rest were not read"} {
		if strings.Contains(text, bad) {
			t.Errorf("text asserts a total: %q in\n%s", bad, text)
		}
	}
}
