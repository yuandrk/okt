package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const groupJSON = `{"id":"00g1","type":"OKTA_GROUP","profile":{"name":"Admins","description":"secret desc"}}`

func TestGetGroup(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/groups/00g1" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		writeJSON(w, 200, groupJSON)
	}), Options{NoRetries: true})
	g, err := r.GetGroup(context.Background(), "00g1")
	if err != nil || g != (GroupRef{ID: "00g1", Name: "Admins", Type: "OKTA_GROUP"}) {
		t.Fatalf("g=%+v err=%v", g, err)
	}
	if _, err := r.GetGroup(context.Background(), "00gX"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestListGroupsByName(t *testing.T) {
	var gotQ, gotLimit string
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotQ, gotLimit = req.URL.Query().Get("q"), req.URL.Query().Get("limit")
		writeJSON(w, 200, `[{"id":"00g2","type":"APP_GROUP","profile":{"name":"b"}},{"id":"00g1","type":"OKTA_GROUP","profile":{"name":"a"}}]`)
	}), Options{NoRetries: true})
	gs, err := r.ListGroupsByName(context.Background(), "Adm")
	if err != nil || len(gs) != 2 || gs[0].Name != "a" || gs[1].Type != "APP_GROUP" {
		t.Fatalf("gs=%+v err=%v", gs, err)
	}
	if gotQ != "Adm" || gotLimit != "200" {
		t.Errorf("q=%q limit=%q", gotQ, gotLimit)
	}
}

// membersServer serves n synthetic users for /groups/{id}/users, paged by the
// `after` cursor (an offset), honouring `limit`, and records every request.
type membersServer struct {
	mu    sync.Mutex
	total int
	reqs  []string // "after|limit"
}

func (m *membersServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/groups/00g1/users" {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		after, limit := req.URL.Query().Get("after"), req.URL.Query().Get("limit")
		m.mu.Lock()
		m.reqs = append(m.reqs, after+"|"+limit)
		m.mu.Unlock()
		start, _ := strconv.Atoi(after)
		n, _ := strconv.Atoi(limit)
		end := start + n
		if end > m.total {
			end = m.total
		}
		var items []string
		for i := start; i < end; i++ {
			// Extra profile fields must never reach the result.
			items = append(items, fmt.Sprintf(`{"id":"00u%05d","status":"ACTIVE","profile":{"login":"u%05d@example.com","email":"x@example.com","firstName":"F"}}`, i, m.total-i))
		}
		if end < m.total {
			w.Header().Add("Link", fmt.Sprintf(`</api/v1/groups/00g1/users?after=%d&limit=%d>; rel="next"`, end, n))
		}
		writeJSON(w, 200, "["+strings.Join(items, ",")+"]")
	})
}

func TestListGroupMembersLookaheadAndEarlyStop(t *testing.T) {
	m := &membersServer{total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListGroupMembers(context.Background(), "00g1", 5)
	if err != nil || !got.More || len(got.Members) != 5 {
		t.Fatalf("got %d more=%v err=%v", len(got.Members), got.More, err)
	}
	if len(m.reqs) != 1 || m.reqs[0] != "|6" { // max+1 lookahead, one request, no cursor followed
		t.Errorf("requests: %v", m.reqs)
	}
	for i := 1; i < len(got.Members); i++ {
		if got.Members[i-1].Login > got.Members[i].Login {
			t.Errorf("not sorted: %+v", got.Members)
		}
	}
	if got.Members[0].Status != "ACTIVE" || !strings.HasSuffix(got.Members[0].Login, "@example.com") {
		t.Errorf("member: %+v", got.Members[0])
	}

	// Exactly max members: no truncation, no extra page when Okta says no next.
	m2 := &membersServer{total: 5}
	r2 := newTestReader(t, m2.handler(), Options{NoRetries: true})
	got, err = r2.ListGroupMembers(context.Background(), "00g1", 5)
	if err != nil || got.More || len(got.Members) != 5 || len(m2.reqs) != 1 {
		t.Fatalf("exact: n=%d more=%v reqs=%v err=%v", len(got.Members), got.More, m2.reqs, err)
	}
}

func TestListGroupMembersPaginatesAndEmpty(t *testing.T) {
	m := &membersServer{total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListGroupMembers(context.Background(), "00g1", 10000)
	if err != nil || got.More || len(got.Members) != 450 {
		t.Fatalf("n=%d more=%v err=%v", len(got.Members), got.More, err)
	}
	if strings.Join(m.reqs, ",") != "|200,200|200,400|200" { // page size capped at 200; the last page is short
		t.Errorf("requests: %v", m.reqs)
	}

	// Cap boundary: more than max available -> More, never a silent partial.
	m3 := &membersServer{total: 450}
	r3 := newTestReader(t, m3.handler(), Options{NoRetries: true})
	got, err = r3.ListGroupMembers(context.Background(), "00g1", 449)
	if err != nil || !got.More || len(got.Members) != 449 {
		t.Fatalf("cap: n=%d more=%v err=%v", len(got.Members), got.More, err)
	}

	m4 := &membersServer{}
	r4 := newTestReader(t, m4.handler(), Options{NoRetries: true})
	got, err = r4.ListGroupMembers(context.Background(), "00g1", 10)
	if err != nil || got.More || got.Members == nil || len(got.Members) != 0 {
		t.Fatalf("empty: %+v err=%v", got, err)
	}
	if _, err := r4.ListGroupMembers(context.Background(), "00g1", 0); !errors.Is(err, ErrAPI) {
		t.Errorf("max 0: %v", err)
	}
}

func TestListGroupMembersFailClosed(t *testing.T) {
	bad := map[string]func(after string) string{
		"repeated cursor": func(string) string { return `</api/v1/groups/00g1/users?after=c1>; rel="next"` },
		"no after":        func(string) string { return `</api/v1/groups/00g1/users?limit=2>; rel="next"` },
		"malformed link":  func(string) string { return `garbage` },
	}
	for name, link := range bad {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Add("Link", link(req.URL.Query().Get("after")))
			writeJSON(w, 200, `[{"id":"00u1","status":"ACTIVE","profile":{"login":"a"}}]`)
		}), Options{NoRetries: true})
		got, err := r.ListGroupMembers(context.Background(), "00g1", 100)
		if !errors.Is(err, ErrAPI) || len(got.Members) != 0 || got.More {
			t.Errorf("%s: got=%+v err=%v", name, got, err)
		}
	}
	// HTTP errors map to sentinels, no partial data.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 403, `{"errorCode":"E0000006"}`) }), Options{NoRetries: true})
	if got, err := r.ListGroupMembers(context.Background(), "00g1", 5); !errors.Is(err, ErrForbidden) || len(got.Members) != 0 {
		t.Errorf("403: %+v %v", got, err)
	}
}

func TestListGroupMembersDuplicateAcrossPages(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("after") == "" {
			w.Header().Add("Link", `</api/v1/groups/00g1/users?after=c1>; rel="next"`)
		}
		writeJSON(w, 200, `[{"id":"00u1","status":"ACTIVE","profile":{"login":"a"}}]`)
	}), Options{NoRetries: true})
	for _, max := range []int{100, 10000} {
		got, err := r.ListGroupMembers(context.Background(), "00g1", max)
		if !errors.Is(err, ErrAPI) || len(got.Members) != 0 || got.More {
			t.Errorf("max %d: got=%+v err=%v", max, got, err)
		}
	}
	p, err := r.ListGroupMembersPage(t.Context(), "00g1", "", 400)
	if !errors.Is(err, ErrAPI) || p.More || len(p.Members) != 0 {
		t.Fatalf("duplicate in UI page: p=%+v err=%v", p, err)
	}
}

func TestGroupMemberPageResume(t *testing.T) {
	m := &membersServer{total: 405}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	seen := map[string]bool{}
	after := ""
	for i := 0; i < 3; i++ {
		p, err := r.ListGroupMembersPage(t.Context(), "00g1", after, 203)
		if err != nil || p.More != (i < 2) {
			t.Fatalf("page %d: cursor=%q more=%v err=%v", i, p.NextCursor, p.More, err)
		}
		for _, u := range p.Members {
			if seen[u.ID] {
				t.Fatal("duplicate on resume", u)
			}
			seen[u.ID] = true
		}
		after = p.NextCursor
	}
	if len(seen) != 405 || after != "" || strings.Join(m.reqs, ",") != "|200,200|200,400|200" {
		t.Fatalf("seen=%d cursor=%q requests=%v", len(seen), after, m.reqs)
	}
}

func TestGroupMemberPageResponseValidation(t *testing.T) {
	const u = `{"id":"00u1"}`
	for _, tc := range []struct{ name, body, link string }{
		{"null", `null`, ""},
		{"empty id", `[{}]`, ""},
		{"overreturn", `[` + u + `,` + u + `]`, ""},
		{"repeated cursor at boundary", `[` + u + `]`, `<https://ignored.invalid/?after=start>; rel="next"`},
		{"control in cursor", `[` + u + `]`, `</?after=x%1B>; rel="next"`},
		{"oversize cursor", `[]`, `</?after=` + strings.Repeat("a", 4097) + `>; rel="next"`},
		{"control in member", `[{"id":"00u\u001b"}]`, ""},
		{"two after values", `[` + u + `]`, `</?after=x&after=y>; rel="next"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if tc.link != "" {
					w.Header().Set("Link", tc.link)
				}
				writeJSON(w, 200, tc.body)
			}), Options{NoRetries: true})
			p, err := r.ListGroupMembersPage(t.Context(), "00g1", "start", 1)
			if !errors.Is(err, ErrAPI) || p.Members != nil || p.NextCursor != "" {
				t.Fatalf("p=%+v err=%v", p, err)
			}
		})
	}
}

func TestGroupMemberTotal(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int32
		bad  bool
	}{
		{`[{"id":"g","_embedded":{"stats":{"usersCount":43}}}]`, 43, false},
		{`[{"id":"g","_embedded":{"stats":{"usersCount":0}}}]`, 0, false},
		{`[{"id":"g","_embedded":{"stats":{}}}]`, -1, false},
		{`[]`, -1, false},
		{`[{"id":"g","type":"BUILT_IN","profile":{"name":"Everyone"},"_embedded":{"stats":{"usersCount":0}}}]`, 0, false},
		{`[{"id":"g","type":"BUILT_IN","profile":{"name":"Everyone"},"_embedded":{"stats":{"usersCount":43}}}]`, 43, false},
		{`[{"id":"g","type":"BUILT_IN","profile":{"name":"Everyone"}}]`, -1, false},
		{`[{"id":"other"}]`, -1, true},
		{`null`, -1, true},
		{`[{"id":"g","_embedded":{"stats":{"usersCount":-3}}}]`, -1, true},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			q := req.URL.Query()
			if req.URL.Path != "/api/v1/groups" || q.Get("filter") != `id eq "g"` || q.Get("expand") != "stats" {
				t.Errorf("request: %v", req.URL)
			}
			writeJSON(w, 200, tc.body)
		}), Options{NoRetries: true})
		n, err := r.GetGroupMemberTotal(t.Context(), "g")
		if (err != nil) != tc.bad || (tc.want < 0) != (n == nil) || (n != nil && *n != tc.want) {
			t.Errorf("%s: n=%v err=%v", tc.body, n, err)
		}
	}
}

func TestGroupMemberMatch(t *testing.T) {
	const id = "00u1abcd2EFGH3ij4k5L"
	const item = `{"id":"` + id + `","profile":{"login":"a@example.org"}}`
	for _, tc := range []struct {
		user, search, body string
		status             int
		hit                bool
		wantErr            error
	}{
		{id, `id eq "` + id + `"`, `[` + item + `]`, 200, true, nil},
		{"A@example.org", `profile.login eq "A@example.org"`, `[` + item + `]`, 200, true, nil},
		{`a\"b`, `profile.login eq "a\\\"b"`, `[]`, 200, false, nil},
		{"absent", `profile.login eq "absent"`, `[` + item + `]`, 200, false, ErrAPI},
		{id, `id eq "` + id + `"`, `[` + item + `,` + item + `]`, 200, false, ErrAPI},
		{id, `id eq "` + id + `"`, `{"errorCode":"E0000006"}`, 403, false, ErrForbidden},
	} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			q := req.URL.Query()
			if req.URL.Path != "/api/v1/groups/g/users" || q.Get("search") != tc.search || q.Get("limit") != "2" || q.Has("after") {
				t.Errorf("unexpected request %s", req.URL)
			}
			writeJSON(w, tc.status, tc.body)
		}), Options{NoRetries: true})
		m, err := r.GetGroupMemberMatch(t.Context(), "g", tc.user)
		if !errors.Is(err, tc.wantErr) || (m != nil) != tc.hit {
			t.Errorf("user %q: m=%+v err=%v", tc.user, m, err)
		}
	}
}

func TestSafeGroupError(t *testing.T) {
	err := safeGroupError(fmt.Errorf("unexpected code %s: %w", "E\x1b[2J", ErrAPI))
	if !errors.Is(err, ErrAPI) || strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("unsafe or unclassified error: %q", err)
	}
}

func TestGroupLookupNeverPaginates(t *testing.T) {
	full := "[" + strings.TrimSuffix(strings.Repeat(groupJSON+",", 200), ",") + "]"
	for _, tc := range []struct{ body, link string }{{full, ""}, {"[" + groupJSON + "]", `</groups?after=c>; rel="next"`}, {"[]", "garbage"}, {"[]", `</groups?after=%0A>; rel="next"`}} {
		calls := 0
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			calls++
			if tc.link != "" {
				w.Header().Set("Link", tc.link)
			}
			writeJSON(w, 200, tc.body)
		}), Options{NoRetries: true})
		gs, err := r.ListGroupsByName(t.Context(), "Admins")
		if calls != 1 || !errors.Is(err, ErrAPI) || !strings.Contains(err.Error(), "group ID") || gs != nil {
			t.Fatalf("calls=%d groups=%v err=%v", calls, gs, err)
		}
	}
}
func TestGroupStatsForbidden(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 403, `{"errorCode":"E0000006"}`) }), Options{NoRetries: true})
	n, err := r.GetGroupMemberTotal(t.Context(), "g")
	if n != nil || !errors.Is(err, ErrForbidden) {
		t.Fatalf("count=%v err=%v", n, err)
	}
}
func TestGroupPageBudgetAndOpaqueCursor(t *testing.T) {
	const token = `--x=+/% &"'$`
	calls := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls++
		if req.URL.Query().Get("limit") != "200" || req.URL.Path != "/api/v1/groups/g/users" {
			t.Errorf("unexpected request %s", req.URL)
		}
		switch calls {
		case 1:
			w.Header().Set("Link", `</?after=short>; rel="next"`)
			writeJSON(w, 200, `[{"id":"1"}]`)
		case 2:
			if req.URL.Query().Get("after") != "short" {
				t.Error("missing short cursor")
			}
			w.Header().Set("Link", `<https://elsewhere.invalid/other?after=`+url.QueryEscape(token)+`>; rel="next"`)
			writeJSON(w, 200, `[]`)
		case 3:
			if req.URL.Query().Get("after") != token {
				t.Error("opaque cursor changed")
			}
			writeJSON(w, 200, `[{"id":"2"}]`)
		default:
			t.Error("unexpected page")
			writeJSON(w, 500, `{}`)
		}
	}), Options{NoRetries: true})
	p, err := r.ListGroupMembersPage(t.Context(), "g", "", 401)
	if err != nil || calls != 2 || !p.More || p.NextCursor != token || len(p.Members) != 1 || p.Members[0].ID != "1" {
		t.Fatalf("p=%+v calls=%d err=%v", p, calls, err)
	}
	p, err = r.ListGroupMembersPage(t.Context(), "g", p.NextCursor, 401)
	if err != nil || p.More || len(p.Members) != 1 || p.Members[0].ID != "2" {
		t.Fatalf("p=%+v err=%v", p, err)
	}
}
