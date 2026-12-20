package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// appListServer serves n synthetic items for one app sub-resource ("users" or
// "groups"), paged by an offset `after` cursor, and records "after|limit|expand".
type appListServer struct {
	mu    sync.Mutex
	kind  string
	total int
	dup   bool // serve the same ID on every item
	reqs  []string
}

func (m *appListServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/apps/0oa1/"+m.kind {
			writeJSON(w, 404, oktaNotFound)
			return
		}
		q := req.URL.Query()
		m.mu.Lock()
		m.reqs = append(m.reqs, q.Get("after")+"|"+q.Get("limit")+"|"+q.Get("expand"))
		m.mu.Unlock()
		start, _ := strconv.Atoi(q.Get("after"))
		n, _ := strconv.Atoi(q.Get("limit"))
		end := start + n
		if end > m.total {
			end = m.total
		}
		var items []string
		for i := start; i < end; i++ {
			id := i
			if m.dup {
				id = 0
			}
			if m.kind == "users" {
				scope := "USER"
				if i%2 == 1 {
					scope = "GROUP"
				}
				// credentials.userName differs from the Okta login on purpose;
				// profile and email must never reach the result.
				items = append(items, fmt.Sprintf(`{"id":"00u%05d","scope":%q,"status":"ACTIVE","credentials":{"userName":"appname%d"},"profile":{"email":"x@example.com"},"_embedded":{"user":{"status":"SUSPENDED","profile":{"login":"u%05d@example.com","email":"y@example.com"}}}}`, id, scope, i, m.total-i))
			} else {
				items = append(items, fmt.Sprintf(`{"id":"00g%05d","priority":0,"_embedded":{"group":{"profile":{"name":"g%05d","description":"secret"}}}}`, id, m.total-i))
			}
		}
		if end < m.total {
			w.Header().Add("Link", fmt.Sprintf(`<%s/api/v1/apps/0oa1/%s?after=%d&limit=%d>; rel="next"`, testOrgURL, m.kind, end, n))
		}
		writeJSON(w, 200, "["+strings.Join(items, ",")+"]")
	})
}

func TestListAppUsersShapePageAndScope(t *testing.T) {
	m := &appListServer{kind: "users", total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAppUsers(context.Background(), "0oa1", "", 5)
	if err != nil || got.NextAfter == "" || len(got.Users) != 5 {
		t.Fatalf("n=%d more=%v err=%v", len(got.Users), got.NextAfter, err)
	}
	if len(m.reqs) != 1 || m.reqs[0] != "|5|user" {
		t.Errorf("requests: %v", m.reqs)
	}
	for i := 1; i < len(got.Users); i++ {
		if got.Users[i-1].Login > got.Users[i].Login {
			t.Errorf("not sorted: %+v", got.Users)
		}
	}
	scopes := map[string]bool{}
	for _, u := range got.Users {
		scopes[u.Scope] = true
		// Login is the embedded Okta login, status is the Okta user status.
		if !strings.HasSuffix(u.Login, "@example.com") || strings.HasPrefix(u.Login, "appname") || u.Status != "SUSPENDED" {
			t.Errorf("user: %+v", u)
		}
	}
	if !scopes["USER"] || !scopes["GROUP"] {
		t.Errorf("scopes: %v", scopes)
	}

	m2 := &appListServer{kind: "users", total: 5}
	r2 := newTestReader(t, m2.handler(), Options{NoRetries: true})
	got, err = r2.ListAppUsers(context.Background(), "0oa1", "", 5)
	if err != nil || got.NextAfter != "" || len(got.Users) != 5 || len(m2.reqs) != 1 {
		t.Fatalf("exact: n=%d more=%v reqs=%v err=%v", len(got.Users), got.NextAfter, m2.reqs, err)
	}
}

func TestListAppUsersPaginatesEmptyAndBadMax(t *testing.T) {
	m := &appListServer{kind: "users", total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAppUsers(context.Background(), "0oa1", "", 1000)
	if err != nil || got.NextAfter != "" || len(got.Users) != 450 {
		t.Fatalf("n=%d more=%v err=%v", len(got.Users), got.NextAfter, err)
	}
	if strings.Join(m.reqs, ",") != "|200|user,200|200|user,400|200|user" {
		t.Errorf("requests: %v", m.reqs)
	}
	m4 := &appListServer{kind: "users"}
	r4 := newTestReader(t, m4.handler(), Options{NoRetries: true})
	got, err = r4.ListAppUsers(context.Background(), "0oa1", "", 10)
	if err != nil || got.NextAfter != "" || got.Users == nil || len(got.Users) != 0 {
		t.Fatalf("empty: %+v err=%v", got, err)
	}
	if _, err := r4.ListAppUsers(context.Background(), "0oa1", "", 0); !errors.Is(err, ErrAPI) {
		t.Errorf("max 0: %v", err)
	}
}

func TestListAppGroupAssignmentsShapePage(t *testing.T) {
	m := &appListServer{kind: "groups", total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAppGroupAssignments(context.Background(), "0oa1", "", 20)
	if err != nil || got.NextAfter == "" || len(got.Groups) != 20 {
		t.Fatalf("n=%d more=%v err=%v", len(got.Groups), got.NextAfter, err)
	}
	if len(m.reqs) != 1 || m.reqs[0] != "|20|group" { // one request, expand=group, no per-group calls
		t.Errorf("requests: %v", m.reqs)
	}
	for i, g := range got.Groups {
		if !strings.HasPrefix(g.Name, "g") || !strings.HasPrefix(g.ID, "00g") || (i > 0 && got.Groups[i-1].Name > g.Name) {
			t.Errorf("groups: %+v", got.Groups)
		}
	}
	m2 := &appListServer{kind: "groups", total: 450}
	r2 := newTestReader(t, m2.handler(), Options{NoRetries: true})
	got, err = r2.ListAppGroupAssignments(context.Background(), "0oa1", "", 1000)
	if err != nil || got.NextAfter != "" || len(got.Groups) != 450 || len(m2.reqs) != 3 {
		t.Fatalf("all: n=%d more=%v reqs=%v err=%v", len(got.Groups), got.NextAfter, m2.reqs, err)
	}
}

func TestListAppMembersFailClosed(t *testing.T) {
	links := map[string]string{
		"repeated cursor": `</api/v1/apps/0oa1/%s?after=c1>; rel="next"`,
		"no after":        `</api/v1/apps/0oa1/%s?limit=2>; rel="next"`,
		"malformed link":  `garbage`,
	}
	for _, kind := range []string{"users", "groups"} {
		for name, link := range links {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				l := link
				if strings.Contains(l, "%s") {
					l = fmt.Sprintf(l, kind)
				}
				w.Header().Add("Link", l)
				writeJSON(w, 200, `[{"id":"00u1"}]`)
			}), Options{NoRetries: true})
			var err error
			var n int
			if kind == "users" {
				var got AppUsers
				got, err = r.ListAppUsers(context.Background(), "0oa1", "", 100)
				n = len(got.Users)
			} else {
				var got AppGroupAssignments
				got, err = r.ListAppGroupAssignments(context.Background(), "0oa1", "", 100)
				n = len(got.Groups)
			}
			if !errors.Is(err, ErrAPI) || n != 0 {
				t.Errorf("%s/%s: n=%d err=%v", kind, name, n, err)
			}
		}
	}
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 403, `{"errorCode":"E0000006"}`) }), Options{NoRetries: true})
	if got, err := r.ListAppUsers(context.Background(), "0oa1", "", 5); !errors.Is(err, ErrForbidden) || len(got.Users) != 0 {
		t.Errorf("403 users: %+v %v", got, err)
	}
	if got, err := r.ListAppGroupAssignments(context.Background(), "0oa1", "", 20); !errors.Is(err, ErrForbidden) || len(got.Groups) != 0 {
		t.Errorf("403 groups: %+v %v", got, err)
	}
}

func TestListAppMembersDuplicateIDs(t *testing.T) {
	for _, kind := range []string{"users", "groups"} {
		for _, max := range []int{100, 1000} {
			m := &appListServer{kind: kind, total: 3, dup: true}
			r := newTestReader(t, m.handler(), Options{NoRetries: true})
			var err error
			var n int
			if kind == "users" {
				var got AppUsers
				got, err = r.ListAppUsers(context.Background(), "0oa1", "", max)
				n = len(got.Users)
			} else {
				var got AppGroupAssignments
				got, err = r.ListAppGroupAssignments(context.Background(), "0oa1", "", max)
				n = len(got.Groups)
			}
			if !errors.Is(err, ErrAPI) || n != 0 {
				t.Errorf("%s max %d: n=%d err=%v", kind, max, n, err)
			}
		}
	}
}

func TestListAppMembersMalformedItems(t *testing.T) {
	bodies := map[string]string{
		"users bad scope": `[{"id":"00u1","scope":"OTHER","_embedded":{"user":{}}}]`,
		"users no scope":  `[{"id":"00u1","_embedded":{"user":{}}}]`,
		"users bad id":    `[{"id":"00u1\u0000bad","scope":"USER","_embedded":{"user":{}}}]`,
		"groups bad id":   `[{"id":" 00g1","_embedded":{"group":{}}}]`,
		"users no embed":  `[{"id":"00u1","scope":"USER"}]`,
		"users no id":     `[{"scope":"USER","_embedded":{"user":{"status":"ACTIVE","profile":{"login":"a"}}}}]`,
		"groups no embed": `[{"id":"00g1"}]`,
		"groups no id":    `[{"_embedded":{"group":{"profile":{"name":"a"}}}}]`,
	}
	for name, body := range bodies {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 200, body) }), Options{NoRetries: true})
		var err error
		var n int
		if strings.HasPrefix(name, "users") {
			var got AppUsers
			got, err = r.ListAppUsers(context.Background(), "0oa1", "", 10)
			n = len(got.Users)
		} else {
			var got AppGroupAssignments
			got, err = r.ListAppGroupAssignments(context.Background(), "0oa1", "", 20)
			n = len(got.Groups)
		}
		if !errors.Is(err, ErrAPI) || n != 0 {
			t.Errorf("%s: n=%d err=%v", name, n, err)
		}
	}
}

func TestAppMemberNextLinkChecks(t *testing.T) {
	for _, link := range []string{`<?after=x&q=filter>; rel="next"`, `<?after=x&limit=50>; rel="next"`, `<?after=x&expand=other>; rel="next"`, `<https://example.invalid/api/v1/apps/0oa1/users?after=c2>; rel="next"`, `</another/path?after=c2>; rel="next"`, `</api/v1/apps/0oa1/users?after=c1>; rel="next"`, `</api/v1/apps/0oa1/users?after=%00>; rel="next"`, `</api/v1/apps/0oa1/users?after=a&after=b>; rel="next"`, `</api/v1/apps/0oa1/users?after=` + strings.Repeat("x", 1025) + `>; rel="next"`} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { w.Header().Set("Link", link); writeJSON(w, 200, `[]`) }), Options{NoRetries: true})
		if _, err := r.ListAppUsers(context.Background(), "0oa1", "c1", 20); !errors.Is(err, ErrAPI) {
			t.Errorf("accepted invalid next link: %v", err)
		}
	}
}

func TestAppMembersResumeSDKPages(t *testing.T) {
	m := &appListServer{kind: "users", total: 240}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	a, err := r.ListAppUsers(context.Background(), "0oa1", "", 211)
	if err != nil || a.NextAfter != "200" || len(a.Users) != 200 {
		t.Fatalf("first page %v %d %v", a.NextAfter, len(a.Users), err)
	}
	b, err := r.ListAppUsers(context.Background(), "0oa1", a.NextAfter, 211)
	if err != nil || b.NextAfter != "" || len(b.Users) != 40 {
		t.Fatalf("second page %v %d %v", b.NextAfter, len(b.Users), err)
	}
	ids := map[string]bool{}
	for _, u := range append(a.Users, b.Users...) {
		ids[u.ID] = true
	}
	if len(ids) != 240 || strings.Join(m.reqs, ",") != "|200|user,200|200|user" {
		t.Fatalf("unique=%d requests=%v", len(ids), m.reqs)
	}
}

func TestAppUsersRelativeLinksAndBudget(t *testing.T) {
	var calls []string
	// Opaque IDs and opaque after values are distinct. Relative links must
	// not override the SDK method/path or drop expand/limit on resume.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/apps/app.other/users" || q.Get("expand") != "user" || q.Get("limit") != "20" || (len(q) != 2 && !q.Has("after") || len(q) != 3 && q.Has("after")) {
			t.Error("unexpected request", req.URL)
		}
		a := q.Get("after")
		calls = append(calls, a)
		switch a {
		case "":
			w.Header().Set("Link", `<?after=A%2BB>; rel="next"`)
			writeJSON(w, 200, `[{"id":"a.1","scope":"GROUP","_embedded":{"user":{}}}]`)
		case "A+B":
			w.Header().Set("Link", `<users?after=next%2Fvalue&expand=user&limit=20>; rel="next"`)
			writeJSON(w, 200, `[]`)
		case "next/value":
			writeJSON(w, 200, `[{"id":"b:2","scope":"USER","_embedded":{"user":{}}}]`)
		default:
			t.Error("unexpected cursor", a)
			writeJSON(w, 400, `{}`)
		}
	}), Options{NoRetries: true})
	after := ""
	var ids []string
	for i, want := range []string{"A+B", "next/value", ""} {
		p, err := r.ListAppUsers(context.Background(), "app.other", after, 20)
		if err != nil || p.NextAfter != want || len(calls) != i+1 {
			t.Fatalf("step %d: %+v %v calls=%v", i, p, err, calls)
		}
		for _, u := range p.Users {
			ids = append(ids, u.ID)
		}
		after = p.NextAfter
	}
	if strings.Join(ids, ",") != "a.1,b:2" {
		t.Fatal(ids)
	}
}

func TestAppUsersActualCursorCycleFailsClosed(t *testing.T) {
	var calls []string
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		a := req.URL.Query().Get("after")
		calls = append(calls, a)
		next := map[string]string{"": "A", "A": "B", "B": "A"}[a]
		w.Header().Set("Link", `<?after=`+next+`>; rel="next"`)
		writeJSON(w, 200, fmt.Sprintf(`[{"id":"assignment%d","scope":"USER","_embedded":{"user":{}}}]`, len(calls)))
	}), Options{NoRetries: true})
	p, err := r.ListAppUsers(context.Background(), "app", "", 1000)
	if !errors.Is(err, ErrAPI) || len(p.Users) != 0 || strings.Join(calls, ",") != ",A,B" {
		t.Fatalf("%+v %v %v", p, err, calls)
	}
}
