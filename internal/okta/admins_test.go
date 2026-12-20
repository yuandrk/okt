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

// adminsServer serves n synthetic assignees (00u00000..), paged by an offset
// `after` cursor carried in the body _links.next (as Okta does for this
// endpoint) and optionally in a Link header, plus per-user roles and identity.
type adminsServer struct {
	mu        sync.Mutex
	total     int
	headerToo bool
	dupIDs    bool
	badRole   string // user ID whose roles response is malformed
	failRoles string // user ID whose roles call returns 500
	goneUser  string // user ID whose GetUser returns 404
	reqs      []string
}

func (m *adminsServer) rolesJSON(id string) string {
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "00u"))
	if n%2 == 0 {
		return `[{"id":"irb1","type":"SUPER_ADMIN","label":"Super Administrator","assignmentType":"USER","status":"ACTIVE"},` +
			`{"id":"irb2","type":"APP_ADMIN","label":"Application Administrator","assignmentType":"GROUP","status":"ACTIVE"}]`
	}
	return `[{"id":"irb3","type":"CUSTOM","label":"Auditors","role":"cr0abc","resource-set":"iam1","assignmentType":"GROUP","status":"ACTIVE"}]`
}

func (m *adminsServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		m.mu.Lock()
		m.reqs = append(m.reqs, req.URL.Path+"?"+q.Encode())
		m.mu.Unlock()
		path := req.URL.Path
		switch {
		case path == "/api/v1/iam/assignees/users":
			start, _ := strconv.Atoi(q.Get("after"))
			n, _ := strconv.Atoi(q.Get("limit"))
			end := start + n
			if end > m.total {
				end = m.total
			}
			var items []string
			for i := start; i < end; i++ {
				id := i
				if m.dupIDs {
					id = 0
				}
				items = append(items, fmt.Sprintf(`{"id":"00u%05d","orn":"orn:okta:directory:00o1:users:00u%05d","extra":"ignored"}`, id, id))
			}
			next := ""
			if end < m.total {
				href := fmt.Sprintf("https://x.okta.com/api/v1/iam/assignees/users?after=%d&limit=%d", end, n)
				next = fmt.Sprintf(`,"_links":{"next":{"href":%q}}`, href)
				if m.headerToo {
					w.Header().Add("Link", fmt.Sprintf(`<%s>; rel="next"`, href))
				}
			}
			writeJSON(w, 200, `{"value":[`+strings.Join(items, ",")+`]`+next+`}`)
		case strings.HasSuffix(path, "/roles") && strings.HasPrefix(path, "/api/v1/users/"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/users/"), "/roles")
			switch id {
			case m.failRoles:
				writeJSON(w, 500, `{"errorCode":"E0000009","errorSummary":"boom"}`)
			case m.badRole:
				writeJSON(w, 200, `[{"id":"x","type":"SUPER_ADMIN","assignmentType":"MAYBE"}]`)
			default:
				writeJSON(w, 200, m.rolesJSON(id))
			}
		case strings.HasPrefix(path, "/api/v1/users/"):
			id := strings.TrimPrefix(path, "/api/v1/users/")
			if id == m.goneUser {
				writeJSON(w, 404, oktaNotFound)
				return
			}
			n, _ := strconv.Atoi(strings.TrimPrefix(id, "00u"))
			writeJSON(w, 200, fmt.Sprintf(`{"id":%q,"status":"ACTIVE","profile":{"login":"u%05d@example.com","email":"x@example.com"}}`, id, m.total-n))
		default:
			writeJSON(w, 404, oktaNotFound)
		}
	})
}

func (m *adminsServer) count(prefix string) int {
	c := 0
	for _, r := range m.reqs {
		if strings.HasPrefix(r, prefix) {
			c++
		}
	}
	return c
}

func TestListAdminsShapeLookaheadAndRoles(t *testing.T) {
	m := &adminsServer{total: 450}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAdmins(context.Background(), 4)
	if err != nil || !got.More || len(got.Admins) != 4 {
		t.Fatalf("n=%d more=%v err=%v", len(got.Admins), got.More, err)
	}
	// One assignee page with lookahead (limit 5), then 2 calls per kept user:
	// the lookahead user is never queried.
	if m.reqs[0] != "/api/v1/iam/assignees/users?limit=5" {
		t.Errorf("first request: %s", m.reqs[0])
	}
	if m.count("/api/v1/iam/assignees/users") != 1 || m.count("/api/v1/users/") != 8 || len(m.reqs) != 9 {
		t.Errorf("requests: %v", m.reqs)
	}
	for i := 1; i < len(got.Admins); i++ {
		if got.Admins[i-1].Login > got.Admins[i].Login {
			t.Errorf("not sorted: %+v", got.Admins)
		}
	}
	for _, a := range got.Admins {
		if a.Status != "ACTIVE" || !strings.HasSuffix(a.Login, "@example.com") {
			t.Errorf("identity: %+v", a)
		}
		n, _ := strconv.Atoi(strings.TrimPrefix(a.ID, "00u"))
		if n%2 == 0 {
			// Sorted by type: APP_ADMIN (GROUP) before SUPER_ADMIN (USER).
			if len(a.Roles) != 2 || a.Roles[0].Type != "APP_ADMIN" || a.Roles[0].AssignmentType != ScopeGroup ||
				a.Roles[1].Type != "SUPER_ADMIN" || a.Roles[1].AssignmentType != ScopeUser || a.Roles[1].RoleID != "" {
				t.Errorf("standard roles: %+v", a.Roles)
			}
		} else if len(a.Roles) != 1 || a.Roles[0] != (AdminRole{Type: "CUSTOM", Label: "Auditors", AssignmentType: ScopeGroup, RoleID: "cr0abc"}) {
			t.Errorf("custom role: %+v", a.Roles)
		}
	}
}

func TestListAdminsPaginationEarlyStopAndHeaderAgreement(t *testing.T) {
	for _, hdr := range []bool{false, true} {
		m := &adminsServer{total: 450, headerToo: hdr}
		r := newTestReader(t, m.handler(), Options{NoRetries: true})
		got, err := r.listAssigneeIDs(context.Background(), "list admins", 449)
		if err != nil || len(got) != 450 {
			t.Fatalf("hdr=%v n=%d err=%v", hdr, len(got), err)
		}
		want := "/api/v1/iam/assignees/users?limit=200,/api/v1/iam/assignees/users?after=200&limit=200,/api/v1/iam/assignees/users?after=400&limit=50"
		if strings.Join(m.reqs, ",") != want {
			t.Errorf("hdr=%v requests: %v", hdr, m.reqs)
		}
	}
	// Exactly max assignees: lookahead finds no next page, not truncated.
	m := &adminsServer{total: 3}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAdmins(context.Background(), 3)
	if err != nil || got.More || len(got.Admins) != 3 || m.count("/api/v1/iam") != 1 {
		t.Fatalf("exact: %+v err=%v reqs=%v", got, err, m.reqs)
	}
	// Empty org: [] not nil.
	m0 := &adminsServer{}
	r0 := newTestReader(t, m0.handler(), Options{NoRetries: true})
	got, err = r0.ListAdmins(context.Background(), 5)
	if err != nil || got.More || got.Admins == nil || len(got.Admins) != 0 {
		t.Fatalf("empty: %+v err=%v", got, err)
	}
	if _, err := r0.ListAdmins(context.Background(), 0); !errors.Is(err, ErrAPI) {
		t.Errorf("max 0: %v", err)
	}
}

func TestListAdminsFailClosed(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		srv  *adminsServer
		want error
	}{
		"duplicate ids":       {&adminsServer{total: 3, dupIDs: true}, ErrAPI},
		"malformed role":      {&adminsServer{total: 3, badRole: "00u00001"}, ErrAPI},
		"roles call fails":    {&adminsServer{total: 3, failRoles: "00u00002"}, ErrAPI},
		"user vanished":       {&adminsServer{total: 3, goneUser: "00u00001"}, ErrAPI},
		"user vanished (404)": {&adminsServer{total: 3, goneUser: "00u00000"}, ErrAPI},
	} {
		r := newTestReader(t, tc.srv.handler(), Options{NoRetries: true})
		got, err := r.ListAdmins(ctx, 10)
		if !errors.Is(err, tc.want) || errors.Is(err, ErrNotFound) || len(got.Admins) != 0 || got.More {
			t.Errorf("%s: got=%+v err=%v", name, got, err)
		}
	}
	// The per-user failure happens mid-way: earlier users were already read,
	// and still nothing is returned.
	m := &adminsServer{total: 5, failRoles: "00u00003"}
	r := newTestReader(t, m.handler(), Options{NoRetries: true})
	got, err := r.ListAdmins(ctx, 5)
	if err == nil || len(got.Admins) != 0 || m.count("/api/v1/users/00u00002") != 2 {
		t.Errorf("mid-way: got=%+v err=%v reqs=%v", got, err, m.reqs)
	}
}

func TestListAdminsMalformedAssigneesAndLinks(t *testing.T) {
	serve := func(body string, hdr string) *SDKReader {
		return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hdr != "" {
				w.Header().Add("Link", hdr)
			}
			writeJSON(w, 200, body)
		}), Options{NoRetries: true})
	}
	for name, r := range map[string]*SDKReader{
		"empty id":            serve(`{"value":[{"id":""}]}`, ""),
		"missing id":          serve(`{"value":[{"orn":"x"}]}`, ""),
		"next without cursor": serve(`{"value":[{"id":"00u1"}],"_links":{"next":{"href":"https://x/api/v1/iam/assignees/users"}}}`, ""),
		"header vs body":      serve(`{"value":[{"id":"00u1"}],"_links":{"next":{"href":"https://x/a?after=1"}}}`, `<https://x/a?after=2>; rel="next"`),
	} {
		if _, err := r.ListAdmins(context.Background(), 5); !errors.Is(err, ErrAPI) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A cursor that never advances is a cycle.
	r := serve(`{"value":[{"id":"00u1"}],"_links":{"next":{"href":"https://x/a?after=same"}}}`, "")
	if _, err := r.ListAdmins(context.Background(), 5); !errors.Is(err, ErrAPI) {
		t.Errorf("cycle: %v", err)
	}
}

func TestListAdminsForbidden(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 403, `{"errorCode":"E0000006","errorSummary":"You do not have permission to perform the requested action","errorId":"oae1"}`)
	}), Options{NoRetries: true})
	got, err := r.ListAdmins(context.Background(), 5)
	var ae *APIError
	if !errors.Is(err, ErrForbidden) || !errors.As(err, &ae) || ae.OktaCode != "E0000006" || len(got.Admins) != 0 {
		t.Errorf("got=%+v err=%v", got, err)
	}
	// 403 on the per-user roles call is also FORBIDDEN, not a generic error.
	m := &adminsServer{total: 2}
	h := m.handler()
	r2 := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/roles") {
			writeJSON(w, 403, `{"errorCode":"E0000006","errorSummary":"no"}`)
			return
		}
		h.ServeHTTP(w, req)
	}), Options{NoRetries: true})
	if _, err := r2.ListAdmins(context.Background(), 5); !errors.Is(err, ErrForbidden) {
		t.Errorf("roles 403: %v", err)
	}
}

// customOnlyServer serves one assignee whose roles JSON is given verbatim.
func customOnlyServer(t *testing.T, rolesJSON string) *SDKReader {
	t.Helper()
	return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == "/api/v1/iam/assignees/users":
			writeJSON(w, 200, `{"value":[{"id":"00u1"}]}`)
		case strings.HasSuffix(req.URL.Path, "/roles"):
			writeJSON(w, 200, rolesJSON)
		default:
			writeJSON(w, 200, `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`)
		}
	}), Options{NoRetries: true})
}

func TestListAdminsCustomRoleIDSurvivesSDKDecode(t *testing.T) {
	r := customOnlyServer(t, `[{"id":"irb1","type":"CUSTOM","role":"cr0abc","resource-set":"iam1","label":"Auditors","assignmentType":"USER","status":"ACTIVE"}]`)
	got, err := r.ListAdmins(context.Background(), 5)
	if err != nil || len(got.Admins) != 1 || len(got.Admins[0].Roles) != 1 {
		t.Fatalf("%+v err=%v", got, err)
	}
	if want := (AdminRole{Type: "CUSTOM", Label: "Auditors", AssignmentType: ScopeUser, RoleID: "cr0abc"}); got.Admins[0].Roles[0] != want {
		t.Errorf("role = %+v, want %+v", got.Admins[0].Roles[0], want)
	}
}

func TestListAdminsSanitizesRoleText(t *testing.T) {
	r := customOnlyServer(t, `[{"id":"irb1","type":"CUSTOM","role":"cr0abc","label":"A\u202eB\tC\u001b[31m`+strings.Repeat("x", 300)+`","assignmentType":"GROUP"}]`)
	got, err := r.ListAdmins(context.Background(), 5)
	if err != nil {
		t.Fatal(err)
	}
	l := got.Admins[0].Roles[0].Label
	if strings.ContainsAny(l, "\u202e\t\x1b") || !strings.HasPrefix(l, "A?B?C?[31m") || len([]rune(l)) != maxDetailRunes {
		t.Errorf("label not sanitized/bounded: %q", l)
	}
}

func TestListAdminsServerReturnsMoreThanRequested(t *testing.T) {
	var ids []string
	for i := 0; i < 8; i++ {
		ids = append(ids, fmt.Sprintf(`{"id":"00u%05d"}`, i))
	}
	m := &adminsServer{total: 8}
	h := m.handler()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/api/v1/iam/assignees/users" {
			writeJSON(w, 200, `{"value":[`+strings.Join(ids, ",")+`]}`) // ignores limit
			return
		}
		h.ServeHTTP(w, req)
	}), Options{NoRetries: true})
	got, err := r.ListAdmins(context.Background(), 3)
	if err != nil || !got.More || len(got.Admins) != 3 || m.count("/api/v1/users/") != 6 {
		t.Fatalf("%+v err=%v reqs=%v", got, err, m.reqs)
	}
}

func TestListAdminsEmptyPageWithNextContinues(t *testing.T) {
	calls := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/iam/assignees/users" {
			if strings.HasSuffix(req.URL.Path, "/roles") {
				writeJSON(w, 200, `[]`)
				return
			}
			writeJSON(w, 200, `{"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com"}}`)
			return
		}
		calls++
		if req.URL.Query().Get("after") == "" {
			writeJSON(w, 200, `{"value":[],"_links":{"next":{"href":"https://x/a?after=p2"}}}`)
			return
		}
		writeJSON(w, 200, `{"value":[{"id":"00u1"}]}`)
	}), Options{NoRetries: true})
	got, err := r.ListAdmins(context.Background(), 5)
	if err != nil || calls != 2 || got.More || len(got.Admins) != 1 || got.Admins[0].Roles == nil {
		t.Fatalf("%+v calls=%d err=%v", got, calls, err)
	}
}

func TestListAdminsContextCancelledDuringPerUserReads(t *testing.T) {
	m := &adminsServer{total: 5}
	h := m.handler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h.ServeHTTP(w, req)
		if strings.HasSuffix(req.URL.Path, "/00u00001/roles") {
			cancel()
		}
	}), Options{NoRetries: true})
	got, err := r.ListAdmins(ctx, 5)
	if !errors.Is(err, context.Canceled) || len(got.Admins) != 0 || got.More {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if m.count("/api/v1/users/00u00003") != 0 {
		t.Errorf("kept reading after cancel: %v", m.reqs)
	}
}
