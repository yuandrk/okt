package okta

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type presenceServer struct {
	mu    sync.Mutex
	reqs  []string // "path?rawquery"
	users func(w http.ResponseWriter)
	grps  func(w http.ResponseWriter)
}

func (p *presenceServer) reader(t *testing.T) *SDKReader {
	return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		p.mu.Lock()
		p.reqs = append(p.reqs, req.Method+" "+req.URL.Path+"?"+req.URL.RawQuery)
		p.mu.Unlock()
		switch req.URL.Path {
		case "/api/v1/apps/0oa1/users":
			p.users(w)
		case "/api/v1/apps/0oa1/groups":
			p.grps(w)
		default:
			writeJSON(w, 404, oktaNotFound)
		}
	}), Options{NoRetries: true})
}

func body(s string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { writeJSON(w, 200, s) }
}

func withLink(l, s string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.Header().Set("Link", l); writeJSON(w, 200, s) }
}

func status(code int) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { writeJSON(w, code, `{"errorCode":"E0000006"}`) }
}

const (
	userItem  = `{"id":"asg1","scope":"USER","credentials":{"userName":"secret"},"profile":{"email":"x@example.com"},"_embedded":{"user":{"profile":{"login":"a@example.com"}}}}`
	groupItem = `{"id":"00g1","priority":0,"profile":{"secret":"x"}}`
)

func TestAppPresenceRequestsAndVerdicts(t *testing.T) {
	for name, c := range map[string]struct {
		users, groups func(http.ResponseWriter)
		want          bool
		reqs          []string
	}{
		"user short circuit": {body(`[` + userItem + `]`), nil, true, []string{"GET /api/v1/apps/0oa1/users?limit=1"}},
		"user with next":     {withLink(`</api/v1/apps/0oa1/users?after=c1&limit=1>; rel="next"`, `[`+userItem+`]`), nil, true, []string{"GET /api/v1/apps/0oa1/users?limit=1"}},
		"group only":         {body(`[]`), body(`[` + groupItem + `]`), true, []string{"GET /api/v1/apps/0oa1/users?limit=1", "GET /api/v1/apps/0oa1/groups?limit=20"}},
		"group with next":    {body(`[]`), withLink(`</api/v1/apps/0oa1/groups?after=c1&limit=20>; rel="next"`, `[`+groupItem+`]`), true, []string{"GET /api/v1/apps/0oa1/users?limit=1", "GET /api/v1/apps/0oa1/groups?limit=20"}},
		"both empty":         {body(`[]`), body(`[]`), false, []string{"GET /api/v1/apps/0oa1/users?limit=1", "GET /api/v1/apps/0oa1/groups?limit=20"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := &presenceServer{users: c.users, grps: c.groups}
			got, err := p.reader(t).GetAppAssignmentPresence(context.Background(), "0oa1")
			if err != nil || got != c.want || strings.Join(p.reqs, ",") != strings.Join(c.reqs, ",") {
				t.Fatalf("got %v err %v reqs %v", got, err, p.reqs)
			}
		})
	}
}

func TestAppPresenceFailsClosed(t *testing.T) {
	nextU := `</api/v1/apps/0oa1/users?after=c1&limit=1>; rel="next"`
	nextG := `</api/v1/apps/0oa1/groups?after=c1&limit=20>; rel="next"`
	big := make([]string, 21)
	for i := range big {
		big[i] = `{"id":"g` + string(rune('a'+i)) + `"}`
	}
	cases := map[string]struct{ users, groups func(http.ResponseWriter) }{
		"users null":                  {body(`null`), nil},
		"user with malformed link":    {withLink(`garbage`, `[`+userItem+`]`), nil},
		"users empty with next":       {withLink(nextU, `[]`), nil},
		"users empty bad next":        {withLink(`garbage`, `[]`), nil},
		"users empty foreign next":    {withLink(`<https://example.invalid/api/v1/apps/0oa1/users?after=c>; rel="next"`, `[]`), nil},
		"users empty next no after":   {withLink(`</api/v1/apps/0oa1/users?limit=1>; rel="next"`, `[]`), nil},
		"users oversized":             {body(`[` + userItem + `,{"id":"asg2","scope":"USER"}]`), nil},
		"users no id":                 {body(`[{"scope":"USER"}]`), nil},
		"users bad id":                {body(`[{"id":" a","scope":"USER"}]`), nil},
		"users bad scope":             {body(`[{"id":"a","scope":"OTHER"}]`), nil},
		"users no scope":              {body(`[{"id":"a"}]`), nil},
		"users not array":             {body(`{"id":"a"}`), nil},
		"users 204":                   {func(w http.ResponseWriter) { w.WriteHeader(204) }, nil},
		"groups null":                 {body(`[]`), body(`null`)},
		"groups empty with next":      {body(`[]`), withLink(nextG, `[]`)},
		"groups empty bad next":       {body(`[]`), withLink(`garbage`, `[]`)},
		"groups oversized":            {body(`[]`), body(`[` + strings.Join(big, ",") + `]`)},
		"groups no id":                {body(`[]`), body(`[{"priority":0}]`)},
		"groups bad id":               {body(`[]`), body(`[{"id":"a\u0000"}]`)},
		"groups duplicate":            {body(`[]`), body(`[{"id":"a"},{"id":"a"}]`)},
		"groups not array":            {body(`[]`), body(`"x"`)},
		"groups empty next dup limit": {body(`[]`), withLink(`</api/v1/apps/0oa1/groups?after=c&limit=50>; rel="next"`, `[]`)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := &presenceServer{users: c.users, grps: c.groups}
			got, err := p.reader(t).GetAppAssignmentPresence(context.Background(), "0oa1")
			if !errors.Is(err, ErrAPI) || got {
				t.Fatalf("got %v err %v", got, err)
			}
			if strings.HasPrefix(name, "users") && len(p.reqs) != 1 {
				t.Errorf("users failure must not query groups: %v", p.reqs)
			}
		})
	}
}

func TestAppPresenceErrorsAndPrivacy(t *testing.T) {
	// A users failure never falls through to groups.
	for code, want := range map[int]error{403: ErrForbidden, 404: ErrNotFound, 401: ErrUnauthorized, 500: ErrAPI} {
		p := &presenceServer{users: status(code), grps: body(`[` + groupItem + `]`)}
		got, err := p.reader(t).GetAppAssignmentPresence(context.Background(), "0oa1")
		if !errors.Is(err, want) || got || len(p.reqs) != 1 {
			t.Errorf("users %d: got %v err %v reqs %v", code, got, err, p.reqs)
		}
		p = &presenceServer{users: body(`[]`), grps: status(code)}
		got, err = p.reader(t).GetAppAssignmentPresence(context.Background(), "0oa1")
		if !errors.Is(err, want) || got || len(p.reqs) != 2 {
			t.Errorf("groups %d: got %v err %v reqs %v", code, got, err, p.reqs)
		}
	}
	// Error text never carries response content.
	p := &presenceServer{users: body(`[{"id":"asg1\u0000","scope":"USER","profile":{"email":"leak@example.com"}}]`)}
	_, err := p.reader(t).GetAppAssignmentPresence(context.Background(), "0oa1")
	if err == nil || strings.Contains(err.Error(), "leak@example.com") {
		t.Errorf("privacy: %v", err)
	}
}

func TestAppPresenceInvalidAppIDNoIO(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { n++; writeJSON(w, 200, `[]`) }), Options{NoRetries: true})
	for _, id := range []string{"", ".", "..", "a/b", `a\b`, " a", "a\x00", "a\n"} {
		if got, err := r.GetAppAssignmentPresence(context.Background(), id); !errors.Is(err, ErrAPI) || got {
			t.Errorf("%q: %v %v", id, got, err)
		}
	}
	if n != 0 {
		t.Errorf("I/O before validation: %d", n)
	}
}

func TestAppPresenceBudgetAndCancel(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { n++; writeJSON(w, 200, `[]`) }), Options{NoRetries: true})

	// Budget of 1 allows the user probe; the group probe is refused.
	ctx := WithRequestBudget(context.Background(), NewRequestBudget(1))
	got, err := r.GetAppAssignmentPresence(ctx, "0oa1")
	if !errors.Is(err, ErrRequestBudgetExceeded) || got || n != 1 {
		t.Fatalf("budget 1: %v %v n=%d", got, err, n)
	}
	n = 0
	ctx = WithRequestBudget(context.Background(), NewRequestBudget(2))
	if got, err := r.GetAppAssignmentPresence(ctx, "0oa1"); err != nil || got || n != 2 {
		t.Fatalf("budget 2: %v %v n=%d", got, err, n)
	}
	n = 0
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.GetAppAssignmentPresence(cctx, "0oa1"); !errors.Is(err, context.Canceled) || errors.Is(err, ErrAPI) || n != 0 {
		t.Fatalf("cancel: %v n=%d", err, n)
	}
}
