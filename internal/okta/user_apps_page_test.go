package okta

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const testUID = "00u1aaaaaaaaaaaaaaaa"

func uaItem(id, label, status, scope, uid, astatus string) string {
	return `{"id":"` + id + `","label":"` + label + `","name":"n","status":"` + status + `","signOnMode":"SAML_2_0","_embedded":{"user":{"id":"` + uid + `","scope":"` + scope + `","status":"` + astatus + `","credentials":{"userName":"secret"},"profile":{"x":"y"}}}}`
}

func TestListUserAppsPage(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/apps" || q.Get("filter") != `user.id eq "`+testUID+`"` ||
			q.Get("expand") != "user/"+testUID || q.Get("limit") != "2" || q.Get("after") != "cur" {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		w.Header().Set("Link", `<https://example.com/api/v1/apps?filter=user.id+eq+%22`+testUID+`%22&expand=user%2F`+testUID+`&limit=2&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[`+uaItem("0oa2aaaaaaaaaaaaaaaa", "B", "INACTIVE", "GROUP", testUID, "PROVISIONED")+`,`+
			uaItem("0oa1aaaaaaaaaaaaaaaa", "B", "ACTIVE", "USER", testUID, "ACTIVE")+`]`)
	}), Options{NoRetries: true})
	got, err := r.ListUserAppsPage(context.Background(), testUID, "cur", 2)
	if err != nil {
		t.Fatal(err)
	}
	want := UserAppsPage{NextAfter: "nxt", Apps: []UserApp{
		{App: App{ID: "0oa1aaaaaaaaaaaaaaaa", Label: "B", Name: "n", Status: "ACTIVE", SignOnMode: "SAML_2_0"}, Scope: "USER", AssignmentStatus: "ACTIVE"},
		{App: App{ID: "0oa2aaaaaaaaaaaaaaaa", Label: "B", Name: "n", Status: "INACTIVE", SignOnMode: "SAML_2_0"}, Scope: "GROUP", AssignmentStatus: "PROVISIONED"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestListUserAppsPageEmptyLast(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Has("after") {
			t.Errorf("unexpected after: %s", req.URL)
		}
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	got, err := r.ListUserAppsPage(context.Background(), testUID, "", 20)
	if err != nil || len(got.Apps) != 0 || got.NextAfter != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListUserAppsPageRejectsBadInput(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("request sent: %s", req.URL)
	}), Options{NoRetries: true})
	for _, c := range []struct {
		id, after string
		limit     int
	}{{"", "", 5}, {testUID + `" or id eq "x`, "", 5}, {"a/b", "", 5}, {" x", "", 5}, {testUID, "", 0}, {testUID, "", 21}, {testUID, "bad cursor", 5}} {
		if _, err := r.ListUserAppsPage(context.Background(), c.id, c.after, c.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestListUserAppsPageFailsClosed(t *testing.T) {
	good := uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "ACTIVE")
	link := func(q string) string {
		return `<https://example.com/api/v1/apps?` + q + `>; rel="next"`
	}
	base := `filter=user.id+eq+%22` + testUID + `%22&expand=user%2F` + testUID + `&limit=2`
	cases := map[string]struct{ body, link string }{
		"no embedded":       {`[{"id":"0oa1aaaaaaaaaaaaaaaa","label":"A","status":"ACTIVE"}]`, ""},
		"user mismatch":     {`[` + uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", "00u2bbbbbbbbbbbbbbbb", "ACTIVE") + `]`, ""},
		"bad scope":         {`[` + uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "ORG", testUID, "ACTIVE") + `]`, ""},
		"missing status":    {`[` + uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "") + `]`, ""},
		"empty app id":      {`[` + uaItem("", "A", "ACTIVE", "USER", testUID, "ACTIVE") + `]`, ""},
		"duplicate app":     {`[` + good + `,` + good + `]`, ""},
		"over limit":        {`[` + good + `,` + uaItem("0oa2aaaaaaaaaaaaaaaa", "B", "ACTIVE", "USER", testUID, "ACTIVE") + `,` + uaItem("0oa3aaaaaaaaaaaaaaaa", "C", "ACTIVE", "USER", testUID, "ACTIVE") + `]`, ""},
		"null body":         {`null`, ""},
		"link other path":   {`[` + good + `]`, `<https://example.com/api/v1/users?after=n>; rel="next"`},
		"link other host":   {`[` + good + `]`, `<https://evil.example/api/v1/apps?` + base + `&after=n>; rel="next"`},
		"link other filter": {`[` + good + `]`, link(`filter=status+eq+%22ACTIVE%22&expand=user%2F` + testUID + `&limit=2&after=n`)},
		"link other expand": {`[` + good + `]`, link(`filter=user.id+eq+%22` + testUID + `%22&expand=user%2Fother&limit=2&after=n`)},
		"link other limit":  {`[` + good + `]`, link(strings.Replace(base, "limit=2", "limit=3", 1) + `&after=n`)},
		"link extra param":  {`[` + good + `]`, link(base + `&after=n&q=x`)},
		"link no after":     {`[` + good + `]`, link(base)},
		"link same after":   {`[` + good + `]`, link(base + `&after=cur`)},
		"link two nexts":    {`[` + good + `]`, link(base+`&after=a`) + `, ` + link(base+`&after=b`)},
		"link malformed":    {`[` + good + `]`, `garbage`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if c.link != "" {
					w.Header().Set("Link", c.link)
				}
				writeJSON(w, 200, c.body)
			}), Options{NoRetries: true})
			got, err := r.ListUserAppsPage(context.Background(), testUID, "cur", 2)
			if !errors.Is(err, ErrAPI) || len(got.Apps) != 0 || got.NextAfter != "" {
				t.Fatalf("got %+v err %v", got, err)
			}
		})
	}
}

func TestListUserAppsPageAPIErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{{404, oktaNotFound, ErrNotFound}, {500, `{"errorCode":"E0000009","errorSummary":"x"}`, ErrAPI}} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			writeJSON(w, c.status, c.body)
		}), Options{NoRetries: true})
		got, err := r.ListUserAppsPage(context.Background(), testUID, "", 5)
		if !errors.Is(err, c.want) || len(got.Apps) != 0 {
			t.Errorf("%d: %+v %v", c.status, got, err)
		}
	}
}

func TestListUserAppsPageSingleRequest(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		w.Header().Set("Link", `<https://example.com/api/v1/apps?filter=user.id+eq+%22`+testUID+`%22&expand=user%2F`+testUID+`&limit=2&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[`+uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "ACTIVE")+`]`)
	}), Options{NoRetries: true})
	got, err := r.ListUserAppsPage(context.Background(), testUID, "", 2)
	if err != nil || n != 1 || got.NextAfter != "nxt" || len(got.Apps) != 1 {
		t.Fatalf("n=%d %+v %v", n, got, err)
	}
}

// Malformed, truncated and wrong-status 200 bodies fail closed without
// echoing any response bytes.
func TestListUserAppsPageBadBodies(t *testing.T) {
	const leak = "SECRETLEAK"
	for name, body := range map[string]string{
		"not json":     `<html>` + leak + `</html>`,
		"truncated":    `[{"id":"0oa1aaaaaaaaaaaaaaaa","label":"` + leak,
		"object":       `{"id":"` + leak + `"}`,
		"empty":        ``,
		"bad app id":   `[` + uaItem("a/b", leak, "ACTIVE", "USER", testUID, "ACTIVE") + `]`,
		"dotdot app":   `[` + uaItem("..", leak, "ACTIVE", "USER", testUID, "ACTIVE") + `]`,
		"space app id": `[` + uaItem(" 0oa1", leak, "ACTIVE", "USER", testUID, "ACTIVE") + `]`,
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				n++
				writeJSON(w, 200, body)
			}), Options{NoRetries: true})
			_, err := r.ListUserAppsPage(context.Background(), testUID, "", 2)
			if err == nil || strings.Contains(err.Error(), leak) || n != 1 {
				t.Fatalf("n=%d err=%v", n, err)
			}
		})
	}
}

// A body cut short of its Content-Length is a read error, not a decode
// error: it must not be recovered from the partial bytes.
func TestListUserAppsPageIncompleteRead(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`[` + uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "ACTIVE") + `]`))
	}), Options{NoRetries: true})
	got, err := r.ListUserAppsPage(context.Background(), testUID, "", 2)
	if err == nil || len(got.Apps) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListUserAppsPageNon200NotRecovered(t *testing.T) {
	for _, st := range []int{201, 204, 401, 403, 429, 500} {
		n := 0
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			n++
			writeJSON(w, st, `[`+uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "ACTIVE")+`]`)
		}), Options{NoRetries: true})
		got, err := r.ListUserAppsPage(context.Background(), testUID, "", 2)
		if err == nil || len(got.Apps) != 0 || n != 1 {
			t.Errorf("%d: n=%d %+v %v", st, n, got, err)
		}
	}
}

func TestUserAppsRetryBoundaries(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		rt := &auditTransport{fn: script(wait429(5))}
		r := readerOverTransport(t, rt, Options{})
		synctest.Test(t, func(t *testing.T) {
			ctx, _ := withWait(context.Background(), 0)
			want := ErrWaitBudgetExceeded
			if deadline {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				want = context.DeadlineExceeded
			}
			page, err := r.ListUserAppsPage(ctx, testUID, "", 2)
			if !errors.Is(err, want) || rt.calls() != 1 || len(page.Apps) != 0 {
				t.Fatalf("want %v; got %v, calls=%d, page=%+v", want, err, rt.calls(), page)
			}
		})
	}
}

func TestListUserAppsPageBudgetAndCancel(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		writeJSON(w, 200, `[`+uaItem("0oa1aaaaaaaaaaaaaaaa", "A", "ACTIVE", "USER", testUID, "ACTIVE")+`]`)
	}), Options{NoRetries: true})
	ctx, _ := withBudget(0)
	if _, err := r.ListUserAppsPage(ctx, testUID, "", 2); !errors.Is(err, ErrRequestBudgetExceeded) || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	ctx, b := withBudget(1)
	if _, err := r.ListUserAppsPage(ctx, testUID, "", 2); err != nil || n != 1 || b.Exceeded() {
		t.Fatalf("n=%d err=%v", n, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.ListUserAppsPage(cctx, testUID, "", 2); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
