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

const testGID = "00g1aaaaaaaaaaaaaaaa"

func gaItem(id, label string) string {
	return `{"id":"` + id + `","label":"` + label + `","name":"n","status":"ACTIVE","signOnMode":"SAML_2_0","credentials":{"userName":"secret"}}`
}

func TestListGroupAppsPage(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/groups/"+testGID+"/apps" || q.Get("limit") != "2" || q.Get("after") != "cur" {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		w.Header().Set("Link", `<https://example.com/api/v1/groups/`+testGID+`/apps?limit=2&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[`+gaItem("0oa2aaaaaaaaaaaaaaaa", "B")+`,`+gaItem("0oa1aaaaaaaaaaaaaaaa", "B")+`]`)
	}), Options{NoRetries: true})
	got, err := r.ListGroupAppsPage(context.Background(), testGID, "cur", 2)
	if err != nil {
		t.Fatal(err)
	}
	want := AppsPage{NextAfter: "nxt", Apps: []App{
		{ID: "0oa1aaaaaaaaaaaaaaaa", Label: "B", Name: "n", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
		{ID: "0oa2aaaaaaaaaaaaaaaa", Label: "B", Name: "n", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestListGroupAppsPageEmptyLastAndMax(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Has("after") || req.URL.Query().Get("limit") != "200" {
			t.Errorf("unexpected %s", req.URL)
		}
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	got, err := r.ListGroupAppsPage(context.Background(), testGID, "", MaxAppsPageLimit)
	if err != nil || len(got.Apps) != 0 || got.NextAfter != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListGroupAppsPageRejectsBadInput(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("request sent: %s", req.URL)
	}), Options{NoRetries: true})
	for _, c := range []struct {
		id, after string
		limit     int
	}{{"", "", 5}, {"a/b", "", 5}, {"..", "", 5}, {".", "", 5}, {`a\b`, "", 5}, {" g", "", 5}, {"g\n", "", 5},
		{testGID, "", 0}, {testGID, "", 201}, {testGID, "", -1}, {testGID, "bad cursor", 5}, {testGID, strings.Repeat("a", 1025), 5}} {
		if _, err := r.ListGroupAppsPage(context.Background(), c.id, c.after, c.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestListGroupAppsPageFailsClosed(t *testing.T) {
	good := gaItem("0oa1aaaaaaaaaaaaaaaa", "A")
	path := `https://example.com/api/v1/groups/` + testGID + `/apps`
	link := func(target string) string { return `<` + target + `>; rel="next"` }
	cases := map[string]struct{ body, link string }{
		"null body":         {`null`, ""},
		"object body":       {`{}`, ""},
		"empty app id":      {`[` + gaItem("", "A") + `]`, ""},
		"slash app id":      {`[` + gaItem("a/b", "A") + `]`, ""},
		"dotdot app id":     {`[` + gaItem("..", "A") + `]`, ""},
		"space app id":      {`[` + gaItem(" 0oa1", "A") + `]`, ""},
		"duplicate app":     {`[` + good + `,` + good + `]`, ""},
		"over limit":        {`[` + good + `,` + gaItem("0oa2aaaaaaaaaaaaaaaa", "B") + `,` + gaItem("0oa3aaaaaaaaaaaaaaaa", "C") + `]`, ""},
		"link other group":  {`[` + good + `]`, link(`https://example.com/api/v1/groups/00g2bbbbbbbbbbbbbbbb/apps?after=n`)},
		"link other path":   {`[` + good + `]`, link(`https://example.com/api/v1/apps?after=n`)},
		"link other host":   {`[` + good + `]`, link(`https://evil.example/api/v1/groups/` + testGID + `/apps?after=n`)},
		"link other scheme": {`[` + good + `]`, link(`http://example.com/api/v1/groups/` + testGID + `/apps?after=n`)},
		"link other limit":  {`[` + good + `]`, link(path + `?limit=3&after=n`)},
		"link extra param":  {`[` + good + `]`, link(path + `?after=n&q=x`)},
		"link no after":     {`[` + good + `]`, link(path + `?limit=2`)},
		"link empty after":  {`[` + good + `]`, link(path + `?after=`)},
		"link two afters":   {`[` + good + `]`, link(path + `?after=a&after=b`)},
		"link same after":   {`[` + good + `]`, link(path + `?after=cur`)},
		"link two nexts":    {`[` + good + `]`, link(path+`?after=a`) + `, ` + link(path+`?after=b`)},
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
			got, err := r.ListGroupAppsPage(context.Background(), testGID, "cur", 2)
			if !errors.Is(err, ErrAPI) || len(got.Apps) != 0 || got.NextAfter != "" {
				t.Fatalf("got %+v err %v", got, err)
			}
		})
	}
}

func TestListGroupAppsPageEscapedGroupID(t *testing.T) {
	const gid = "g 1?x#y"
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/api/v1/groups/"+gid+"/apps" || req.URL.RawQuery != "limit=1" {
			t.Errorf("unexpected %s (%s)", req.URL, req.URL.RawPath)
		}
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	if _, err := r.ListGroupAppsPage(context.Background(), gid, "", 1); err != nil {
		t.Fatal(err)
	}
}

func TestListGroupAppsPageNoLeakOnBadBody(t *testing.T) {
	const leak = "SECRETLEAK"
	for name, body := range map[string]string{
		"not json":  `<html>` + leak + `</html>`,
		"truncated": `[{"id":"0oa1aaaaaaaaaaaaaaaa","label":"` + leak,
		"bad id":    `[` + gaItem("a/b", leak) + `]`,
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				n++
				writeJSON(w, 200, body)
			}), Options{NoRetries: true})
			_, err := r.ListGroupAppsPage(context.Background(), testGID, "", 2)
			if err == nil || strings.Contains(err.Error(), leak) || n != 1 {
				t.Fatalf("n=%d err=%v", n, err)
			}
		})
	}
}

func TestListGroupAppsPageAPIErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{{404, oktaNotFound, ErrNotFound}, {403, `{"errorCode":"E0000006","errorSummary":"x"}`, ErrForbidden}, {500, `{"errorCode":"E0000009","errorSummary":"x"}`, ErrAPI}} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			writeJSON(w, c.status, c.body)
		}), Options{NoRetries: true})
		got, err := r.ListGroupAppsPage(context.Background(), testGID, "", 5)
		if !errors.Is(err, c.want) || len(got.Apps) != 0 || got.NextAfter != "" {
			t.Errorf("%d: %+v %v", c.status, got, err)
		}
	}
}

func TestListGroupAppsPageSingleRequest(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		w.Header().Set("Link", `<https://example.com/api/v1/groups/`+testGID+`/apps?after=nxt>; rel="next"`)
		writeJSON(w, 200, `[`+gaItem("0oa1aaaaaaaaaaaaaaaa", "A")+`]`)
	}), Options{NoRetries: true})
	got, err := r.ListGroupAppsPage(context.Background(), testGID, "", 2)
	if err != nil || n != 1 || got.NextAfter != "nxt" || len(got.Apps) != 1 {
		t.Fatalf("n=%d %+v %v", n, got, err)
	}
}

func TestGroupAppsRetryBoundaries(t *testing.T) {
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
			page, err := r.ListGroupAppsPage(ctx, testGID, "", 2)
			if !errors.Is(err, want) || rt.calls() != 1 || len(page.Apps) != 0 {
				t.Fatalf("want %v; got %v, calls=%d, page=%+v", want, err, rt.calls(), page)
			}
		})
	}
}

func TestListGroupAppsPageBudgetAndCancel(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		writeJSON(w, 200, `[`+gaItem("0oa1aaaaaaaaaaaaaaaa", "A")+`]`)
	}), Options{NoRetries: true})
	ctx, _ := withBudget(0)
	if _, err := r.ListGroupAppsPage(ctx, testGID, "", 2); !errors.Is(err, ErrRequestBudgetExceeded) || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	ctx, b := withBudget(1)
	if _, err := r.ListGroupAppsPage(ctx, testGID, "", 2); err != nil || n != 1 || b.Exceeded() {
		t.Fatalf("n=%d err=%v", n, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.ListGroupAppsPage(cctx, testGID, "", 2); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
