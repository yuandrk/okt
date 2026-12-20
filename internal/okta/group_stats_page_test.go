package okta

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func gsItem(id, name, stats string) string {
	s := `{"id":"` + id + `","type":"OKTA_GROUP","profile":{"name":"` + name + `"}`
	if stats != "" {
		s += `,"_embedded":` + stats
	}
	return s + `}`
}

func TestGroupStatsUnknownCounts(t *testing.T) {
	for _, embedded := range []string{`null`, `{}`, `{"stats":{}}`, `{"stats":{"usersCount":null}}`} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 200, `[`+gsItem("00g1aaaaaaaaaaaaaaaa", "A", embedded)+`]`)
		}), Options{NoRetries: true})
		page, err := r.ListGroupStatsPage(context.Background(), "", 1)
		if err != nil || len(page.Groups) != 1 || page.Groups[0].UsersCount != nil {
			t.Fatalf("embedded %s: %+v, %v", embedded, page, err)
		}
	}
}

func TestListGroupStatsPage(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/groups" || q.Get("limit") != "4" || q.Get("after") != "cur" ||
			q.Get("expand") != "stats" || q.Has("q") || q.Has("filter") || q.Has("search") {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		w.Header().Set("Link", `<https://example.com/api/v1/groups?limit=4&expand=stats&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[`+
			gsItem("00g2aaaaaaaaaaaaaaaa", "B", `{"stats":{"usersCount":5}}`)+`,`+
			gsItem("00g1aaaaaaaaaaaaaaaa", "B", `{"stats":{"usersCount":0}}`)+`,`+
			gsItem("00g3aaaaaaaaaaaaaaaa", "A", "")+`,`+
			gsItem("00g4aaaaaaaaaaaaaaaa", "C", `{"stats":null}`)+`]`)
	}), Options{NoRetries: true})
	got, err := r.ListGroupStatsPage(context.Background(), "cur", 4)
	if err != nil || n != 1 || got.NextAfter != "nxt" || len(got.Groups) != 4 {
		t.Fatalf("n=%d %+v %v", n, got, err)
	}
	wantIDs := []string{"00g3aaaaaaaaaaaaaaaa", "00g1aaaaaaaaaaaaaaaa", "00g2aaaaaaaaaaaaaaaa", "00g4aaaaaaaaaaaaaaaa"}
	for i, id := range wantIDs {
		if got.Groups[i].Group.ID != id {
			t.Fatalf("order %d: %+v", i, got.Groups)
		}
	}
	if got.Groups[0].UsersCount != nil || got.Groups[3].UsersCount != nil {
		t.Errorf("missing/null stats must be unknown: %+v", got.Groups)
	}
	if c := got.Groups[1].UsersCount; c == nil || *c != 0 {
		t.Errorf("explicit zero lost: %+v", got.Groups[1])
	}
	if c := got.Groups[2].UsersCount; c == nil || *c != 5 {
		t.Errorf("positive count lost: %+v", got.Groups[2])
	}
	if g := got.Groups[2].Group; g.Name != "B" || g.Type != "OKTA_GROUP" {
		t.Errorf("group ref: %+v", g)
	}
}

func TestListGroupStatsPageEmptyLastAndMax(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Has("after") || req.URL.Query().Get("limit") != "200" {
			t.Errorf("unexpected %s", req.URL)
		}
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	got, err := r.ListGroupStatsPage(context.Background(), "", MaxGroupStatsLimit)
	if err != nil || len(got.Groups) != 0 || got.NextAfter != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListGroupStatsPageRejectsBadInput(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("request sent: %s", req.URL)
	}), Options{NoRetries: true})
	for _, c := range []struct {
		after string
		limit int
	}{{"", 0}, {"", 201}, {"", -1}, {"bad cursor", 5}, {strings.Repeat("a", 1025), 5}} {
		if _, err := r.ListGroupStatsPage(context.Background(), c.after, c.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestListGroupStatsPageFailsClosed(t *testing.T) {
	good := gsItem("00g1aaaaaaaaaaaaaaaa", "A", `{"stats":{"usersCount":1}}`)
	path := `https://example.com/api/v1/groups`
	link := func(target string) string { return `<` + target + `>; rel="next"` }
	cases := map[string]struct{ body, link string }{
		"null body":         {`null`, ""},
		"object body":       {`{}`, ""},
		"null item":         {`[null]`, ""},
		"empty id":          {`[` + gsItem("", "A", "") + `]`, ""},
		"padded id":         {`[` + gsItem(" 00g1", "A", "") + `]`, ""},
		"duplicate group":   {`[` + good + `,` + good + `]`, ""},
		"negative count":    {`[` + gsItem("00g1aaaaaaaaaaaaaaaa", "A", `{"stats":{"usersCount":-1}}`) + `]`, ""},
		"string count":      {`[` + gsItem("00g1aaaaaaaaaaaaaaaa", "A", `{"stats":{"usersCount":"x"}}`) + `]`, ""},
		"over limit":        {`[` + good + `,` + gsItem("00g2aaaaaaaaaaaaaaaa", "B", "") + `,` + gsItem("00g3aaaaaaaaaaaaaaaa", "C", "") + `]`, ""},
		"link other path":   {`[` + good + `]`, link(`https://example.com/api/v1/apps?after=n`)},
		"link other host":   {`[` + good + `]`, link(`https://evil.example/api/v1/groups?after=n`)},
		"link other scheme": {`[` + good + `]`, link(`http://example.com/api/v1/groups?after=n`)},
		"link other limit":  {`[` + good + `]`, link(path + `?limit=3&after=n`)},
		"link other expand": {`[` + good + `]`, link(path + `?expand=x&after=n`)},
		"link extra q":      {`[` + good + `]`, link(path + `?after=n&q=x`)},
		"link filter":       {`[` + good + `]`, link(path + `?after=n&filter=x`)},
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
			got, err := r.ListGroupStatsPage(context.Background(), "cur", 2)
			if !errors.Is(err, ErrAPI) || len(got.Groups) != 0 || got.NextAfter != "" {
				t.Fatalf("got %+v err %v", got, err)
			}
		})
	}
}

func TestListGroupStatsPageAPIErrors(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{{403, `{"errorCode":"E0000006","errorSummary":"x"}`, ErrForbidden}, {500, `{"errorCode":"E0000009","errorSummary":"x"}`, ErrAPI}} {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			writeJSON(w, c.status, c.body)
		}), Options{NoRetries: true})
		got, err := r.ListGroupStatsPage(context.Background(), "", 5)
		if !errors.Is(err, c.want) || len(got.Groups) != 0 || got.NextAfter != "" {
			t.Errorf("%d: %+v %v", c.status, got, err)
		}
	}
}

func TestListGroupStatsPageBudgetAndCancel(t *testing.T) {
	n := 0
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n++
		writeJSON(w, 200, `[`+gsItem("00g1aaaaaaaaaaaaaaaa", "A", "")+`]`)
	}), Options{NoRetries: true})
	ctx, _ := withBudget(0)
	if _, err := r.ListGroupStatsPage(ctx, "", 2); !errors.Is(err, ErrRequestBudgetExceeded) || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	ctx, b := withBudget(1)
	if _, err := r.ListGroupStatsPage(ctx, "", 2); err != nil || n != 1 || b.Exceeded() {
		t.Fatalf("n=%d err=%v", n, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.ListGroupStatsPage(cctx, "", 2); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
