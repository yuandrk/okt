package okta

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestValidUserSearchTerm(t *testing.T) {
	for _, s := range []string{"abc", "a@b", "日本語", "😀😀😀", "O'Brien", `say "hi"`, `a\b`, "Éric", "john smith", strings.Repeat("x", 128), strings.Repeat("é", 64), `a" or id eq "x`} {
		if !ValidUserSearchTerm(s) {
			t.Errorf("%q must be valid", s)
		}
	}
	for _, s := range []string{"", "a", "ab", "日本", "😀😀", "@", "a@", " abc", "abc ", "a ", "\tabc", "a\nb", "a\x00b", "a\x7fb", "\xff", "a\xc3", strings.Repeat("x", 129), strings.Repeat("é", 65), "\u0085xx"} {
		if ValidUserSearchTerm(s) {
			t.Errorf("%q must be invalid", s)
		}
	}
}

func TestUserSearchExpressionEscaping(t *testing.T) {
	got := userSearchExpression(`a" or profile.login pr or "b\`)
	lit := `"a\" or profile.login pr or \"b\\"`
	want := "profile.firstName co " + lit + " or profile.lastName co " + lit + " or profile.email co " + lit + " or profile.login co " + lit
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestSearchUsersPage(t *testing.T) {
	const term = `O'Br"ien\ Éric`
	search := userSearchExpression(term)
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/users" || q.Get("search") != search || q.Get("limit") != "3" || q.Get("after") != "cur" ||
			q.Has("q") || q.Has("filter") || len(q) != 3 {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		encoded := strings.ReplaceAll(url.QueryEscape(search), "+", "%20")
		w.Header().Set("Link", `</api/v1/users?search=`+encoded+`&limit=3&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[
 {"id":"00u2","status":"ACTIVE","profile":{"login":"b@example.com","email":"secret@example.com","firstName":"Bo","lastName":"B","mobilePhone":"555"}},
 {"id":"00u3","status":"SUSPENDED","profile":{"login":"a@example.com","displayName":"Al\u00a0Lee"}},
 {"id":"00u1","status":"ACTIVE","profile":{"login":"a@example.com","firstName":"Sam"}}]`)
	}), Options{NoRetries: true})
	got, err := r.ListUsersBySearchPage(context.Background(), term, "cur", 3)
	if err != nil || calls.Load() != 1 {
		t.Fatalf("%v calls=%d", err, calls.Load())
	}
	want := UserSearchPage{NextAfter: "nxt", Users: []SearchUser{
		{ID: "00u1", Login: "a@example.com", DisplayName: "Sam", Status: "ACTIVE"},
		{ID: "00u3", Login: "a@example.com", DisplayName: "Al\u00a0Lee", Status: "SUSPENDED"},
		{ID: "00u2", Login: "b@example.com", DisplayName: "Bo B", Status: "ACTIVE"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestSearchUsersPagePagination(t *testing.T) {
	search := userSearchExpression("alx")
	link := func(after string) string {
		return `<?search=` + url.QueryEscape(search) + `&limit=2&after=` + after + `>; rel="next"`
	}
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Query().Get("after") {
		case "":
			w.Header().Set("Link", link("p%2B2"))
			writeJSON(w, 200, `[{"id":"z","status":"ACTIVE","profile":{"login":"x"}}]`)
		case "p+2":
			w.Header().Set("Link", link("last"))
			writeJSON(w, 200, `[]`)
		case "last":
			writeJSON(w, 200, `[{"id":"a","status":"ACTIVE","profile":{"login":"y"}}]`)
		default:
			t.Error("unexpected cursor")
			writeJSON(w, 400, `{}`)
		}
	}), Options{NoRetries: true})
	after := ""
	for i, want := range []UserSearchPage{
		{[]SearchUser{{"z", "x", "", "ACTIVE"}}, "p+2"},
		{[]SearchUser{}, "last"},
		{[]SearchUser{{"a", "y", "", "ACTIVE"}}, ""},
	} {
		got, err := r.ListUsersBySearchPage(context.Background(), "alx", after, 2)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("page %d: %+v, %v", i, got, err)
		}
		after = got.NextAfter
	}
}

func TestSearchUsersPageRejectsWithoutNetwork(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	for name, tc := range map[string]struct {
		term, after string
		limit       int
	}{
		"empty": {"", "", 5}, "short": {"ab", "", 5}, "short rune": {"日本", "", 5}, "space": {" abc", "", 5}, "control": {"a\nbc", "", 5}, "long": {strings.Repeat("x", 129), "", 5},
		"zero": {"abc", "", 0}, "big": {"abc", "", 201}, "after": {"abc", "a b", 5},
	} {
		if _, err := r.ListUsersBySearchPage(context.Background(), tc.term, tc.after, tc.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("requests sent: %d", calls.Load())
	}
}

func TestSearchUsersPageFailsClosed(t *testing.T) {
	good := url.QueryEscape(userSearchExpression("alx"))
	for name, tc := range map[string]struct{ body, link string }{
		"null":            {"null", ""},
		"empty ID":        {`[{"id":"","status":"ACTIVE","profile":{"login":"a"}}]`, ""},
		"bad ID":          {`[{"id":"a/b","status":"ACTIVE","profile":{"login":"a"}}]`, ""},
		"empty login":     {`[{"id":"u","status":"ACTIVE","profile":{"login":""}}]`, ""},
		"control login":   {`[{"id":"u","status":"ACTIVE","profile":{"login":"a\u001b[31m"}}]`, ""},
		"empty status":    {`[{"id":"u","status":"","profile":{"login":"a"}}]`, ""},
		"duplicate ID":    {`[{"id":"u","status":"ACTIVE","profile":{"login":"a"}},{"id":"u","status":"ACTIVE","profile":{"login":"b"}}]`, ""},
		"over-return":     {`[{"id":"a","status":"A","profile":{"login":"a"}},{"id":"b","status":"A","profile":{"login":"b"}},{"id":"c","status":"A","profile":{"login":"c"}}]`, ""},
		"other host":      {"[]", `<https://wrong.example/api/v1/users?after=x&search=` + good + `&limit=2>; rel=next`},
		"other path":      {"[]", `</api/v1/groups?after=x&search=` + good + `&limit=2>; rel=next`},
		"bad syntax":      {"[]", `bad`},
		"duplicate after": {"[]", `<?after=a&after=b&search=` + good + `&limit=2>; rel=next`},
		"bad token":       {"[]", `<?after=x%0a&search=` + good + `&limit=2>; rel=next`},
		"size changed":    {"[]", `<?after=x&search=` + good + `&limit=3>; rel=next`},
		"search changed":  {"[]", `<?after=x&search=profile.login+pr&limit=2>; rel=next`},
		"search missing":  {"[]", `<?after=x&limit=2>; rel=next`},
		"extra param":     {"[]", `<?after=x&search=` + good + `&limit=2&filter=x>; rel=next`},
		"stalled":         {"[]", `<?after=cur&search=` + good + `&limit=2>; rel=next`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.link != "" {
					w.Header().Set("Link", tc.link)
				}
				writeJSON(w, 200, tc.body)
			}), Options{NoRetries: true})
			got, err := r.ListUsersBySearchPage(context.Background(), "alx", "cur", 2)
			if !errors.Is(err, ErrAPI) || got.Users != nil || got.NextAfter != "" {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
}

func TestSearchUsersInvalidCriteria(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 400, `{"errorCode":"E0000031","errorSummary":"Invalid search criteria: private-term"}`)
	}), Options{NoRetries: true})
	page, err := r.ListUsersBySearchPage(context.Background(), "private-term", "", 5)
	if !errors.Is(err, ErrAPI) || strings.Contains(err.Error(), "private-term") || page.Users != nil || page.NextAfter != "" {
		t.Fatalf("400: %+v, %v", page, err)
	}
}

func TestSearchUsersPageErrorsAndBudget(t *testing.T) {
	// Okta rejects the search: normal mapping, no partial page.
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 403, `{"errorCode":"E0000006","errorSummary":"denied"}`)
	}), Options{NoRetries: true})
	if got, err := r.ListUsersBySearchPage(context.Background(), "alx", "", 5); !errors.Is(err, ErrForbidden) || got.Users != nil {
		t.Fatalf("403: %+v, %v", got, err)
	}

	// 429 without retries is ErrRateLimited after one request.
	var calls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Date", "Thu, 01 Jan 1970 00:01:00 GMT")
		w.Header().Set("X-Rate-Limit-Reset", "65")
		writeJSON(w, 429, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
	})
	r = newTestReader(t, h, Options{NoRetries: true})
	if _, err := r.ListUsersBySearchPage(context.Background(), "alx", "", 5); !errors.Is(err, ErrRateLimited) || calls.Load() != 1 {
		t.Fatalf("429: %v calls=%d", err, calls.Load())
	}

	// A wait budget that cannot cover the retry delay refuses before sleeping.
	calls.Store(0)
	r = newTestReader(t, h, Options{})
	ctx := WithWaitBudget(context.Background(), NewWaitBudget(0))
	if _, err := r.ListUsersBySearchPage(ctx, "alx", "", 5); !errors.Is(err, ErrWaitBudgetExceeded) || calls.Load() != 1 {
		t.Fatalf("budget: %v calls=%d", err, calls.Load())
	}

	// Cancellation wins over transport errors.
	ctx2, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.ListUsersBySearchPage(ctx2, "alx", "", 5); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
}
