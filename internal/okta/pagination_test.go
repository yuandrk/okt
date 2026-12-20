package okta

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// pagedGroups starts a fake Okta whose /api/v1/groups is answered by respond
// and runs paginate over it with real SDK responses, so the pinned v9
// NextPage parsing is exercised. Results follow the Go test-helper order:
// items, calls, err.
func pagedGroups(t *testing.T, ctx context.Context, respond func(w http.ResponseWriter, after string)) ([]sdk.Group, int, error) {
	t.Helper()
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		respond(w, req.URL.Query().Get("after"))
	}), Options{NoRetries: true})
	items, err := paginate(ctx, "op", func(_ context.Context, after string) ([]sdk.Group, *sdk.APIResponse, error) {
		req := r.api.GroupAPI.ListGroups(ctx).Limit(1)
		if after != "" {
			req = req.After(after)
		}
		return req.Execute()
	})
	return items, int(calls.Load()), err
}

// linkPages answers every request with one group and the Link header returned
// by link(after) (omitted when empty).
func linkPages(link func(after string) string) func(http.ResponseWriter, string) {
	return func(w http.ResponseWriter, after string) {
		if l := link(after); l != "" {
			w.Header().Add("Link", l)
		}
		writeJSON(w, 200, `[{"id":"g`+after+`"}]`)
	}
}

func nextLink(target string) string { return "<" + target + `>; rel="next"` }

func TestPaginateFollowsCursorOnly(t *testing.T) {
	// The first link points at a second, loopback-only server. Only its
	// cursor may be used: that server must see zero requests.
	var foreign atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { foreign.Add(1) }))
	t.Cleanup(other.Close)

	chain := map[string]string{
		"":   nextLink(other.URL + "/api/v1/groups?after=c1&limit=1"),
		"c1": nextLink("/api/v1/groups?after=c2"),
		"c2": "",
	}
	items, calls, err := pagedGroups(t, context.Background(), linkPages(func(a string) string { return chain[a] }))
	if err != nil || len(items) != 3 || calls != 3 {
		t.Fatalf("items=%d calls=%d err=%v", len(items), calls, err)
	}
	if n := foreign.Load(); n != 0 {
		t.Fatalf("link target host received %d requests", n)
	}
}

// Valid Link shapes the pinned SDK's NextPage() misses or mangles must still
// be followed with the right cursor (three pages: "", c1, c2).
func TestPaginateLinkForms(t *testing.T) {
	self := `</api/v1/groups?after=x&limit=1>; rel="self"`
	nxt := func(n, rel string) string { return `</api/v1/groups?after=` + n + `&limit=1>; ` + rel }
	forms := map[string]func(n string) []string{
		"unquoted rel":                     func(n string) []string { return []string{nxt(n, "rel=next")} },
		"combined self,next in one header": func(n string) []string { return []string{self + ", " + nxt(n, `rel="next"`)} },
		"combined next,self in one header": func(n string) []string { return []string{nxt(n, `rel="next"`) + ", " + self} },
		"separate headers":                 func(n string) []string { return []string{self, nxt(n, `rel="next"`)} },
		"multiple relation types":          func(n string) []string { return []string{nxt(n, `rel="next last"`)} },
		"extra params, upper-case rel":     func(n string) []string { return []string{nxt(n, `title="p"; REL=Next`)} },
	}
	chain := map[string]string{"": "c1", "c1": "c2"}
	for name, mk := range forms {
		t.Run(name, func(t *testing.T) {
			items, calls, err := pagedGroups(t, context.Background(), func(w http.ResponseWriter, after string) {
				if n, ok := chain[after]; ok {
					for _, l := range mk(n) {
						w.Header().Add("Link", l)
					}
				}
				writeJSON(w, 200, `[{"id":"g`+after+`"}]`)
			})
			if err != nil || len(items) != 3 || calls != 3 {
				t.Fatalf("items=%d calls=%d err=%v", len(items), calls, err)
			}
		})
	}
}

// Links outside the supported subset must never read as "no next page".
func TestPaginateUnsupportedLinksFailClosed(t *testing.T) {
	cases := map[string][]string{
		"two next links":            {`</a?after=c1>; rel="next"`, `</a?after=c2>; rel="next"`},
		"two next one header":       {`</a?after=c1>; rel="next", </a?after=c2>; rel=next`},
		"no angle brackets":         {`/a?after=c1; rel="next"`},
		"unterminated target":       {`</a?after=c1; rel="next"`},
		"missing rel":               {`</a?after=c1>; title="x"`},
		"no params":                 {`</a?after=c1>`},
		"empty rel":                 {`</a?after=c1>; rel=""`},
		"duplicate rel":             {`</a?after=c1>; rel="self"; rel="next"`},
		"unterminated quote":        {`</a?after=c1>; rel="next`},
		"comma in quoted title":     {`</a?after=c1>; title="a, <b>"; rel="next"`},
		"semicolon in quoted title": {`</a?after=c1>; title="a;b"; rel="next"`},
		"escaped quote":             {`</a?after=c1>; title="a\"b"; rel="next"`},
		"garbage after link":        {`</a?after=c1>; rel="next" junk`},
		"param without value":       {`</a?after=c1>; rel`},
		"empty header":              {` `},
		"unrelated link garbage":    {`</self>; rel="self", not-a-link`},
		"two after params":          {`</a?after=c1&after=c2>; rel="next"`},
		"empty after":               {`</a?after=>; rel="next"`},
		"no after":                  {`</a?limit=1>; rel="next"`},
		"bad query escape":          {`</a?after=%zz>; rel="next"`},
	}
	for name, links := range cases {
		t.Run(name, func(t *testing.T) {
			items, calls, err := pagedGroups(t, context.Background(), func(w http.ResponseWriter, after string) {
				for _, l := range links {
					w.Header().Add("Link", l)
				}
				writeJSON(w, 200, `[{"id":"g"}]`)
			})
			if items != nil || !errors.Is(err, ErrAPI) || calls != 1 {
				t.Fatalf("items=%v calls=%d err=%v", items, calls, err)
			}
			if strings.Contains(err.Error(), "/a?") {
				t.Fatalf("error leaks link: %v", err)
			}
		})
	}
}

func TestPaginateSinglePage(t *testing.T) {
	items, calls, err := pagedGroups(t, context.Background(), linkPages(func(string) string { return "" }))
	if err != nil || len(items) != 1 || calls != 1 {
		t.Fatalf("items=%d calls=%d err=%v", len(items), calls, err)
	}
}

func TestPaginateBadLinksFailClosed(t *testing.T) {
	const secret = "secret-host.example.org"
	cases := map[string]func(after string) string{
		"missing after":   func(string) string { return nextLink("https://" + secret + "/api/v1/groups?limit=1") },
		"empty after":     func(string) string { return nextLink("https://" + secret + "/api/v1/groups?after=") },
		"unparsable link": func(string) string { return nextLink("https://" + secret + "/%zz") },
		"self repeat": func(string) string { // always the same cursor "a"
			return nextLink("https://" + secret + "/api/v1/groups?after=a")
		},
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			items, calls, err := pagedGroups(t, context.Background(), linkPages(link))
			if items != nil || !errors.Is(err, ErrAPI) {
				t.Fatalf("items=%v err=%v", items, err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "http") {
				t.Fatalf("error leaks link: %v", err)
			}
			if calls > 2 {
				t.Fatalf("kept fetching: %d calls", calls)
			}
		})
	}
}

func TestPaginateCycle(t *testing.T) {
	nexts := map[string]string{"": "a", "a": "b", "b": "a"}
	items, _, err := pagedGroups(t, context.Background(), linkPages(func(a string) string {
		return nextLink("/api/v1/groups?after=" + nexts[a])
	}))
	if items != nil || !errors.Is(err, ErrAPI) {
		t.Fatalf("items=%v err=%v", items, err)
	}
}

func TestPaginateOverflow(t *testing.T) {
	items, calls, err := pagedGroups(t, context.Background(), linkPages(func(a string) string {
		n, _ := strconv.Atoi(strings.TrimPrefix(a, "p"))
		return nextLink("/api/v1/groups?after=p" + strconv.Itoa(n+1))
	}))
	if items != nil || !errors.Is(err, ErrAPI) || calls != maxPages {
		t.Fatalf("items=%v calls=%d err=%v", items != nil, calls, err)
	}
}

func TestPaginateSecondPageFailure(t *testing.T) {
	cases := []struct {
		name   string
		status int
		want   error
	}{
		{"server error", 500, ErrAPI},
		{"rate limited", 429, ErrRateLimited},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items, calls, err := pagedGroups(t, context.Background(), func(w http.ResponseWriter, after string) {
				if after == "c1" {
					w.Header().Set("X-Rate-Limit-Reset", strconv.FormatInt(time.Now().Unix(), 10))
					writeJSON(w, tc.status, `{"errorCode":"E0000009","errorSummary":"boom"}`)
					return
				}
				w.Header().Add("Link", nextLink("/api/v1/groups?after=c1"))
				writeJSON(w, 200, `[{"id":"g1"}]`)
			})
			if items != nil || !errors.Is(err, tc.want) || calls != 2 {
				t.Fatalf("items=%v calls=%d err=%v", items, calls, err)
			}
		})
	}
}

func TestPaginateCancelMidway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	items, calls, err := pagedGroups(t, ctx, func(w http.ResponseWriter, after string) {
		if after == "" {
			w.Header().Add("Link", nextLink("/api/v1/groups?after=c1"))
			writeJSON(w, 200, `[{"id":"g1"}]`)
			cancel() // client gives up after the first page
			return
		}
		writeJSON(w, 200, `[{"id":"g2"}]`)
	})
	if items != nil || !errors.Is(err, context.Canceled) || calls > 1 {
		t.Fatalf("items=%v calls=%d err=%v", items, calls, err)
	}
}

func TestPaginateKeepsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := paginate(ctx, "op", func(context.Context, string) ([]int, *sdk.APIResponse, error) {
		t.Fatal("fetch must not run")
		return nil, nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}
