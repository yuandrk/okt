package okta

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUserGroupsNativePage(t *testing.T) {
	const path = "/api/v1/users/00u1/groups"
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Method != "GET" || req.URL.Path != path || req.URL.Query().Get("limit") != "2" {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		switch req.URL.Query().Get("after") {
		case "":
			w.Header().Set("Link", `<?after=p%2B2&limit=2>; rel="next"`)
			writeJSON(w, 200, `[{"id":"z","profile":{"name":"A"}},{"id":"a","profile":{"name":"A"}}]`)
		case "p+2":
			w.Header().Set("Link", `<?after=last>; rel="next"`)
			writeJSON(w, 200, `[]`)
		case "last":
			writeJSON(w, 200, `[{"id":"b","profile":{"name":"B"}}]`)
		default:
			t.Error("unexpected cursor")
			writeJSON(w, 400, `{}`)
		}
	}), Options{})
	after := ""
	for i, want := range []UserGroupsPage{
		{[]Group{{"a", "A"}, {"z", "A"}}, "p+2"},
		{[]Group{}, "last"},
		{[]Group{{"b", "B"}}, ""},
	} {
		got, err := r.ListUserGroupsPage(context.Background(), "00u1", after, 2)
		if err != nil || !reflect.DeepEqual(got, want) || int(calls.Load()) != i+1 {
			t.Fatalf("page %d: %+v, %v (%d calls)", i, got, err, calls.Load())
		}
		after = got.NextAfter
	}
}

func TestUserGroupsPageRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		noRetries bool
		wantCalls int32
	}{
		{"no retries", true, 1},
		{"default retries same page", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "GET" || req.URL.Path != "/api/v1/users/u/groups" || req.URL.Query().Get("after") != "current" || req.URL.Query().Get("limit") != "5" {
					t.Errorf("unexpected %s %s", req.Method, req.URL)
				}
				if calls.Add(1) == 1 {
					// Reset one second before Date: the SDK's +1s safety margin
					// yields a zero backoff without reading the clock or sleeping.
					w.Header().Set("Date", "Thu, 01 Jan 1970 00:01:00 GMT")
					w.Header().Set("X-Rate-Limit-Reset", "59")
					writeJSON(w, 429, `{"errorCode":"E0000047","errorSummary":"API call exceeded rate limit"}`)
					return
				}
				w.Header().Set("Link", `<?after=next>; rel=next`)
				writeJSON(w, 200, `[{"id":"g"}]`)
			}), Options{NoRetries: tc.noRetries})
			got, err := r.ListUserGroupsPage(context.Background(), "u", "current", 5)
			if calls.Load() != tc.wantCalls {
				t.Fatalf("calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
			if tc.noRetries {
				if !errors.Is(err, ErrRateLimited) || got.Groups != nil || got.NextAfter != "" {
					t.Fatalf("page %+v, error %v", got, err)
				}
			} else if err != nil || !reflect.DeepEqual(got, UserGroupsPage{Groups: []Group{{ID: "g"}}, NextAfter: "next"}) {
				t.Fatalf("page %+v, error %v", got, err)
			}
		})
	}
}

func TestUserGroupsPageFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct{ body, link string }{
		"null":            {"null", ""},
		"empty ID":        {`[{"id":""}]`, ""},
		"duplicate ID":    {`[{"id":"g"},{"id":"g"}]`, ""},
		"over-return":     {`[{"id":"a"},{"id":"b"},{"id":"c"}]`, ""},
		"other host":      {"[]", `<https://wrong.example/api/v1/users/u/groups?after=x>; rel=next`},
		"other path":      {"[]", `</api/v1/users/other/groups?after=x>; rel=next`},
		"bad syntax":      {"[]", `bad`},
		"duplicate after": {"[]", `<?after=a&after=b>; rel=next`},
		"bad token":       {"[]", `<?after=x%0a>; rel=next`},
		"size changed":    {"[]", `<?after=x&limit=3>; rel=next`},
		"stalled":         {"[]", `<?after=current>; rel=next`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.link != "" {
					w.Header().Set("Link", tc.link)
				}
				writeJSON(w, 200, tc.body)
			}), Options{})
			got, err := r.ListUserGroupsPage(context.Background(), "u", "current", 2)
			if !errors.Is(err, ErrAPI) || got.Groups != nil || got.NextAfter != "" {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
}

func TestUserGroupsBadRequestNoNetwork(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") }), Options{})
	for _, tc := range []struct {
		id, after string
		n         int
	}{
		{"", "", 1}, {"..", "", 1}, {"u", "", 0}, {"u", "", 201}, {"u", "a\n", 2}, {"u", strings.Repeat("x", 1025), 1},
	} {
		if _, err := r.ListUserGroupsPage(context.Background(), tc.id, tc.after, tc.n); !errors.Is(err, ErrAPI) {
			t.Fatal(err)
		}
	}
}
