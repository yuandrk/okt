package okta

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestUserStatusAllowlistAndFilter(t *testing.T) {
	for _, s := range UserStatuses {
		f, err := UserStatusFilter(s)
		if err != nil || f != `status eq "`+s+`"` || !ValidUserStatus(s) {
			t.Errorf("%s: %q %v", s, f, err)
		}
	}
	if len(UserStatuses) != 8 {
		t.Errorf("statuses: %v", UserStatuses)
	}
	for _, s := range []string{"", "locked_out", "LOCKED_OUT ", `ACTIVE" or id eq "x`, "NOPE"} {
		if ValidUserStatus(s) {
			t.Errorf("%q must be invalid", s)
		}
		if _, err := UserStatusFilter(s); !errors.Is(err, ErrAPI) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestListUsersByStatusPage(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/api/v1/users" || q.Get("filter") != `status eq "LOCKED_OUT"` || q.Get("limit") != "3" || q.Get("after") != "cur" {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		w.Header().Set("Link", `<https://x.okta.com/api/v1/users?filter=status+eq+%22LOCKED_OUT%22&limit=3&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[
 {"id":"00u2","status":"LOCKED_OUT","statusChanged":"2026-12-10T08:00:00.000Z","lastLogin":"2026-12-09T10:00:00+01:00","profile":{"login":"b@example.com","email":"secret@example.com","firstName":"Bo","lastName":"B"}},
 {"id":"00u1","status":"LOCKED_OUT","profile":{"login":"a@example.com","displayName":"Al"}}]`)
	}), Options{NoRetries: true})
	got, err := r.ListUsersByStatusPage(context.Background(), "LOCKED_OUT", "cur", 3)
	if err != nil || calls.Load() != 1 {
		t.Fatalf("%v calls=%d", err, calls.Load())
	}
	want := UsersStatusPage{NextAfter: "nxt", Users: []StatusUser{
		{ID: "00u1", Login: "a@example.com", DisplayName: "Al", Status: "LOCKED_OUT"},
		{ID: "00u2", Login: "b@example.com", DisplayName: "Bo B", Status: "LOCKED_OUT", StatusChanged: "2026-12-10T08:00:00Z", LastLogin: "2026-12-09T09:00:00Z"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestListUsersByStatusPageEmptyAndNoAfter(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := req.URL.Query()["after"]; ok {
			t.Errorf("unexpected after: %s", req.URL)
		}
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	got, err := r.ListUsersByStatusPage(context.Background(), "SUSPENDED", "", 50)
	if err != nil || len(got.Users) != 0 || got.NextAfter != "" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestListUsersByStatusPageRejects(t *testing.T) {
	var calls atomic.Int32
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeJSON(w, 200, `[]`)
	}), Options{NoRetries: true})
	for name, tc := range map[string]struct {
		status, after string
		limit         int
	}{
		"status": {"NOPE", "", 5}, "zero": {"ACTIVE", "", 0}, "big": {"ACTIVE", "", 201}, "after": {"ACTIVE", "a b", 5},
	} {
		if _, err := r.ListUsersByStatusPage(context.Background(), tc.status, tc.after, tc.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("requests sent: %d", calls.Load())
	}
}

func TestListUsersByStatusPageFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct{ body, link string }{
		"null":       {"null", ""},
		"empty ID":   {`[{"id":""}]`, ""},
		"duplicate":  {`[{"id":"u"},{"id":"u"}]`, ""},
		"over":       {`[{"id":"a"},{"id":"b"},{"id":"c"}]`, ""},
		"stalled":    {"[]", `<?after=cur>; rel=next`},
		"two afters": {"[]", `<?after=a&after=b>; rel=next`},
		"bad token":  {"[]", `<?after=x%0a>; rel=next`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.link != "" {
					w.Header().Set("Link", tc.link)
				}
				writeJSON(w, 200, tc.body)
			}), Options{NoRetries: true})
			if _, err := r.ListUsersByStatusPage(context.Background(), "ACTIVE", "cur", 2); !errors.Is(err, ErrAPI) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
