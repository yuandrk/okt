package okta

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

func TestListAppsPage(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if req.URL.Path != "/api/v1/apps" || q.Get("q") != "sl" || q.Get("filter") != `status eq "ACTIVE"` || q.Get("limit") != "3" || q.Get("after") != "cur" {
			t.Errorf("unexpected %s", req.URL)
		}
		w.Header().Set("Link", `<https://x.okta.com/api/v1/apps?limit=3&after=nxt>; rel="next"`)
		writeJSON(w, 200, `[
 {"id":"0oa2aaaaaaaaaaaaaaaa","label":"B","name":"b","status":"ACTIVE","signOnMode":"SAML_2_0"},
 {"id":"0oa1aaaaaaaaaaaaaaaa","label":"B","name":"b","status":"ACTIVE","signOnMode":"SAML_2_0"}]`)
	}), Options{NoRetries: true})
	got, err := r.ListAppsPage(context.Background(), "sl", "ACTIVE", "cur", 3)
	if err != nil {
		t.Fatal(err)
	}
	want := AppsPage{NextAfter: "nxt", Apps: []App{
		{ID: "0oa1aaaaaaaaaaaaaaaa", Label: "B", Name: "b", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
		{ID: "0oa2aaaaaaaaaaaaaaaa", Label: "B", Name: "b", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestListAppsPageRejectsBadInput(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("request sent: %s", req.URL)
	}), Options{NoRetries: true})
	for _, c := range []struct {
		status, after string
		limit         int
	}{{`ACTIVE" or id eq "x`, "", 5}, {"", "", 0}, {"", "", 201}, {"", "bad cursor", 5}} {
		if _, err := r.ListAppsPage(context.Background(), "", c.status, c.after, c.limit); !errors.Is(err, ErrAPI) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
