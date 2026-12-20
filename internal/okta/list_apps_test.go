package okta

import (
	"context"
	"net/http"
	"testing"
)

// A prefix hit on the first page must not hide the exact label on page two.
// Exercise the pinned SDK's request builder and response decoding, not just
// the CLI's fake Reader.
func TestListAppsKeepsQueryAcrossPages(t *testing.T) {
	const query = "Demo App"
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/apps" || q.Get("q") != query {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL)
			writeJSON(w, 400, `{}`)
			return
		}
		switch q.Get("after") {
		case "":
			w.Header().Add("Link", `<https://example.com/api/v1/apps?after=c1&q=Demo+App>; rel="next"`)
			writeJSON(w, 200, `[{"id":"0oa2","label":"Demo App Plus","name":"demo","status":"ACTIVE","signOnMode":"SAML_2_0"}]`)
		case "c1":
			writeJSON(w, 200, `[{"id":"0oa1","label":"Demo App","name":"demo","status":"INACTIVE","signOnMode":"SAML_2_0"}]`)
		default:
			t.Errorf("unexpected cursor: %q", q.Get("after"))
			writeJSON(w, 400, `{}`)
		}
	}), Options{NoRetries: true})

	apps, err := r.ListApps(context.Background(), query)
	want := App{ID: "0oa1", Label: query, Name: "demo", Status: "INACTIVE", SignOnMode: "SAML_2_0"}
	if err != nil || len(apps) != 2 || apps[0] != want || apps[1].ID != "0oa2" {
		t.Fatalf("ListApps returned %+v, %v", apps, err)
	}
}
