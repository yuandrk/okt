package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func fe(id, status string) string {
	return `{"id":"` + id + `","factorType":"sms","provider":"OKTA","status":"` + status + `","profile":{"phoneNumber":"+15555550123","name":"Alice phone"}}`
}

func feServer(t *testing.T, status int, link, body string, n *int) *SDKReader {
	return newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if n != nil {
			*n++
		}
		if req.Method != "GET" || req.URL.Path != "/api/v1/users/00u1/factors" {
			t.Errorf("unexpected %s %s", req.Method, req.URL)
		}
		if link != "" {
			w.Header().Set("Link", link)
		}
		writeJSON(w, status, body)
	}), Options{NoRetries: true})
}

func TestListActiveFactorEvidenceVerdicts(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"empty":            {`[]`, false},
		"pending only":     {`[` + fe("f1", "PENDING_ACTIVATION") + `]`, false},
		"enrolled only":    {`[` + fe("f1", "ENROLLED") + `,` + fe("f2", "PENDING_ACTIVATION") + `]`, false},
		"one active":       {`[` + fe("f1", "ACTIVE") + `]`, true},
		"new factor type":  {`[{"id":"f1","factorType":"future_type","status":"ACTIVE"}]`, true},
		"active and other": {`[` + fe("f1", "PENDING_ACTIVATION") + `,` + fe("f2", "ACTIVE") + `]`, true},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			r := feServer(t, 200, "", c.body, &n)
			got, err := r.ListActiveFactorEvidence(context.Background(), "00u1")
			if err != nil || got != c.want || n != 1 {
				t.Fatalf("got %v err %v n=%d", got, err, n)
			}
		})
	}
}

func TestListActiveFactorEvidenceAllNonActiveStatuses(t *testing.T) {
	for _, s := range []string{"DISABLED", "ENROLLED", "EXPIRED", "INACTIVE", "NOT_SETUP", "PENDING_ACTIVATION", "SUSPENDED"} {
		r := feServer(t, 200, "", `[`+fe("f1", s)+`]`, nil)
		if got, err := r.ListActiveFactorEvidence(context.Background(), "00u1"); err != nil || got {
			t.Errorf("%s: %v %v", s, got, err)
		}
		r = feServer(t, 200, "", `[`+fe("f1", s)+`,`+fe("f2", "ACTIVE")+`]`, nil)
		if got, err := r.ListActiveFactorEvidence(context.Background(), "00u1"); err != nil || !got {
			t.Errorf("%s+active: %v %v", s, got, err)
		}
	}
}

func TestListActiveFactorEvidenceSelfLinkAllowed(t *testing.T) {
	r := feServer(t, 200, `<https://example.com/api/v1/users/00u1/factors>; rel="self"`, `[`+fe("f1", "ACTIVE")+`]`, nil)
	if got, err := r.ListActiveFactorEvidence(context.Background(), "00u1"); err != nil || !got {
		t.Fatalf("%v %v", got, err)
	}
}

func TestListActiveFactorEvidenceFailsClosed(t *testing.T) {
	const leak = "SECRETLEAK"
	many := make([]string, maxFactorDetails+1)
	for i := range many {
		many[i] = fe(fmt.Sprintf("f%d", i), "ACTIVE")
	}
	cases := map[string]struct{ body, link string }{
		"unknown status":       {`[` + fe("f1", "ACTIVE") + `,` + fe("f2", "SUSPENDED"+leak) + `]`, ""},
		"unlisted status":      {`[` + fe("f1", "RETIRED") + `]`, ""},
		"status with space":    {`[` + fe("f1", "ENROLLED ") + `]`, ""},
		"lowercase active":     {`[` + fe("f1", "active") + `]`, ""},
		"missing status":       {`[{"id":"f1","factorType":"sms"}]`, ""},
		"null status":          {`[{"id":"f1","status":null}]`, ""},
		"empty status":         {`[` + fe("f1", "") + `]`, ""},
		"missing id":           {`[{"status":"ACTIVE"}]`, ""},
		"empty id":             {`[` + fe("", "ACTIVE") + `]`, ""},
		"unsafe id slash":      {`[` + fe("a/b", "ACTIVE") + `]`, ""},
		"unsafe id dots":       {`[` + fe("..", "ACTIVE") + `]`, ""},
		"unsafe id space":      {`[` + fe(" f1", "ACTIVE") + `]`, ""},
		"long id":              {`[` + fe(strings.Repeat("a", 129), "ACTIVE") + `]`, ""},
		"duplicate id":         {`[` + fe("f1", "ACTIVE") + `,` + fe("f1", "ENROLLED") + `]`, ""},
		"null row":             {`[` + fe("f1", "ACTIVE") + `,null]`, ""},
		"string row":           {`["x"]`, ""},
		"array row":            {`[[]]`, ""},
		"null body":            {`null`, ""},
		"object body":          {`{"id":"f1","status":"ACTIVE"}`, ""},
		"not json":             {`<html>` + leak + `</html>`, ""},
		"truncated":            {`[{"id":"f1","status":"` + leak, ""},
		"empty body":           {``, ""},
		"too many":             {`[` + strings.Join(many, ",") + `]`, ""},
		"next link":            {`[` + fe("f1", "ACTIVE") + `]`, `<https://example.com/api/v1/users/00u1/factors?after=n>; rel="next"`},
		"next link empty list": {`[]`, `<https://example.com/api/v1/users/00u1/factors?after=n>; rel="next"`},
		"next link no after":   {`[` + fe("f1", "ACTIVE") + `]`, `<https://example.com/api/v1/users/00u1/factors>; rel="next"`},
		"malformed link":       {`[` + fe("f1", "ACTIVE") + `]`, `garbage` + leak},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n := 0
			r := feServer(t, 200, c.link, c.body, &n)
			got, err := r.ListActiveFactorEvidence(context.Background(), "00u1")
			if !errors.Is(err, ErrAPI) || got || n != 1 {
				t.Fatalf("got %v err %v n=%d", got, err, n)
			}
			for _, s := range []string{leak, "15555550123", "Alice"} {
				if strings.Contains(err.Error(), s) {
					t.Fatalf("leaked %s: %v", s, err)
				}
			}
		})
	}
}

func TestListActiveFactorEvidenceRejectsUnsafeUser(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Errorf("request sent: %s", req.URL)
	}), Options{NoRetries: true})
	for _, id := range []string{"", "a/b", "..", " 00u1", "00u1 ", "00u1?x=1", "00u1%2f", "00u1\n", "é", strings.Repeat("a", 129)} {
		if got, err := r.ListActiveFactorEvidence(context.Background(), id); !errors.Is(err, ErrAPI) || got {
			t.Errorf("%q: %v %v", id, got, err)
		}
	}
	ok := feServer(t, 200, "", `[]`, nil)
	if _, err := ok.ListActiveFactorEvidence(context.Background(), "00u1"); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 128)
	r2 := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { writeJSON(w, 200, `[]`) }), Options{NoRetries: true})
	if _, err := r2.ListActiveFactorEvidence(context.Background(), long); err != nil {
		t.Fatalf("128 chars: %v", err)
	}
}

func TestListActiveFactorEvidenceAPIErrors(t *testing.T) {
	const leak = "SECRETLEAK"
	body := `{"errorCode":"E0000009","errorSummary":"` + leak + `"}`
	for _, c := range []struct {
		status int
		body   string
		want   error
	}{
		{404, oktaNotFound, ErrNotFound}, {401, body, ErrUnauthorized}, {403, body, ErrForbidden},
		{429, body, ErrRateLimited}, {500, body, ErrAPI}, {400, body, ErrAPI},
		// A non-200 success status never counts, even with a valid-looking body.
		{201, `[` + fe("f1", "ACTIVE") + `]`, nil}, {204, `[` + fe("f1", "ACTIVE") + `]`, nil},
		{500, `[` + fe("f1", "ACTIVE") + `]`, ErrAPI},
	} {
		n := 0
		r := feServer(t, c.status, "", c.body, &n)
		got, err := r.ListActiveFactorEvidence(context.Background(), "00u1")
		if err == nil || got || n != 1 || (c.want != nil && !errors.Is(err, c.want)) || strings.Contains(err.Error(), leak) {
			t.Errorf("%d: got %v err %v n=%d", c.status, got, err, n)
		}
		if c.want == nil && !errors.Is(err, ErrAPI) {
			t.Errorf("%d: want ErrAPI, got %v", c.status, err)
		}
	}
}

func TestListActiveFactorEvidenceIncompleteRead(t *testing.T) {
	r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`[` + fe("f1", "ACTIVE") + `]`))
	}), Options{NoRetries: true})
	if got, err := r.ListActiveFactorEvidence(context.Background(), "00u1"); err == nil || got {
		t.Fatalf("%v %v", got, err)
	}
}

func TestListActiveFactorEvidenceBudgetAndCancel(t *testing.T) {
	n := 0
	r := feServer(t, 200, "", `[`+fe("f1", "ACTIVE")+`]`, &n)
	ctx, _ := withBudget(0)
	if got, err := r.ListActiveFactorEvidence(ctx, "00u1"); !errors.Is(err, ErrRequestBudgetExceeded) || got || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	ctx, b := withBudget(1)
	if got, err := r.ListActiveFactorEvidence(ctx, "00u1"); err != nil || !got || n != 1 || b.Exceeded() {
		t.Fatalf("n=%d err=%v", n, err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.ListActiveFactorEvidence(cctx, "00u1"); !errors.Is(err, context.Canceled) || errors.Is(err, ErrAPI) || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
