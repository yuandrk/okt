package okta

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const simWantBody = `{"appInstance":"0oa1app","policyContext":{"user":{"id":"00u1user"}}}`

// realSimShape is the live 200 shape: an object, a string policyType, a null
// status and empty section lists.
const realSimShape = `{"evaluation":[{"policyType":"ACCESS_POLICY","status":null,
 "result":{"policies":[{"id":"rst1","name":"Sample","status":"MATCH","conditions":[],
   "rules":[{"id":"rul1","name":"Sample","status":"MATCH","conditions":[],"gracePeriods":[]}]}]},
 "evaluated":{"policies":[]},"undefined":{"policies":[]}}]}`

// seenReq is one request as the network layer saw it, after the SDK and the
// trace transport.
type seenReq struct {
	method, path, query, ctype, auth string
	length                           int64
	body                             string
	getBody                          string
}

// simWire records every attempt below traceTransport and answers by script.
type simWire struct {
	auditTransport
	mu2  sync.Mutex
	seen []seenReq
}

func newSimWire(steps ...step) *simWire {
	w := &simWire{}
	w.auditTransport.fn = func(n int, req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		s := seenReq{method: req.Method, path: req.URL.Path, query: req.URL.RawQuery,
			ctype: req.Header.Get("Content-Type"), auth: req.Header.Get("Authorization"), length: req.ContentLength, body: string(b)}
		if req.GetBody != nil {
			rc, _ := req.GetBody()
			gb, _ := io.ReadAll(rc)
			_ = rc.Close()
			s.getBody = string(gb)
		}
		w.mu2.Lock()
		w.seen = append(w.seen, s)
		w.mu2.Unlock()
		return steps[min(n, len(steps))-1]()
	}
	return w
}

func simResp(status int, body string) step {
	return func() (*http.Response, error) { return auditResp(status, nil, body), nil }
}

func TestSimulationExactWireAndRealShape(t *testing.T) {
	w := newSimWire(simResp(200, realSimShape))
	r := readerOverTransport(t, w, Options{})
	got, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
	if err != nil {
		t.Fatal(err)
	}
	if len(w.seen) != 1 {
		t.Fatalf("requests %d", len(w.seen))
	}
	s := w.seen[0]
	if s.method != "POST" || s.path != "/api/v1/policies/simulate" || s.query != "expand=EVALUATED" ||
		s.body != simWantBody || s.getBody != simWantBody || s.length != int64(len(simWantBody)) ||
		!strings.HasPrefix(s.ctype, "application/json") || s.auth == "" {
		t.Fatalf("wire %+v", s)
	}
	if len(got.Evaluations) != 1 {
		t.Fatalf("evaluation count %d", len(got.Evaluations))
	}
	e := got.Evaluations[0]
	if len(e.PolicyTypes) != 1 || e.PolicyTypes[0] != "ACCESS_POLICY" || e.Status != "" ||
		len(e.Matched) != 1 || e.Matched[0].ID != "rst1" || e.Matched[0].Name != "Sample" || e.Matched[0].Status != "MATCH" ||
		len(e.Matched[0].Rules) != 1 || e.Matched[0].Rules[0].ID != "rul1" ||
		len(e.Evaluated) != 0 || len(e.Undefined) != 0 {
		t.Fatalf("projection %+v", got)
	}
}

func TestSimulationBearerWithDebug(t *testing.T) {
	w := newSimWire(simResp(200, realSimShape))
	r, err := NewBearerSDKReader(testOrgURL, fakeToken, Options{HTTPClient: &http.Client{Transport: w}})
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	ctx := WithDebug(context.Background(), NewDebugSink(&log))
	if _, err := r.GetPolicySimulation(ctx, simQuery); err != nil {
		t.Fatal(err)
	}
	if len(w.seen) != 1 || w.seen[0].auth != "Bearer "+fakeToken || w.seen[0].body != simWantBody || r.HTTPStats().Attempts != 1 {
		t.Fatal("unexpected simulation request, auth or attempt count")
	}
	if !strings.Contains(log.String(), "POST /api/v1/policies/simulate status=200") {
		t.Fatal("missing simulation trace")
	}
	for _, value := range []string{fakeToken, simQuery.AppID, simQuery.UserID, "policyContext", "Sample"} {
		if strings.Contains(log.String(), value) {
			t.Fatal("sensitive data in simulation trace")
		}
	}
}

func TestSimulationLegacyArrayShapeStillAccepted(t *testing.T) {
	w := newSimWire(simResp(200, `[{"policyType":["ACCESS_POLICY","X"],"status":"MATCH","result":{"policies":[{"id":"rst1"}]}}]`))
	r := readerOverTransport(t, w, Options{})
	got, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
	if err != nil || len(got.Evaluations) != 1 || strings.Join(got.Evaluations[0].PolicyTypes, ",") != "ACCESS_POLICY,X" || got.Evaluations[0].Status != "MATCH" {
		t.Fatalf("got %+v err %v", got, err)
	}
}

// A 429 is retried by the SDK with the SAME replaced body, and every attempt
// is a counted budget attempt.
func TestSimulation429RetryKeepsBodyAndBudget(t *testing.T) {
	w := newSimWire(wait429(0), simResp(200, realSimShape))
	r := readerOverTransport(t, w, Options{})
	ctx, b := withBudget(2)
	got, err := r.GetPolicySimulation(ctx, PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
	if err != nil || len(got.Evaluations) != 1 {
		t.Fatalf("got %+v err %v", got, err)
	}
	if len(w.seen) != 2 || w.seen[0].body != simWantBody || w.seen[1].body != simWantBody || w.seen[1].length != int64(len(simWantBody)) {
		t.Fatalf("attempts %+v", w.seen)
	}
	if b.Used() != 2 || b.Exceeded() {
		t.Errorf("budget used=%d exceeded=%v", b.Used(), b.Exceeded())
	}

	// A budget of one stops the retry before the network; the 429 is not
	// reported as the outcome and no second body is sent.
	w = newSimWire(wait429(0), simResp(200, realSimShape))
	r = readerOverTransport(t, w, Options{})
	ctx, b = withBudget(1)
	_, err = r.GetPolicySimulation(ctx, PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
	if !errors.Is(err, ErrRequestBudgetExceeded) || len(w.seen) != 1 || !b.Exceeded() {
		t.Fatalf("seen=%d err=%v", len(w.seen), err)
	}

	// Budget zero: nothing reaches the network.
	w = newSimWire(simResp(200, realSimShape))
	r = readerOverTransport(t, w, Options{})
	ctx, _ = withBudget(0)
	if _, err = r.GetPolicySimulation(ctx, PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"}); !errors.Is(err, ErrRequestBudgetExceeded) || len(w.seen) != 0 {
		t.Fatalf("seen=%d err=%v", len(w.seen), err)
	}
}

func TestSimulationTerminal429IsRateLimited(t *testing.T) {
	w := newSimWire(wait429(0))
	r := readerOverTransport(t, w, Options{})
	_, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
	assertRateLimited(t, err)
	if len(w.seen) != 3 {
		t.Errorf("attempts %d", len(w.seen))
	}
	for _, s := range w.seen {
		if s.body != simWantBody {
			t.Errorf("attempt body %s", s.body)
		}
	}
}

// Non-200 and odd statuses fail closed, with no second request and no echo.
func TestSimulationBadStatusesAndBodiesFailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"201 with valid body": {201, realSimShape},
		"204":                 {204, ``},
		"200 not json":        {200, `<html>SECRET</html>`},
		"200 truncated":       {200, `{"evaluation":[{"policyType":"ACCESS_POLICY"`},
		"200 bad id":          {200, `{"evaluation":[{"policyType":"ACCESS_POLICY","result":{"policies":[{"id":"a b"}]}}]}`},
		"200 empty":           {200, ``},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSimWire(simResp(tc.status, tc.body))
			r := readerOverTransport(t, w, Options{NoRetries: true})
			got, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
			if err == nil || len(got.Evaluations) != 0 || len(w.seen) != 1 {
				t.Fatalf("got %+v err %v seen %d", got, err, len(w.seen))
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Errorf("error echoes the body: %v", err)
			}
		})
	}
}

func TestSimulationOversizedResponseIsRejected(t *testing.T) {
	// Even a valid JSON prefix followed by excess whitespace must fail.
	big := strings.NewReader(realSimShape + strings.Repeat(" ", maxSimBody))
	w := newSimWire(func() (*http.Response, error) {
		resp := auditResp(200, nil, "")
		resp.Body = io.NopCloser(big)
		resp.ContentLength = -1
		return resp, nil
	})
	r := readerOverTransport(t, w, Options{NoRetries: true})
	if _, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"}); !errors.Is(err, ErrAPI) {
		t.Fatalf("err %v", err)
	}
	if big.Size()-int64(big.Len()) != maxSimBody+1 {
		t.Fatal("SDK did not stop at the simulation response limit")
	}
}

// The body override fails closed outside the fixed route and never mutates
// the original request.
func TestSimulationBodyOverrideScope(t *testing.T) {
	ctx := context.WithValue(context.Background(), simBodyKey{}, []byte(simWantBody))
	mk := func(method, url string) *http.Request {
		req, _ := http.NewRequestWithContext(ctx, method, url, strings.NewReader("carrier"))
		return req
	}
	for _, bad := range []*http.Request{
		mk("GET", "https://x.example/api/v1/policies/simulate?expand=EVALUATED"),
		mk("POST", "https://x.example/api/v1/users?expand=EVALUATED"),
		mk("POST", "https://x.example/api/v1/policies/simulate"),
		mk("POST", "https://x.example/api/v1/policies/simulate?expand=EVALUATED&x=1"),
	} {
		if out, err := simulationBodyOverride(bad); err == nil || out != nil {
			t.Errorf("%s %s was not refused", bad.Method, bad.URL)
		}
	}
	orig := mk("POST", "https://x.example/api/v1/policies/simulate?expand=EVALUATED")
	out, err := simulationBodyOverride(orig)
	if err != nil || out == orig {
		t.Fatalf("err %v", err)
	}
	if b, _ := io.ReadAll(out.Body); string(b) != simWantBody {
		t.Errorf("body %s", b)
	}
	// Requests without the key pass through untouched.
	plain, _ := http.NewRequest("GET", "https://x.example/api/v1/users", nil)
	if out, err := simulationBodyOverride(plain); err != nil || out != plain {
		t.Errorf("plain request changed: %v", err)
	}
}

// Errors keep their category and never echo Okta's body.
func TestSimulationSafeErrors(t *testing.T) {
	for status, want := range map[int]error{401: ErrUnauthorized, 403: ErrForbidden, 404: ErrNotFound, 400: ErrAPI, 500: ErrAPI} {
		w := newSimWire(simResp(status, `{"errorCode":"E0000015","errorSummary":"SECRET-DETAIL"}`))
		r := readerOverTransport(t, w, Options{NoRetries: true})
		_, err := r.GetPolicySimulation(context.Background(), PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"})
		if !errors.Is(err, want) || strings.Contains(err.Error(), "SECRET-DETAIL") || len(w.seen) != 1 {
			t.Errorf("status %d: %v (seen %d)", status, err, len(w.seen))
		}
	}
}
