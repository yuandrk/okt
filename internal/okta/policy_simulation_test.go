package okta

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const simOK = `{"evaluation":[{"policyType":"ACCESS_POLICY","status":"MATCH","debugContext":{"secret":"x"},
 "result":{"policies":[{"id":"rst1","name":"Policy A","status":"MATCH","extra":"drop",
   "rules":[{"id":"rul1","name":"Rule 1","status":"MATCH","conditions":[{"type":"NETWORK","status":"UNDEFINED"}]}]}]},
 "evaluated":{"policies":[{"id":"rst2","name":"Policy B","status":"UNMATCHED"}]},
 "undefined":{"policies":[{"id":"rst3","status":"UNDEFINED","conditions":[{"type":"DEVICE","status":"UNDEFINED"}]}]}}]}`

type simCapture struct {
	mu     sync.Mutex
	method string
	path   string
	query  string
	body   []byte
	n      int
}

func (c *simCapture) handler(status int, resp string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		c.mu.Lock()
		c.method, c.path, c.query, c.body = req.Method, req.URL.Path, req.URL.RawQuery, b
		c.n++
		c.mu.Unlock()
		writeJSON(w, status, resp)
	})
}

var simQuery = PolicySimulationQuery{AppID: "0oa1app", UserID: "00u1user"}

func TestGetPolicySimulationRequestAndProjection(t *testing.T) {
	c := &simCapture{}
	r := newTestReader(t, c.handler(200, simOK), Options{})
	got, err := r.GetPolicySimulation(context.Background(), simQuery)
	if err != nil {
		t.Fatal(err)
	}
	if c.method != http.MethodPost || c.path != "/api/v1/policies/simulate" || c.query != "expand=EVALUATED" {
		t.Fatalf("request %s %s?%s", c.method, c.path, c.query)
	}
	// Exactly one object, user context only (no groups, no array).
	if string(c.body) != `{"appInstance":"0oa1app","policyContext":{"user":{"id":"00u1user"}}}` {
		t.Fatalf("wire body %s", c.body)
	}
	if len(got.Evaluations) != 1 {
		t.Fatalf("%+v", got)
	}
	e := got.Evaluations[0]
	if e.Status != "MATCH" || len(e.PolicyTypes) != 1 || e.PolicyTypes[0] != "ACCESS_POLICY" ||
		len(e.Matched) != 1 || e.Matched[0].ID != "rst1" || e.Matched[0].Name != "Policy A" ||
		len(e.Matched[0].Rules) != 1 || e.Matched[0].Rules[0].Name != "Rule 1" || e.Matched[0].Rules[0].Conditions[0].Type != "NETWORK" ||
		len(e.Evaluated) != 1 || e.Evaluated[0].Status != "UNMATCHED" ||
		len(e.Undefined) != 1 || e.Undefined[0].Name != "" || e.Undefined[0].Conditions[0].Status != "UNDEFINED" {
		t.Fatalf("projection %+v", e)
	}
	out, _ := json.Marshal(got)
	for _, leak := range []string{"debugContext", "secret", "extra", "drop"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("projection leaked %q: %s", leak, out)
		}
	}
}

func TestGetPolicySimulationRejectsBadQueryBeforeAnyRequest(t *testing.T) {
	for name, q := range map[string]PolicySimulationQuery{
		"bad app":  {AppID: "0oa 1", UserID: "00u1"},
		"bad user": {AppID: "0oa1", UserID: "00u1/../x"},
		"no user":  {AppID: "0oa1"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &simCapture{}
			r := newTestReader(t, c.handler(200, simOK), Options{})
			if _, err := r.GetPolicySimulation(context.Background(), q); !errors.Is(err, ErrPolicySimulationQuery) || c.n != 0 {
				t.Fatalf("err %v, requests %d", err, c.n)
			}
		})
	}
}

func TestGetPolicySimulationMalformedResponsesGiveNoPartialResult(t *testing.T) {
	long := strings.Repeat("n", maxSimText+1)
	for name, resp := range map[string]string{
		"empty array":      `[]`,
		"empty object":     `{}`,
		"null evaluation":  `{"evaluation":null}`,
		"empty evaluation": `{"evaluation":[]}`,
		"evaluation obj":   `{"evaluation":{}}`,
		"type number":      `{"evaluation":[{"policyType":5,"status":"MATCH"}]}`,
		"type list num":    `{"evaluation":[{"policyType":[1]}]}`,
		"status number":    `{"evaluation":[{"policyType":"ACCESS_POLICY","status":7}]}`,
		"policies string":  `{"evaluation":[{"policyType":"ACCESS_POLICY","result":{"policies":"x"}}]}`,
		"scalar":           `7`,
		"empty body":       ``,
		"not json":         `<html>`,
		"empty element":    `[{}]`,
		"empty real elem":  `{"evaluation":[{}]}`,
		"policy bad id":    `[{"status":"MATCH","result":{"policies":[{"id":"a b"}]}}]`,
		"rule bad id":      `[{"status":"MATCH","result":{"policies":[{"id":"p1","rules":[{"id":"<x>"}]}]}}]`,
		"long name":        `[{"status":"MATCH","result":{"policies":[{"id":"p1","name":"` + long + `"}]}}]`,
		"bad status":       `[{"status":"MATCH\nx"}]`,
		"bad condition":    `[{"status":"MATCH","undefined":{"policies":[{"id":"p1","conditions":[{"type":"a\u0000"}]}]}}]`,
		"empty policy":     `[{"status":"MATCH","result":{"policies":[{}]}}]`,
		"empty rule":       `[{"status":"MATCH","result":{"policies":[{"id":"p1","rules":[{}]}]}}]`,
		"second one broke": `[{"status":"MATCH"},{"status":"MATCH","result":{"policies":[{"id":""}]}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestReader(t, (&simCapture{}).handler(200, resp), Options{})
			got, err := r.GetPolicySimulation(context.Background(), simQuery)
			if !errors.Is(err, ErrAPI) || len(got.Evaluations) != 0 {
				t.Fatalf("got %+v err %v", got, err)
			}
			if strings.Contains(err.Error(), "html") || strings.Contains(err.Error(), long) {
				t.Errorf("error echoes the response: %v", err)
			}
		})
	}
}

func TestGetPolicySimulationErrorsMapToSentinels(t *testing.T) {
	for status, want := range map[int]error{401: ErrUnauthorized, 403: ErrForbidden, 404: ErrNotFound, 400: ErrAPI, 500: ErrAPI} {
		r := newTestReader(t, (&simCapture{}).handler(status, `{"errorCode":"E0000015","errorSummary":"SECRET-DETAIL"}`), Options{NoRetries: true})
		_, err := r.GetPolicySimulation(context.Background(), simQuery)
		var ae *APIError
		if !errors.Is(err, want) || !errors.As(err, &ae) || ae.StatusCode != status {
			t.Errorf("status %d: %v", status, err)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET-DETAIL") {
			t.Errorf("status %d echoes the body: %v", status, err)
		}
	}
}

func TestGetPolicySimulationContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := newTestReader(t, (&simCapture{}).handler(200, simOK), Options{})
	if _, err := r.GetPolicySimulation(ctx, simQuery); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

// The one allowed SDK write-shaped call is the read-only simulation: any other
// mutating verb on r.api in this package must fail the build of the contract.
func TestOnlyPolicySimulationIsWriteShaped(t *testing.T) {
	re := regexp.MustCompile(`\.api\.\w+\.(Create|Update|Delete|Replace|Activate|Deactivate|Reset|Revoke|Assign|Unassign|Add|Remove|Suspend|Unsuspend|Unlock|Expire|Set|Clear|Change|Forgot)\w*\(`)
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllString(string(b), -1) {
			if !strings.Contains(m, "CreatePolicySimulation") || f != "policy_simulation.go" {
				t.Errorf("%s: write-shaped SDK call %s", f, m)
			}
		}
	}
}

func TestPolicySimulationOptionalIDsAndNeutralEvaluatedSection(t *testing.T) {
	resp := `[{"policyType":["ACCESS_POLICY"],
	 "evaluated":{"policies":[{"id":"rst2","name":"B","status":"MATCH"}]},
	 "undefined":{"policies":[{"name":"No ID","rules":[{"name":"rule no id","status":"UNDEFINED"},{"id":"rul9"}]},{"id":"rst7"}]}}]`
	r := newTestReader(t, (&simCapture{}).handler(200, resp), Options{})
	got, err := r.GetPolicySimulation(context.Background(), simQuery)
	if err != nil {
		t.Fatal(err)
	}
	e := got.Evaluations[0]
	// An item in the evaluated section keeps its own MATCH status.
	if len(e.Evaluated) != 1 || e.Evaluated[0].Status != "MATCH" || len(e.Matched) != 0 {
		t.Fatalf("evaluated %+v matched %+v", e.Evaluated, e.Matched)
	}
	u := e.Undefined
	if len(u) != 2 || u[0].ID != "" || u[0].Name != "No ID" || len(u[0].Rules) != 2 ||
		u[0].Rules[0].ID != "" || u[0].Rules[0].Name != "rule no id" || u[0].Rules[1].ID != "rul9" || u[0].Rules[1].Name != "" ||
		u[1].ID != "rst7" || u[1].Name != "" {
		t.Fatalf("undefined %+v", u)
	}
	out, _ := json.Marshal(got)
	if strings.Contains(string(out), `"id":""`) {
		t.Errorf("synthetic empty ID in %s", out)
	}
}
