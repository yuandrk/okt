package main

import (
	"encoding/json"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	dashID  = "0oa1dash000000000004"
	spoofID = "0oa1spoof00000000005"
)

func builtinReader() *fakeReader {
	r := aliceReader()
	r.users["dave@example.com"] = okta.User{ID: "00u4", Login: "dave@example.com", Status: "SUSPENDED"}
	r.factors["00u4"] = []okta.Factor{{ID: "f4", Type: "push", Provider: "OKTA", Status: "ACTIVE"}}
	r.apps = append(r.apps,
		okta.App{ID: dashID, Name: "okta_enduser", Label: "Okta Dashboard", Status: "ACTIVE"},
		okta.App{ID: spoofID, Name: "custom_spoof", Label: "Okta Browser Plugin", Status: "ACTIVE"},
	)
	return r
}

func reasonCodes(res whyResult) map[string]bool {
	m := map[string]bool{}
	for _, r := range res.Assessment.Reasons {
		m[r.Code] = true
	}
	return m
}

func TestWhyBuiltInApps(t *testing.T) {
	tests := []struct {
		name     string
		user     string
		app      string
		wantCode int
		verdict  string
		want     []string
		notWant  []string
	}{
		{"built-in unassigned", "bob@example.com", "Okta Dashboard", exitOK, verdictNoBlocker, []string{"BUILT_IN_APP"}, []string{"NOT_ASSIGNED"}},
		{"built-in by id", "bob@example.com", dashID, exitOK, verdictNoBlocker, []string{"BUILT_IN_APP"}, []string{"NOT_ASSIGNED"}},
		{"built-in suspended user", "dave@example.com", "Okta Dashboard", exitProblem, verdictBlocked, []string{"USER_SUSPENDED", "BUILT_IN_APP"}, []string{"NOT_ASSIGNED"}},
		{"label spoof stays unassigned", "bob@example.com", "Okta Browser Plugin", exitProblem, verdictBlocked, []string{"NOT_ASSIGNED"}, []string{"BUILT_IN_APP"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, depsWith(validEnv, builtinReader()), "why", tt.user, tt.app, "-o", "json")
			if code != tt.wantCode {
				t.Fatalf("exit = %d, want %d\n%s\n%s", code, tt.wantCode, stdout, stderr)
			}
			var env whyEnvelope
			if err := json.Unmarshal([]byte(stdout), &env); err != nil {
				t.Fatal(err)
			}
			if env.Result.Verdict != tt.verdict {
				t.Errorf("verdict = %s, want %s", env.Result.Verdict, tt.verdict)
			}
			got := reasonCodes(env.Result)
			for _, c := range tt.want {
				if !got[c] {
					t.Errorf("missing reason %s in %v", c, got)
				}
			}
			for _, c := range tt.notWant {
				if got[c] {
					t.Errorf("unexpected reason %s", c)
				}
			}
		})
	}
}

func TestDescribeListsBuiltInApp(t *testing.T) {
	_, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	var env struct {
		Result describeResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatal(err)
	}
	for _, c := range env.Result.ReasonCodes {
		if c.Code == "BUILT_IN_APP" {
			if c.Blocking || c.Inconclusive {
				t.Errorf("BUILT_IN_APP must be non-blocking and conclusive: %+v", c)
			}
			return
		}
	}
	t.Error("describe does not list BUILT_IN_APP")
}
