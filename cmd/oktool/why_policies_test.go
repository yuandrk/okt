package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) GetPolicySimulation(_ context.Context, q okta.PolicySimulationQuery) (okta.PolicySimulation, error) {
	f.simQueries = append(f.simQueries, q)
	if f.simErr != nil {
		return okta.PolicySimulation{}, f.simErr
	}
	return f.sim, nil
}

func simResult() okta.PolicySimulation {
	return okta.PolicySimulation{Evaluations: []okta.PolicyEvaluation{{
		PolicyTypes: []string{"ACCESS_POLICY"}, Status: "MATCH",
		Matched: []okta.PolicyEvidence{{ID: "rst1", Name: "App sign-on", Status: "MATCH", Conditions: []okta.PolicyConditionInfo{},
			Rules: []okta.PolicyRuleEvidence{{ID: "rul1", Name: "Catch-all", Status: "MATCH", Conditions: []okta.PolicyConditionInfo{{Type: "NETWORK", Status: "UNDEFINED"}}}}}},
		Evaluated: []okta.PolicyEvidence{{ID: "rst2", Name: "Other", Status: "UNMATCHED", Conditions: []okta.PolicyConditionInfo{}, Rules: []okta.PolicyRuleEvidence{}}},
		Undefined: []okta.PolicyEvidence{{ID: "rst3", Status: "UNDEFINED", Conditions: []okta.PolicyConditionInfo{{Type: "DEVICE", Status: "UNDEFINED"}}, Rules: []okta.PolicyRuleEvidence{}}},
	}}}
}

func policyReader() *fakeReader {
	r := aliceReader()
	r.sim = simResult()
	return r
}

type whyPolicyEnvelope struct {
	OK     bool      `json:"ok"`
	Result whyResult `json:"result"`
}

func TestWhyWithoutFlagNeverSimulatesAndOmitsTheField(t *testing.T) {
	r := policyReader()
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "-o", "json")
	if code != exitOK || len(r.simQueries) != 0 || strings.Contains(stdout, "policy_simulation") {
		t.Fatalf("code=%d sims=%d\n%s", code, len(r.simQueries), stdout)
	}
	code, stdout, _ = runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack")
	if code != exitOK || len(r.simQueries) != 0 || !strings.Contains(stdout, "sign-on policies, network zones and device rules are not checked") || strings.Contains(stdout, "Policy simulation (") || !strings.Contains(stdout, "Not requested") {
		t.Fatalf("text:\n%s", stdout)
	}
}

func TestWhyPoliciesJSONUsesTheEffectiveContextAndKeepsTheVerdict(t *testing.T) {
	r := policyReader()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if code != exitOK {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	// Exactly one simulation: resolved user ID, resolved app ID, ALL user groups
	// (not only the group that grants the app).
	want := okta.PolicySimulationQuery{AppID: slackID, UserID: "00u2"}
	if len(r.simQueries) != 1 || !reflect.DeepEqual(r.simQueries[0], want) {
		t.Fatalf("queries %+v", r.simQueries)
	}
	var env whyPolicyEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatal(err)
	}
	res := env.Result
	p := res.Policies
	if res.Verdict != verdictNoBlocker || p == nil || p.Kind != "evidence_only" ||
		p.Supplied.UserID != "00u2" || p.Supplied.AppID != slackID || p.Supplied.GroupIDs == nil || len(p.Supplied.GroupIDs) != 0 ||
		strings.Join(p.NotSupplied, ",") != "group_ids,ip_address,network_zones,device,risk" || len(p.Limitations) != 3 ||
		!reflect.DeepEqual(p.Evaluations, simResult().Evaluations) {
		t.Fatalf("result %+v", res)
	}
	if !strings.Contains(compact(stdout), `"group_ids":[]`) {
		t.Errorf("group_ids must stay an empty list:\n%s", stdout)
	}
	for _, banned := range []string{`"allowed"`, `"denied"`, `"access_granted"`, "debugContext"} {
		if strings.Contains(stdout, banned) {
			t.Errorf("output claims %s", banned)
		}
	}
	// The rest of the result is exactly the default one.
	var plain whyEnvelope
	_, out2, _ := runCLI(t, depsWith(validEnv, policyReader()), "why", "bob@example.com", "Slack", "-o", "json")
	if err := json.Unmarshal([]byte(out2), &plain); err != nil {
		t.Fatal(err)
	}
	res.Policies = nil
	if !reflect.DeepEqual(res, plain.Result) {
		t.Errorf("--policies changed the default facts:\n%+v\n%+v", res, plain.Result)
	}
}

func TestWhyPoliciesNeverChangesVerdictOrExitCode(t *testing.T) {
	r := policyReader() // alice is LOCKED_OUT: BLOCKED even though Okta matched a policy
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "alice@example.com", "Slack", "--policies", "-o", "json")
	var env whyPolicyEnvelope
	if err := json.Unmarshal([]byte(stdout), &env); err != nil || code != exitProblem || env.Result.Verdict != verdictBlocked || env.Result.Policies == nil {
		t.Fatalf("code=%d err=%v\n%s", code, err, stdout)
	}
}

func TestWhyPoliciesTextShowsContextLimitationsAndNoDecision(t *testing.T) {
	r := policyReader()
	r.sim.Evaluations[0].Matched[0].Name = "Evil\x1b[31m\nname"
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "--plain")
	if code != exitOK {
		t.Fatalf("code=%d\n%s", code, stdout)
	}
	for _, want := range []string{"Policy simulation (evidence only, not an access decision)", "Supplied context: user 00u2", "app " + slackID + " (no group IDs sent)",
		"Not supplied:     group_ids, ip_address, network_zones, device, risk", "no group IDs", "matched policy:", "evaluated policy: Other (rst2), status UNMATCHED",
		"undefined (could not be evaluated) policy: (no name reported) (rst3)", "rule: Catch-all (rul1)", "condition NETWORK: UNDEFINED",
		"not proof that access is granted", "never changes them", "NO_BLOCKERS_FOUND"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("missing %q in:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "\x1b") || strings.Contains(stdout, "Evil\x1b") || !strings.Contains(stdout, `"Evil\x1b[31m\nname"`) {
		t.Errorf("untrusted name not sanitised:\n%q", stdout)
	}
	if strings.Contains(stdout, "are not checked") || strings.Contains(strings.ToUpper(stdout), "ALLOWED") {
		t.Errorf("overclaim or stale note:\n%s", stdout)
	}
}

func TestPolicyTextCombinesIdenticalEvidenceOnly(t *testing.T) {
	r := policyReader()
	e := &r.sim.Evaluations[0]
	e.Status = ""
	e.Evaluated = simResult().Evaluations[0].Matched
	args := []string{"access", "check", "bob@example.com", "Slack", "--policies"}
	code, text, _ := runCLI(t, depsWith(validEnv, r), append(args, "--plain")...)
	if code != exitOK || !strings.Contains(text, "  ACCESS_POLICY\n") || strings.Contains(text, "Okta status") {
		t.Fatalf("code=%d\n%s", code, text)
	}
	for _, want := range []string{"matched and evaluated policy: App sign-on", "App sign-on (rst1)", "rule: Catch-all", "condition NETWORK: UNDEFINED", "undefined (could not be evaluated) policy:"} {
		if strings.Count(text, want) != 1 {
			t.Errorf("expected %q once:\n%s", want, text)
		}
	}

	code, raw, _ := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
	var env whyPolicyEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil || code != exitOK || env.Result.Policies == nil ||
		!reflect.DeepEqual(env.Result.Policies.Evaluations, r.sim.Evaluations) {
		t.Fatalf("JSON must retain both lists: code=%d err=%v\n%s", code, err, raw)
	}

	e.Status = "MATCH"
	e.Evaluated[0].Rules[0].Conditions[0].Status = "MATCH"
	code, text, _ = runCLI(t, depsWith(validEnv, r), append(args, "--plain")...)
	if code != exitOK || strings.Contains(text, "matched and evaluated policy:") {
		t.Fatalf("distinct evidence collapsed: code=%d\n%s", code, text)
	}
	for _, want := range []string{"ACCESS_POLICY: Okta status MATCH", "matched policy: App sign-on", "evaluated policy: App sign-on", "condition NETWORK: UNDEFINED", "condition NETWORK: MATCH"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
}

func TestWhyPoliciesRejectsMermaidAndTreeBeforeAnyCall(t *testing.T) {
	for _, format := range []string{"mermaid", "tree"} {
		built := 0
		r := policyReader()
		d := depsWith(validEnv, r)
		d.newReader = func(_ config.Config) (okta.Reader, error) { built++; return r, nil }
		code, stdout, stderr := runCLI(t, d, "why", "bob@example.com", "Slack", "--policies", "-o", format)
		if code != exitError || built != 0 || len(r.simQueries) != 0 || stdout != "" || !strings.Contains(stderr, "--policies supports only text and json") {
			t.Errorf("%s: code=%d built=%d stdout=%q stderr=%q", format, code, built, stdout, stderr)
		}
	}
}

func TestWhyPoliciesFailuresPrintNoPartialOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		wantCode string
		hint     bool
	}{
		"not found (unsupported or unreachable)": {okta.NewAPIError("simulate policies", 404), codeNotFound, true},
		"forbidden":                              {okta.NewAPIError("simulate policies", 403), codeForbidden, true},
		"bad request":                            {okta.NewAPIError("simulate policies", 400), codeOktaAPI, true},
		"server error":                           {okta.NewAPIError("simulate policies", 500), codeOktaAPI, false},
		"malformed response":                     {fmt.Errorf("simulate policies: %w: malformed", okta.ErrAPI), codeOktaAPI, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := policyReader()
			r.simErr = tc.err
			code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "-o", "json")
			env := decodeEnvelope(t, stdout)
			if code != exitError || env.OK || env.Error == nil || env.Error.Code != tc.wantCode || env.Result != nil {
				t.Fatalf("code=%d %s", code, stdout)
			}
			if got := strings.Contains(env.Error.Hint, "does not offer policy simulation"); got != tc.hint {
				t.Errorf("hint = %q", env.Error.Hint)
			}
			if tc.hint && (strings.Contains(strings.ToLower(env.Error.Hint), "is okta classic") || strings.Contains(env.Error.Hint, "does not show which engine")) == false {
				t.Errorf("hint must not assert the engine: %q", env.Error.Hint)
			}
			_, text, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies")
			for _, partial := range []string{"NO_BLOCKERS_FOUND", "BLOCKED", "Policy simulation", "User status"} {
				if strings.Contains(text, partial) {
					t.Errorf("partial text output %q:\n%s", partial, text)
				}
			}
		})
	}
}

// The simulation sends the user only, so the user's groups neither gate nor
// fill it: zero groups still simulates once.
func TestWhyPoliciesWithoutGroupsStillSimulatesUserOnly(t *testing.T) {
	r := policyReader()
	r.groups["00u2"] = nil
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if code == exitError || len(r.simQueries) != 1 || r.simQueries[0].UserID != "00u2" || !strings.Contains(compact(stdout), `"group_ids":[]`) {
		t.Fatalf("code=%d sims=%d\n%s", code, len(r.simQueries), stdout)
	}
}

// policyEnv saves an opted-in profile and a session with the given scopes.
func policyEnv(t *testing.T, r okta.Reader, scopes []string) *sessionEnv {
	t.Helper()
	e := newSessionEnv(t, r, auth.Scopes)
	p := *e.profiles.p
	p.Scope = auth.ScopeWithPolicies
	e.profiles.p = &p
	if err := auth.SaveSession(context.Background(), e.secrets, p, auth.Session{AccessToken: synthAccess, Expiry: e.d.now().Add(time.Hour), Scopes: scopes}); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestWhyPoliciesScopePreflightRunsBeforeAnyOktaCall(t *testing.T) {
	r := policyReader()
	e := newSessionEnv(t, r, auth.Scopes) // default session: no okta.policies.read
	code, stdout, _ := runCLI(t, e.d, "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeInsufficientScope || !strings.Contains(env.Error.Message, "okta.policies.read") ||
		!strings.Contains(env.Error.Hint, "--add-scope okta.policies.read") {
		t.Fatalf("code=%d %s", code, stdout)
	}
	if len(e.tokens) != 0 || len(r.simQueries) != 0 || e.sswsBuilt != 0 {
		t.Errorf("a reader was built or Okta was called: tokens=%d sims=%d", len(e.tokens), len(r.simQueries))
	}
	// Plain `why` on the same default session needs no new scope.
	if code, stdout, _ = runCLI(t, e.d, "why", "bob@example.com", "Slack", "-o", "json"); code != exitOK || len(r.simQueries) != 0 || strings.Contains(stdout, "policy_simulation") {
		t.Fatalf("plain why: code=%d\n%s", code, stdout)
	}
}

func TestWhyPoliciesWithOptedInSession(t *testing.T) {
	r := policyReader()
	e := policyEnv(t, r, auth.PolicyScopes)
	code, stdout, stderr := runCLI(t, e.d, "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if code != exitOK || len(r.simQueries) != 1 || len(e.tokens) != 1 || e.tokens[0] != synthAccess || !strings.Contains(stdout, `"policy_simulation"`) {
		t.Fatalf("code=%d sims=%d\n%s\n%s", code, len(r.simQueries), stdout, stderr)
	}
	// Plain why with the opted-in session still never simulates.
	r2 := policyReader()
	e2 := policyEnv(t, r2, auth.PolicyScopes)
	if code, stdout, _ = runCLI(t, e2.d, "why", "bob@example.com", "Slack", "-o", "json"); code != exitOK || len(r2.simQueries) != 0 || strings.Contains(stdout, "policy_simulation") {
		t.Fatalf("plain why: code=%d\n%s", code, stdout)
	}
	// A granted subset without the policies scope is refused before any call.
	r3 := policyReader()
	e3 := policyEnv(t, r3, auth.Scopes)
	code, stdout, _ = runCLI(t, e3.d, "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if code != exitError || decodeEnvelope(t, stdout).Error.Code != codeInsufficientScope || len(e3.tokens) != 0 || len(r3.simQueries) != 0 {
		t.Fatalf("subset: code=%d\n%s", code, stdout)
	}
}

func TestPolicyScopeGuardAndDescribeContract(t *testing.T) {
	r := policyReader()
	ctx := context.Background()
	q := okta.PolicySimulationQuery{AppID: slackID, UserID: "00u2"}
	// Without the conditional scope the guard refuses; with it, it passes through.
	plain, ok := newScopeGuard(r, "why").(okta.PolicySimulator)
	if !ok {
		t.Fatal("guard is not a PolicySimulator")
	}
	if _, err := plain.GetPolicySimulation(ctx, q); !errors.Is(err, errScopeNotDeclared) || len(r.simQueries) != 0 {
		t.Fatalf("plain why guard allowed the simulation: %v", err)
	}
	if _, err := newScopeGuard(r, "user get", scopePolicies).(okta.PolicySimulator).GetPolicySimulation(ctx, q); err != nil {
		t.Fatalf("extra scope: %v", err)
	}
	if len(methodScopes["GetPolicySimulation"]) != 1 || methodScopes["GetPolicySimulation"][0] != "okta.policies.read" {
		t.Errorf("method scope %v", methodScopes["GetPolicySimulation"])
	}
	// Reader stays Get/List only.
	rt := reflect.TypeOf((*okta.Reader)(nil)).Elem()
	for i := 0; i < rt.NumMethod(); i++ {
		if n := rt.Method(i).Name; !strings.HasPrefix(n, "Get") && !strings.HasPrefix(n, "List") && n != "ScanAppSSO" {
			t.Errorf("Reader.%s is not Get/List", n)
		}
		if strings.Contains(rt.Method(i).Name, "Simulation") {
			t.Error("Reader must not contain the simulation")
		}
	}
	// describe: required scopes unchanged, conditional scope declared, flag listed.
	d := buildDescribe(newRootCmd(&rootOptions{}))
	for _, c := range d.Commands {
		if c.Command == "why" || c.Command == "access check" {
			if strings.Join(c.RequiredScopes, ",") != "okta.users.read,okta.apps.read" ||
				len(c.ConditionalScopes) != 1 || c.ConditionalScopes[0].Flag != "policies" || strings.Join(c.ConditionalScopes[0].Scopes, ",") != "okta.policies.read" {
				t.Errorf("%s spec %+v", c.Command, c)
			}
			found := false
			for _, f := range c.Flags {
				found = found || (f.Name == "policies" && f.Type == "bool" && f.Default == "false")
			}
			if !found {
				t.Error("describe lacks --policies")
			}
		} else if len(c.ConditionalScopes) != 0 {
			t.Errorf("%s has conditional scopes", c.Command)
		}
	}
}

func TestWhyPoliciesEvaluatedMatchStatusAndMissingIDsRenderNeutrally(t *testing.T) {
	r := policyReader()
	r.sim = okta.PolicySimulation{Evaluations: []okta.PolicyEvaluation{{
		PolicyTypes: []string{"ACCESS_POLICY"},
		Evaluated:   []okta.PolicyEvidence{{ID: "rst2", Name: "B", Status: "MATCH", Conditions: []okta.PolicyConditionInfo{}, Rules: []okta.PolicyRuleEvidence{}}},
		Undefined: []okta.PolicyEvidence{{Name: "No ID", Conditions: []okta.PolicyConditionInfo{},
			Rules: []okta.PolicyRuleEvidence{{Status: "UNDEFINED", Conditions: []okta.PolicyConditionInfo{}}}}},
		Matched: []okta.PolicyEvidence{},
	}}}
	_, text, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "--plain")
	for _, want := range []string{"evaluated policy: B (rst2), status MATCH", "undefined (could not be evaluated) policy: No ID (no ID reported), status (not reported)", "rule: (no name reported) (no ID reported), status UNDEFINED"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "not matched") || strings.Contains(text, "()") {
		t.Errorf("text:\n%s", text)
	}
	_, js, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	js = compact(js)
	if strings.Contains(js, `"id":""`) || !strings.Contains(js, `"status":"MATCH"`) {
		t.Errorf("json:\n%s", js)
	}
}

// A large group list is irrelevant: no groups are sent, nothing is refused.
func TestWhyPoliciesManyGroupsAreNotSentAndNotRefused(t *testing.T) {
	r := policyReader()
	for i := 0; i < 600; i++ {
		r.groups["00u2"] = append(r.groups["00u2"], okta.Group{ID: fmt.Sprintf("00g%04d", i), Name: "g"})
	}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if code != exitOK || len(r.simQueries) != 1 || r.simQueries[0].UserID != "00u2" || r.simQueries[0].AppID != slackID {
		t.Fatalf("code=%d sims=%d\n%s", code, len(r.simQueries), stdout)
	}
	if strings.Contains(stdout, "00g0001") || !strings.Contains(compact(stdout), `"group_ids":[]`) {
		t.Errorf("groups leaked into the simulation context:\n%s", stdout)
	}
	// The adapter's own error still classifies, and the code stays documented.
	if c := classify(fmt.Errorf("x: %w", okta.ErrPolicySimulationQuery)).Code; c != codePolicyQuery {
		t.Errorf("classify %s", c)
	}
	found := false
	for _, e := range errorSpecs {
		found = found || (e.Code == codePolicyQuery && !strings.Contains(e.Meaning, "500"))
	}
	if !found {
		t.Error("code missing from describe or still mentions 500 groups")
	}
}

func TestWhyPoliciesOptedInProfileMissingGrantGetsAdminAdvice(t *testing.T) {
	r := policyReader()
	e := policyEnv(t, r, auth.Scopes) // profile opted in, Okta granted only the defaults
	code, stdout, _ := runCLI(t, e.d, "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error.Code != codeInsufficientScope || len(r.simQueries) != 0 || len(e.tokens) != 0 {
		t.Fatalf("code=%d\n%s", code, stdout)
	}
	h := env.Error.Hint
	if !strings.Contains(h, "already opted in") || !strings.Contains(h, "admin to grant") || !strings.Contains(h, "plain `okt login`") || strings.Contains(h, "Opt in once") {
		t.Errorf("hint %q", h)
	}
	// A default profile still gets the opt-in advice.
	e2 := newSessionEnv(t, policyReader(), auth.Scopes)
	_, stdout, _ = runCLI(t, e2.d, "why", "bob@example.com", "Slack", "--policies", "-o", "json")
	if h := decodeEnvelope(t, stdout).Error.Hint; !strings.Contains(h, "Opt in once") || strings.Contains(h, "already opted in") {
		t.Errorf("default hint %q", h)
	}
}

func TestWhyPoliciesFailureIsAllOrNothingEvenWhenBlocked(t *testing.T) {
	r := policyReader() // alice is BLOCKED
	r.simErr = okta.NewAPIError("simulate policies", 500)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "alice@example.com", "Slack", "--policies", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.OK || env.Result != nil || strings.Contains(stdout, "BLOCKED") {
		t.Fatalf("code=%d\n%s", code, stdout)
	}
}

func TestUnsupportedEngineHintMakesNoDefiniteClaim(t *testing.T) {
	for _, st := range []int{400, 403, 404, 405, 501} {
		h := simulationError(okta.NewAPIError("simulate policies", st)).(hintedError).hint
		low := strings.ToLower(h)
		if !strings.Contains(low, "possible causes") || !strings.Contains(low, "does not show which engine") ||
			strings.Contains(low, "is classic") || strings.Contains(low, "is an okta classic") || strings.Contains(low, "because") {
			t.Errorf("status %d hint %q", st, h)
		}
	}
}

func TestAddScopeUsageDescribesPersistence(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{}))
	n := 0
	for _, c := range d.Commands {
		for _, f := range c.Flags {
			if f.Name == "add-scope" {
				n++
				if !strings.Contains(f.Usage, "first-time") || !strings.Contains(f.Usage, "keeps it without the flag") || !strings.Contains(f.Usage, "resets") {
					t.Errorf("%s usage %q", c.Command, f.Usage)
				}
			}
		}
	}
	if n != 2 {
		t.Errorf("add-scope on %d commands", n)
	}
}
