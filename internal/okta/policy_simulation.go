package okta

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// PolicySimulator is a separate, deliberately narrow capability, NOT part of
// Reader (which stays Get/List only). It is the single, documented exception
// to "no POST": the fixed endpoint POST /api/v1/policies/simulate, which
// evaluates policies against a supplied context and changes nothing in Okta.
// No other POST exists anywhere in this package.
type PolicySimulator interface {
	// GetPolicySimulation simulates one app instance for one user with the
	// supplied user context only (see PolicySimulationQuery). The
	// result is evidence of what Okta evaluated; it is not an access decision.
	// No partial results on error.
	GetPolicySimulation(ctx context.Context, q PolicySimulationQuery) (PolicySimulation, error)
}

var _ PolicySimulator = (*SDKReader)(nil)

// ErrPolicySimulationQuery: the query was rejected locally, before any request.
var ErrPolicySimulationQuery = errors.New("invalid policy simulation query")

// Bounds: a response outside them is malformed (never silently truncated).
const (
	maxSimEvaluations = 50
	maxSimPolicies    = 100
	maxSimRules       = 100
	maxSimConditions  = 50
	maxSimTypes       = 20
	maxSimText        = 256
)

var (
	simIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	simStatusRe = regexp.MustCompile(`^[A-Za-z0-9_ .:-]{1,64}$`)
)

// PolicySimulationQuery is the whole supplied context. Group IDs, IP address,
// network zones, device and risk are never sent: Okta rejects group IDs
// together with a user, and the rest are unknown to oktool.
type PolicySimulationQuery struct {
	AppID  string // app instance ID
	UserID string // resolved user ID
}

// PolicySimulation is the allowlisted projection of Okta's answer.
type PolicySimulation struct {
	Evaluations []PolicyEvaluation `json:"evaluations"`
}

// PolicyEvaluation is one policy type's evaluation. Matched, Evaluated and
// Undefined mirror Okta's result, evaluated and undefined lists. Section
// membership says nothing more than Okta's own per-item Status.
type PolicyEvaluation struct {
	PolicyTypes []string         `json:"policy_types"`
	Status      string           `json:"status,omitempty"`
	Matched     []PolicyEvidence `json:"matched_policies"`
	Evaluated   []PolicyEvidence `json:"evaluated_policies"`
	Undefined   []PolicyEvidence `json:"undefined_policies"`
}

// PolicyEvidence is one policy as Okta reported it. Names are untrusted text.
type PolicyEvidence struct {
	ID         string                `json:"id,omitempty"`
	Name       string                `json:"name,omitempty"`
	Status     string                `json:"status,omitempty"`
	Conditions []PolicyConditionInfo `json:"conditions"`
	Rules      []PolicyRuleEvidence  `json:"rules"`
}

// PolicyRuleEvidence is one rule of a policy.
type PolicyRuleEvidence struct {
	ID         string                `json:"id,omitempty"`
	Name       string                `json:"name,omitempty"`
	Status     string                `json:"status,omitempty"`
	Conditions []PolicyConditionInfo `json:"conditions"`
}

// PolicyConditionInfo is one condition's type and evaluation status.
type PolicyConditionInfo struct {
	Type   string `json:"type,omitempty"`
	Status string `json:"status,omitempty"`
}

// simBodyKey carries the exact request body for one simulation call. The
// pinned SDK models the endpoint wrongly (array body, array policyType), so it
// is used only as the carrier for auth, retries, timeouts and tracing; the
// transport replaces its body on every attempt (see simulationBodyOverride).
type simBodyKey struct{}

const (
	simPath     = "/api/v1/policies/simulate"
	simRawQuery = "expand=EVALUATED"
	// maxSimBody bounds the response bytes decoded locally.
	maxSimBody = 8 << 20
)

// simulationWireBody is the one JSON object Okta accepts: user context only
// (group IDs are mutually exclusive with the user and are never sent).
type simulationWireBody struct {
	AppInstance   string `json:"appInstance"`
	PolicyContext struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"policyContext"`
}

// simulationBodyOverride returns the attempt's request with the carrier body
// replaced, when the context asks for it. Fail closed: the swap happens only
// for the fixed POST route; any other request carrying the key is refused
// before it reaches the network. The original request is never mutated.
func simulationBodyOverride(req *http.Request) (*http.Request, error) {
	body, ok := req.Context().Value(simBodyKey{}).([]byte)
	if !ok {
		return req, nil
	}
	if req.Method != http.MethodPost || req.URL == nil || req.URL.Path != simPath || req.URL.RawQuery != simRawQuery {
		closeBody(req)
		return nil, errors.New("policy simulation body used on an unexpected request")
	}
	cp := req.Clone(req.Context())
	cp.Body = io.NopCloser(bytes.NewReader(body))
	cp.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	cp.ContentLength = int64(len(body))
	cp.Header.Set("Content-Type", "application/json")
	closeBody(req)
	return cp, nil
}

// GetPolicySimulation implements PolicySimulator.
func (r *SDKReader) GetPolicySimulation(ctx context.Context, q PolicySimulationQuery) (PolicySimulation, error) {
	const op = "simulate policies"
	if !simIDRe.MatchString(q.AppID) || !simIDRe.MatchString(q.UserID) {
		return PolicySimulation{}, fmt.Errorf("%w: bad app or user ID", ErrPolicySimulationQuery)
	}
	var wb simulationWireBody
	wb.AppInstance = q.AppID
	wb.PolicyContext.User.ID = q.UserID
	raw, err := json.Marshal(wb)
	if err != nil {
		return PolicySimulation{}, fmt.Errorf("%w: cannot encode request", ErrPolicySimulationQuery)
	}
	ctx, tr := traceCall(ctx)
	ctx = context.WithValue(ctx, simBodyKey{}, raw)
	// The SDK body is a placeholder; it never reaches the network.
	carrier := []sdk.SimulatePolicyBody{{AppInstance: q.AppID}}
	_, resp, err := r.api.PolicyAPI.CreatePolicySimulation(ctx).SimulatePolicy(carrier).Expand("EVALUATED").Execute()
	if cerr := ctx.Err(); cerr != nil {
		return PolicySimulation{}, fmt.Errorf("%s: %w", op, cerr)
	}
	bad := func(why string) (PolicySimulation, error) {
		return PolicySimulation{}, fmt.Errorf("%s: %w: %s", op, ErrAPI, why)
	}
	var body []byte
	if err != nil {
		// The SDK model cannot hold Okta's real answer, so a complete HTTP 200
		// whose SDK decode failed is recovered from the SDK's buffered body.
		// Anything else (statuses, transport errors, budgets) keeps the
		// normal mapping. No second request is ever made.
		var ge *sdk.GenericOpenAPIError
		if !errors.As(err, &ge) || resp == nil || resp.Response == nil ||
			resp.StatusCode != http.StatusOK || len(ge.Body()) == 0 {
			return PolicySimulation{}, tr.wrapErr(op, resp, err)
		}
		body = ge.Body()
	} else {
		if resp == nil || resp.Response == nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
			return bad("unexpected response")
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxSimBody+1))
		if err != nil {
			return bad("unreadable response")
		}
	}
	if len(body) > maxSimBody {
		return bad("response too large")
	}
	out, err := decodeSimulation(body)
	if err != nil {
		return bad(err.Error())
	}
	return out, nil
}

// Local wire model: the real endpoint answers {"evaluation":[...]} with a
// string policyType; the older documented shape was a bare array with a
// list. Both are accepted. Unknown fields are ignored (never projected).
type simWireEvaluation struct {
	PolicyType json.RawMessage `json:"policyType"`
	Status     *string         `json:"status"`
	Result     *simWireList    `json:"result"`
	Evaluated  *simWireList    `json:"evaluated"`
	Undefined  *simWireList    `json:"undefined"`
}

type simWireList struct {
	Policies []simWirePolicy `json:"policies"`
}

type simWirePolicy struct {
	ID         *string            `json:"id"`
	Name       *string            `json:"name"`
	Status     *string            `json:"status"`
	Conditions []simWireCondition `json:"conditions"`
	Rules      []simWireRule      `json:"rules"`
}

type simWireRule struct {
	ID         *string            `json:"id"`
	Name       *string            `json:"name"`
	Status     *string            `json:"status"`
	Conditions []simWireCondition `json:"conditions"`
}

type simWireCondition struct {
	Type   *string `json:"type"`
	Status *string `json:"status"`
}

func decodeSimulation(body []byte) (PolicySimulation, error) {
	trimmed := bytes.TrimSpace(body)
	var evs []simWireEvaluation
	switch {
	case len(trimmed) > 0 && trimmed[0] == '[':
		if json.Unmarshal(trimmed, &evs) != nil {
			return PolicySimulation{}, errors.New("malformed response")
		}
	case len(trimmed) > 0 && trimmed[0] == '{':
		var env struct {
			Evaluation []simWireEvaluation `json:"evaluation"`
		}
		if json.Unmarshal(trimmed, &env) != nil {
			return PolicySimulation{}, errors.New("malformed response")
		}
		evs = env.Evaluation
	default:
		return PolicySimulation{}, errors.New("malformed response")
	}
	return projectSimulation(evs)
}

// simPolicyTypes accepts a string or a list of strings; null or absent is none.
func simPolicyTypes(raw json.RawMessage) ([]string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil, nil
	}
	var types []string
	if t[0] == '"' {
		var one string
		if json.Unmarshal(t, &one) != nil {
			return nil, errors.New("malformed policy type")
		}
		types = []string{one}
	} else if json.Unmarshal(t, &types) != nil {
		return nil, errors.New("malformed policy type")
	}
	if len(types) > maxSimTypes {
		return nil, errors.New("too many policy types")
	}
	for _, x := range types {
		if !simStatusRe.MatchString(x) {
			return nil, errors.New("malformed policy type")
		}
	}
	return types, nil
}

func projectSimulation(raw []simWireEvaluation) (PolicySimulation, error) {
	if len(raw) == 0 {
		return PolicySimulation{}, errors.New("empty response")
	}
	if len(raw) > maxSimEvaluations {
		return PolicySimulation{}, errors.New("too many evaluations")
	}
	out := PolicySimulation{Evaluations: make([]PolicyEvaluation, 0, len(raw))}
	for _, e := range raw {
		ev := PolicyEvaluation{PolicyTypes: []string{}, Matched: []PolicyEvidence{}, Evaluated: []PolicyEvidence{}, Undefined: []PolicyEvidence{}}
		types, err := simPolicyTypes(e.PolicyType)
		if err != nil {
			return PolicySimulation{}, err
		}
		ev.PolicyTypes = append(ev.PolicyTypes, types...)
		if ev.Status, err = simStatus(e.Status); err != nil {
			return PolicySimulation{}, err
		}
		if e.Result != nil {
			if ev.Matched, err = projectPolicies(e.Result.Policies); err != nil {
				return PolicySimulation{}, err
			}
		}
		if e.Evaluated != nil {
			if ev.Evaluated, err = projectPolicies(e.Evaluated.Policies); err != nil {
				return PolicySimulation{}, err
			}
		}
		if e.Undefined != nil {
			if ev.Undefined, err = projectPolicies(e.Undefined.Policies); err != nil {
				return PolicySimulation{}, err
			}
		}
		if len(ev.PolicyTypes) == 0 && ev.Status == "" && len(ev.Matched)+len(ev.Evaluated)+len(ev.Undefined) == 0 {
			return PolicySimulation{}, errors.New("evaluation without content")
		}
		out.Evaluations = append(out.Evaluations, ev)
	}
	return out, nil
}

func simStatus(s *string) (string, error) {
	if s == nil {
		return "", nil
	}
	if !simStatusRe.MatchString(*s) {
		return "", errors.New("malformed status")
	}
	return *s, nil
}

func simName(s *string) (string, error) {
	if s == nil {
		return "", nil
	}
	if len(*s) > maxSimText {
		return "", errors.New("name too long")
	}
	return *s, nil
}

// simID: the SDK models IDs as optional. Absent is fine (never invented);
// a supplied ID must be well formed.
func simID(s *string) (string, error) {
	if s == nil {
		return "", nil
	}
	if !simIDRe.MatchString(*s) {
		return "", errors.New("malformed ID")
	}
	return *s, nil
}

func projectConditions(cs []simWireCondition) ([]PolicyConditionInfo, error) {
	if len(cs) > maxSimConditions {
		return nil, errors.New("too many conditions")
	}
	out := make([]PolicyConditionInfo, 0, len(cs))
	for _, c := range cs {
		var ci PolicyConditionInfo
		var err error
		if c.Type != nil {
			if !simStatusRe.MatchString(*c.Type) {
				return nil, errors.New("malformed condition type")
			}
			ci.Type = *c.Type
		}
		if ci.Status, err = simStatus(c.Status); err != nil {
			return nil, err
		}
		out = append(out, ci)
	}
	return out, nil
}

func projectPolicies(ps []simWirePolicy) ([]PolicyEvidence, error) {
	if len(ps) > maxSimPolicies {
		return nil, errors.New("too many policies")
	}
	out := make([]PolicyEvidence, 0, len(ps))
	for _, p := range ps {
		var pe PolicyEvidence
		var err error
		if pe.ID, err = simID(p.ID); err != nil {
			return nil, err
		}
		if pe.Name, err = simName(p.Name); err != nil {
			return nil, err
		}
		if pe.Status, err = simStatus(p.Status); err != nil {
			return nil, err
		}
		if pe.Conditions, err = projectConditions(p.Conditions); err != nil {
			return nil, err
		}
		if pe.ID == "" && pe.Name == "" && pe.Status == "" && len(pe.Conditions) == 0 && len(p.Rules) == 0 {
			return nil, errors.New("empty policy entry")
		}
		if len(p.Rules) > maxSimRules {
			return nil, errors.New("too many rules")
		}
		pe.Rules = make([]PolicyRuleEvidence, 0, len(p.Rules))
		for _, ru := range p.Rules {
			var re PolicyRuleEvidence
			if re.ID, err = simID(ru.ID); err != nil {
				return nil, err
			}
			if re.Name, err = simName(ru.Name); err != nil {
				return nil, err
			}
			if re.Status, err = simStatus(ru.Status); err != nil {
				return nil, err
			}
			if re.Conditions, err = projectConditions(ru.Conditions); err != nil {
				return nil, err
			}
			if re.ID == "" && re.Name == "" && re.Status == "" && len(re.Conditions) == 0 {
				return nil, errors.New("empty rule entry")
			}
			pe.Rules = append(pe.Rules, re)
		}
		out = append(out, pe)
	}
	return out, nil
}
