package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

// TestAgentDemo is a deterministic, offline stand-in for an AI agent that
// consumes the real CLI JSON contract. It is not a live LLM. Run it with:
//
//	go test -v -count=1 ./cmd/oktool -run '^TestAgentDemo$'
//
// The consumer below deliberately uses its own wire types and literal wire
// names/values instead of production constants, so an accidental rename in
// the CLI contract fails this test. It decides only from the exit code and
// stable codes, never from message text.

type wireReason struct {
	Code         string `json:"code"`
	Blocking     bool   `json:"blocking"`
	Inconclusive bool   `json:"inconclusive"`
}

type wireEnvelope struct {
	SchemaVersion string `json:"schema_version"`
	Command       string `json:"command"`
	OK            bool   `json:"ok"`
	Result        *struct {
		Verdict    string `json:"verdict"`
		Assessment struct {
			Reasons []wireReason `json:"reasons"`
		} `json:"assessment"`
	} `json:"result"`
	Error *struct {
		Code string `json:"code"`
	} `json:"error"`
}

type wireDescribe struct {
	OK     bool `json:"ok"`
	Result struct {
		ReadOnly bool `json:"read_only"`
		Commands []struct {
			Command  string `json:"command"`
			Usage    string `json:"usage"`
			ReadOnly bool   `json:"read_only"`
		} `json:"commands"`
		ReasonCodes []wireReason `json:"reason_codes"`
		ErrorCodes  []struct {
			Code string `json:"code"`
		} `json:"error_codes"`
	} `json:"result"`
}

// Simulate a late failure, after the CLI already has user and app facts.
type limitedGroupsReader struct{ *fakeReader }

func (limitedGroupsReader) ListUserGroups(context.Context, string) ([]okta.Group, error) {
	return nil, okta.ErrRateLimited
}

// Decision kinds the demo consumer can reach.
const (
	kindNoBlocker = "no_blocker_found"
	kindBlocked   = "blocked"
	kindUnclear   = "inconclusive"
	kindRetry     = "retry_later"
	kindStop      = "stop_unexpected_contract"
)

type decision struct {
	Kind       string
	Evidence   string
	Limitation string
	Next       string
}

func stop(why string) decision {
	return decision{kindStop, why, "cannot interpret this response safely",
		"treat as unknown; do not claim access is granted or denied; do not recommend a grant"}
}

// interpret maps one `why` run to a decision. known is the reason-code table
// the agent learned from `describe`.
func interpret(exit int, env wireEnvelope, known map[string]wireReason) decision {
	if env.SchemaVersion != "1" || env.Command != "why" {
		return stop("unexpected schema_version or command")
	}
	if !env.OK {
		if exit != 2 || env.Result != nil || env.Error == nil {
			return stop("failure envelope does not match exit 2")
		}
		if env.Error.Code == "RATE_LIMITED" {
			return decision{kindRetry, "the lookup did not complete (rate limited)",
				"a tool error is not evidence of denial",
				"wait for the rate-limit reset and retry; do not recommend a grant"}
		}
		return stop("unrecognised error code " + env.Error.Code)
	}
	if env.Result == nil || env.Error != nil {
		return stop("success envelope has no result or has an error")
	}
	if env.Result.Assessment.Reasons == nil {
		return stop("missing reasons array")
	}

	// Check every finding against the contract, not only the interesting one.
	codes := map[string]bool{}
	var blocking, inconclusive bool
	for _, r := range env.Result.Assessment.Reasons {
		spec, ok := known[r.Code]
		if !ok || spec.Blocking != r.Blocking || spec.Inconclusive != r.Inconclusive {
			return stop("reason " + r.Code + " is unknown or disagrees with describe")
		}
		codes[r.Code] = true
		blocking = blocking || r.Blocking
		inconclusive = inconclusive || r.Inconclusive
	}

	switch env.Result.Verdict {
	case "NO_BLOCKERS_FOUND":
		if exit != 0 || blocking || inconclusive {
			return stop("NO_BLOCKERS_FOUND conflicts with exit code or reason flags")
		}
		d := decision{kindNoBlocker, "no confirmed blocker in the checked facts",
			"not a guarantee of sign-in; sign-on policies are not checked",
			"check sign-on policy and network zones; do not claim the user can sign in"}
		if codes["GROUP_ATTRIBUTION_UNRESOLVED"] {
			d.Evidence = "app is assigned through a GROUP, but the granting group is not visible"
		}
		return d
	case "BLOCKED":
		if exit != 1 || !blocking {
			return stop("BLOCKED conflicts with exit code or reason flags")
		}
		d := decision{kindBlocked, "a confirmed blocker was reported",
			"read-only tool: it reports the cause and changes nothing",
			"a human owner decides how to resolve it"}
		if codes["NOT_ASSIGNED"] {
			d.Evidence = "user has no direct or group assignment to the app"
			d.Next = "a human owner decides whether to grant access"
		}
		return d
	case "INCONCLUSIVE":
		if exit != 1 || blocking || !inconclusive {
			return stop("INCONCLUSIVE conflicts with exit code or reason flags")
		}
		return decision{kindUnclear, "some data was missing or unknown; no confirmed blocker",
			"the verdict is not a statement about access either way",
			"inspect the flagged reason manually; do not recommend a grant"}
	}
	return stop("unrecognised verdict " + env.Result.Verdict)
}

func TestAgentDemo(t *testing.T) {
	// Step 1: discover the contract through the real CLI.
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != 0 {
		t.Fatalf("describe exit = %d", code)
	}
	var desc wireDescribe
	if err := json.Unmarshal([]byte(stdout), &desc); err != nil || !desc.OK {
		t.Fatalf("describe not parseable: %v\n%s", err, stdout)
	}
	if !desc.Result.ReadOnly {
		t.Fatal("contract does not declare read_only")
	}
	usage := ""
	for _, c := range desc.Result.Commands {
		if c.Command == "why" {
			if !c.ReadOnly {
				t.Fatal("why is not declared read-only")
			}
			usage = c.Usage
		}
	}
	if usage != "okt why <user> <app> [flags]" {
		t.Fatalf("why usage = %q", usage)
	}
	known := map[string]wireReason{}
	for _, r := range desc.Result.ReasonCodes {
		known[r.Code] = r
	}
	for _, want := range []string{"NOT_ASSIGNED", "GROUP_ATTRIBUTION_UNRESOLVED", "USER_STATUS_UNKNOWN"} {
		if _, ok := known[want]; !ok {
			t.Fatalf("contract lacks reason code %s", want)
		}
	}
	hasRate := false
	for _, e := range desc.Result.ErrorCodes {
		hasRate = hasRate || e.Code == "RATE_LIMITED"
	}
	if !hasRate {
		t.Fatal("contract lacks error code RATE_LIMITED")
	}
	t.Logf("contract: read_only=%t command=%q", desc.Result.ReadOnly, usage)

	// Step 2: scenarios are only inputs plus the expected decision.
	scenarios := []struct {
		name       string
		reader     okta.Reader
		user       string
		wantExit   int
		want       string
		wantReason string
	}{
		{"group assignment, source group hidden",
			groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}}), "bob@example.com", 0, kindNoBlocker, "GROUP_ATTRIBUTION_UNRESOLVED"},
		{"true blocker", groupEvidenceReader("", nil), "bob@example.com", 1, kindBlocked, "NOT_ASSIGNED"},
		{"inconclusive", aliceReader(), "carol@example.com", 1, kindUnclear, "USER_STATUS_UNKNOWN"},
		{"rate limited during group lookup",
			limitedGroupsReader{aliceReader()}, "alice@example.com", 2, kindRetry, ""},
	}
	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			code, stdout, _ := runCLI(t, depsWith(validEnv, s.reader), "why", s.user, "Slack", "-o", "json")
			var env wireEnvelope
			if err := json.Unmarshal([]byte(stdout), &env); err != nil {
				t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
			}
			d := interpret(code, env, known)
			if code != s.wantExit || d.Kind != s.want {
				t.Fatalf("exit=%d decision=%+v, want exit=%d kind=%s", code, d, s.wantExit, s.want)
			}
			if s.wantReason != "" && !slices.ContainsFunc(env.Result.Assessment.Reasons, func(r wireReason) bool { return r.Code == s.wantReason }) {
				t.Fatalf("response lacks expected reason %s", s.wantReason)
			}
			t.Logf("exit=%d decision=%s\n  evidence:   %s\n  limitation: %s\n  next check: %s",
				code, d.Kind, d.Evidence, d.Limitation, d.Next)
		})
	}

	// Step 3: mismatched or unknown responses are handled conservatively.
	t.Run("conservative on contract mismatch", func(t *testing.T) {
		parse := func(s string) wireEnvelope {
			var e wireEnvelope
			if err := json.Unmarshal([]byte(s), &e); err != nil {
				t.Fatal(err)
			}
			return e
		}
		ok := func(verdict, reasons string) string {
			return `{"schema_version":"1","command":"why","ok":true,"result":{"verdict":"` + verdict +
				`","assessment":{"reasons":[` + reasons + `]}},"error":null}`
		}
		cases := map[string]struct {
			exit int
			body string
		}{
			"unknown verdict":         {0, ok("ALLOWED", "")},
			"missing reasons":         {0, `{"schema_version":"1","command":"why","ok":true,"result":{"verdict":"NO_BLOCKERS_FOUND"}}`},
			"clean verdict, exit 1":   {1, ok("NO_BLOCKERS_FOUND", "")},
			"unknown reason code":     {1, ok("BLOCKED", `{"code":"NEW_CODE","blocking":true,"inconclusive":false}`)},
			"flag differs from spec":  {1, ok("BLOCKED", `{"code":"NOT_ASSIGNED","blocking":false,"inconclusive":false}`)},
			"hidden blocker, no flag": {0, ok("NO_BLOCKERS_FOUND", `{"code":"NOT_ASSIGNED","blocking":true,"inconclusive":false}`)},
			"unknown error code":      {2, `{"schema_version":"1","command":"why","ok":false,"result":null,"error":{"code":"NEW_ERROR"}}`},
			"error with wrong exit":   {1, `{"schema_version":"1","command":"why","ok":false,"result":null,"error":{"code":"RATE_LIMITED"}}`},
			"future schema":           {0, strings.Replace(ok("NO_BLOCKERS_FOUND", ""), `"1"`, `"2"`, 1)},
		}
		for name, c := range cases {
			if d := interpret(c.exit, parse(c.body), known); d.Kind != kindStop {
				t.Errorf("%s: kind = %s, want %s", name, d.Kind, kindStop)
			}
		}
	})
}
