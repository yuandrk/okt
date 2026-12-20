package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/why"
)

func groupEvidenceReader(scope string, appGroups []okta.Group) *fakeReader {
	r := aliceReader()
	r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "ACTIVE"}
	delete(r.assign, slackID+"/00u2")
	if scope != "" {
		r.assign[slackID+"/00u2"] = okta.AppAssignment{Scope: scope, Status: "ACTIVE"}
	}
	r.appGrps[slackID] = appGroups
	return r
}

func TestWhyGroupAssignmentEvidence(t *testing.T) {
	ctx := t.Context()
	t.Run("no matching ids", func(t *testing.T) {
		res, err := explain(ctx, groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}}), "bob@example.com", "Slack")
		if err != nil {
			t.Fatal(err)
		}
		a := res.Assessment.Assignment
		if res.Verdict != verdictNoBlocker || a.Direct || !a.GroupAssigned || !a.GroupAttributionUnresolved || len(res.ViaGroups) != 0 {
			t.Errorf("result = %+v", res)
		}
		for _, rs := range res.Assessment.Reasons {
			if rs.Code == why.CodeNotAssigned {
				t.Error("must not report NOT_ASSIGNED")
			}
		}
		var sb strings.Builder
		if err := printWhyText(&sb, res, styler{}); err != nil {
			t.Fatal(err)
		}
		out := sb.String()
		if !strings.Contains(out, "source group not identified") || strings.Contains(out, "direct") || strings.Contains(out, "NOT_ASSIGNED") {
			t.Errorf("text:\n%s", out)
		}
	})
	t.Run("known group", func(t *testing.T) {
		res, err := explain(ctx, groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00g1"}}), "bob@example.com", "Slack")
		if err != nil {
			t.Fatal(err)
		}
		if len(res.ViaGroups) != 1 || res.ViaGroups[0].Name != "Engineering" || res.Assessment.Assignment.GroupAttributionUnresolved {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("direct", func(t *testing.T) {
		res, err := explain(ctx, groupEvidenceReader(okta.ScopeUser, nil), "bob@example.com", "Slack")
		if err != nil {
			t.Fatal(err)
		}
		a := res.Assessment.Assignment
		if !a.Direct || a.GroupAssigned || a.GroupAttributionUnresolved {
			t.Errorf("assignment = %+v", a)
		}
	})
	t.Run("unassigned", func(t *testing.T) {
		res, err := explain(ctx, groupEvidenceReader("", []okta.Group{{ID: "00gX"}}), "bob@example.com", "Slack")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictBlocked || res.Assessment.Assignment.GroupAssigned {
			t.Errorf("result = %+v", res)
		}
	})
	t.Run("other blockers kept, exit 1", func(t *testing.T) {
		r := groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}})
		r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "SUSPENDED"}
		res, err := explain(ctx, r, "bob@example.com", "Slack")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictBlocked {
			t.Errorf("verdict = %s", res.Verdict)
		}
	})
}

type whyJSON struct {
	Result struct {
		Verdict    string            `json:"verdict"`
		ViaGroups  []json.RawMessage `json:"via_groups"`
		Assessment struct {
			Assignment struct {
				Direct                     bool      `json:"direct"`
				GroupIDs                   *[]string `json:"group_ids"`
				GroupAssigned              bool      `json:"group_assigned"`
				GroupAttributionUnresolved bool      `json:"group_attribution_unresolved"`
			} `json:"assignment"`
			Reasons []struct {
				Code         string `json:"code"`
				Blocking     bool   `json:"blocking"`
				Inconclusive bool   `json:"inconclusive"`
			} `json:"reasons"`
		} `json:"assessment"`
	} `json:"result"`
}

func runWhyJSON(t *testing.T, r *fakeReader) (int, whyJSON, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "-o", "json")
	if stderr != "" {
		t.Errorf("stderr = %q", stderr)
	}
	decodeEnvelope(t, stdout)
	var out whyJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	return code, out, stdout
}

func TestWhyCLIGroupEvidenceJSON(t *testing.T) {
	t.Run("unresolved attribution alone exits 0", func(t *testing.T) {
		r := groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}})
		r.factors["00u2"] = []okta.Factor{{ID: "f1", Status: "ACTIVE"}}
		code, out, raw := runWhyJSON(t, r)
		if code != exitOK || out.Result.Verdict != verdictNoBlocker {
			t.Fatalf("code = %d verdict = %s", code, out.Result.Verdict)
		}
		a := out.Result.Assessment.Assignment
		if a.Direct || !a.GroupAssigned || !a.GroupAttributionUnresolved {
			t.Errorf("assignment = %+v", a)
		}
		if a.GroupIDs == nil || len(*a.GroupIDs) != 0 || !strings.Contains(raw, `"group_ids": []`) || !strings.Contains(raw, `"via_groups": []`) {
			t.Errorf("want empty arrays, not null:\n%s", raw)
		}
		reasons := out.Result.Assessment.Reasons
		if len(reasons) != 1 || reasons[0].Code != why.CodeGroupAttributionUnresolved || reasons[0].Blocking || reasons[0].Inconclusive {
			t.Errorf("reasons = %+v", reasons)
		}
	})
	t.Run("with another blocker exits 1", func(t *testing.T) {
		r := groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}})
		r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "SUSPENDED"}
		code, out, _ := runWhyJSON(t, r)
		if code != exitProblem || out.Result.Verdict != verdictBlocked {
			t.Fatalf("code = %d verdict = %s", code, out.Result.Verdict)
		}
		codes := map[string]bool{}
		for _, rs := range out.Result.Assessment.Reasons {
			codes[rs.Code] = true
		}
		if !codes[why.CodeUserSuspended] || !codes[why.CodeGroupAttributionUnresolved] || codes[why.CodeNotAssigned] {
			t.Errorf("codes = %v", codes)
		}
	})
	t.Run("unassigned exits 1 with NOT_ASSIGNED", func(t *testing.T) {
		code, out, _ := runWhyJSON(t, groupEvidenceReader("", nil))
		if code != exitProblem || out.Result.Assessment.Assignment.GroupAssigned {
			t.Fatalf("code = %d", code)
		}
	})
	t.Run("direct plus matched membership", func(t *testing.T) {
		r := groupEvidenceReader(okta.ScopeUser, []okta.Group{{ID: "00g1"}})
		r.factors["00u2"] = []okta.Factor{{ID: "f1", Status: "ACTIVE"}}
		code, out, _ := runWhyJSON(t, r)
		a := out.Result.Assessment.Assignment
		if code != exitOK || !a.Direct || !a.GroupAssigned || a.GroupAttributionUnresolved || len(out.Result.ViaGroups) != 1 {
			t.Errorf("code = %d assignment = %+v via = %d", code, a, len(out.Result.ViaGroups))
		}
	})
}
