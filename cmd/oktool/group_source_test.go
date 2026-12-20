package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

const srcRuleID = "0pr1abcd2EFGH3ij4k5L"

func (f *fakeReader) ListGroupMembershipEvents(_ context.Context, q okta.GroupMembershipQuery) (okta.GroupMembershipEvents, error) {
	f.srcQuery = &q
	return f.srcEvents, f.srcErr
}

func (f *fakeReader) GetGroupRule(_ context.Context, id, _ string) (okta.GroupRule, error) {
	f.srcRuleGet = append(f.srcRuleGet, id)
	if f.srcRuleErr != nil {
		return okta.GroupRule{}, f.srcRuleErr
	}
	if r, ok := f.srcRules[id]; ok {
		return r, nil
	}
	return okta.GroupRule{}, fmt.Errorf("get group rule: %w", okta.ErrNotFound)
}

type srcEnv struct {
	OK     bool              `json:"ok"`
	Result groupSourceResult `json:"result"`
	Error  *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// srcWorld: alice is a member of Admins; the newest event is an add by a rule.
func srcWorld() *fakeReader {
	r := groupReader()
	r.users = map[string]okta.User{
		"alice@example.com": {ID: changesUserID, Login: "alice@example.com", Status: "ACTIVE"},
		changesUserID:       {ID: changesUserID, Login: "alice@example.com", Status: "ACTIVE"},
	}
	r.groups = map[string][]okta.Group{changesUserID: {{ID: "00g1other0000000009", Name: "Other"}, {ID: adminsID, Name: "Admins"}}}
	r.srcEvents = okta.GroupMembershipEvents{
		Latest:    &okta.GroupMembershipEvent{Published: "2026-04-01T10:00:00.5Z", EventType: okta.EventGroupMembershipAdd, Actor: okta.ChangeActor{ID: "pcr1", Login: "unknown", Type: "SystemPrincipal"}, RuleID: srcRuleID},
		Scanned:   3,
		Exhausted: true,
	}
	r.srcRules = map[string]okta.GroupRule{srcRuleID: {ID: srcRuleID, Name: "Eng rule", Status: "ACTIVE", Expression: `user.department == "Eng"`, TargetsGroup: true}}
	return r
}

func runSource(t *testing.T, r okta.Reader, args ...string) (int, srcEnv, string) {
	t.Helper()
	withFixedClock(t)
	code, out, errOut := runCLI(t, depsWith(validEnv, r), append([]string{"group", "source"}, append(args, "-o", "json")...)...)
	var env srcEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s\n%s", err, out, errOut)
	}
	return code, env, out
}

func TestGroupSourceRuleWithExpression(t *testing.T) {
	r := srcWorld()
	code, env, out := runSource(t, r, "alice@example.com", "Admins")
	if code != exitOK || !env.OK {
		t.Fatalf("code=%d %s", code, out)
	}
	res := env.Result
	if res.Source != "unknown" || res.Reason != reasonRuleUnverified || res.Membership.State != memberYes {
		t.Fatalf("res = %+v", res)
	}
	if res.Rule == nil || res.Rule.ID != srcRuleID || res.Rule.Lookup != "found" || res.Rule.Current == nil ||
		res.Rule.Current.Expression != `user.department == "Eng"` || res.Rule.Current.Name != "Eng rule" || !res.Rule.Current.TargetsGroup {
		t.Errorf("rule = %+v", res.Rule)
	}
	if res.LastEvent == nil || res.LastEvent.Change != "GROUP_ADDED" || res.LastEvent.Actor.Type != "SystemPrincipal" || res.LastEvent.Published != "2026-04-01T10:00:00.5Z" {
		t.Errorf("event = %+v", res.LastEvent)
	}
	q := r.srcQuery
	if q == nil || q.UserID != changesUserID || q.GroupID != adminsID || q.Until.Sub(q.Since) != 90*24*time.Hour {
		t.Errorf("query = %+v", q)
	}
	if len(r.srcRuleGet) != 1 || r.srcRuleGet[0] != srcRuleID {
		t.Errorf("rule lookups = %v", r.srcRuleGet)
	}
	if res.Window.Since == "" || res.Window.EventsScanned != 3 || !res.Window.Exhausted || len(res.Caveats) == 0 {
		t.Errorf("window/caveats = %+v %v", res.Window, res.Caveats)
	}
	if !strings.HasPrefix(res.Caveats[0], "Evidence only: Okta documents no proof") || strings.Contains(strings.ToLower(res.Caveats[0]), "manual origin") {
		t.Errorf("first caveat = %q", res.Caveats[0])
	}
	if !strings.Contains(strings.Join(res.Caveats, " "), "current definition") {
		t.Errorf("caveats = %v", res.Caveats)
	}
}

func TestGroupSourceByIDsAndSince(t *testing.T) {
	r := srcWorld()
	code, env, out := runSource(t, r, changesUserID, adminsID, "--since", "30d")
	if code != exitOK || env.Result.Group.ID != adminsID {
		t.Fatalf("%d %s", code, out)
	}
	if got := r.srcQuery.Until.Sub(r.srcQuery.Since); got != 30*24*time.Hour {
		t.Errorf("window = %s", got)
	}
}

func TestGroupSourceUserActorStaysUnknown(t *testing.T) {
	for _, actor := range []okta.ChangeActor{
		{ID: "00uADMIN", Login: "admin@example.com", Type: "User"},
		{ID: "pcr1", Login: "unknown", Type: "SystemPrincipal"},
		{},
	} {
		r := srcWorld()
		r.srcEvents.Latest.RuleID = ""
		r.srcEvents.Latest.Actor = actor
		code, env, out := runSource(t, r, "alice@example.com", "Admins")
		res := env.Result
		if code != exitOK || res.Source != "unknown" || res.Reason != reasonNoRule || res.Rule != nil {
			t.Fatalf("%+v: %s", actor, out)
		}
		if res.LastEvent == nil || res.LastEvent.Actor != actor {
			t.Errorf("actor evidence = %+v", res.LastEvent)
		}
		if strings.Contains(out, `"manual"`) || len(r.srcRuleGet) != 0 {
			t.Errorf("manual claimed or rule looked up: %s", out)
		}
		if actor.Type == "User" && !strings.Contains(strings.Join(res.Caveats, " "), "not proof of a manual action") {
			t.Errorf("caveats = %v", res.Caveats)
		}
	}
}

func TestGroupSourceUnknownCases(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *fakeReader)
		reason string
		rule   bool
	}{
		{"removal while member", func(r *fakeReader) { r.srcEvents.Latest.EventType = okta.EventGroupMembershipRemove }, reasonRemoval, false},
		{"not a member", func(r *fakeReader) { r.groups[changesUserID] = nil }, reasonNotMember, false},
		{"ambiguous", func(r *fakeReader) { r.srcEvents.Latest.Ambiguous = true; r.srcEvents.Latest.RuleID = "" }, reasonAmbiguous, false},
		{"no event, exhausted", func(r *fakeReader) { r.srcEvents = okta.GroupMembershipEvents{Exhausted: true, Scanned: 4} }, reasonNoEvent, false},
		{"no event, bounded scan", func(r *fakeReader) { r.srcEvents = okta.GroupMembershipEvents{Scanned: 1000} }, reasonScanBounded, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := srcWorld()
			c.mutate(r)
			code, env, out := runSource(t, r, "alice@example.com", "Admins")
			if code != exitOK || env.Result.Source != "unknown" || env.Result.Reason != c.reason || env.Result.Rule != nil {
				t.Fatalf("%s", out)
			}
			if len(r.srcRuleGet) != 0 {
				t.Errorf("rule looked up: %v", r.srcRuleGet)
			}
			if c.reason == reasonAmbiguous && env.Result.LastEvent != nil {
				t.Error("ambiguous event must not be reported")
			}
			if c.reason == reasonRemoval && strings.Contains(strings.Join(env.Result.Caveats, " "), "no recorded add") {
				t.Error("removal caveat overclaims no add in window")
			}
			if c.reason == reasonRemoval && (env.Result.LastEvent == nil || env.Result.LastEvent.Change != "GROUP_REMOVED") {
				t.Errorf("event = %+v", env.Result.LastEvent)
			}
		})
	}
}

func manyGroups(n int, extra ...okta.Group) []okta.Group {
	gs := make([]okta.Group, 0, n+len(extra))
	for i := 0; i < n; i++ {
		gs = append(gs, okta.Group{ID: fmt.Sprintf("00gfill%014d", i), Name: fmt.Sprintf("G%d", i)})
	}
	return append(gs, extra...)
}

func TestGroupSourceMembershipIsNeverAssumedAbsentOnPartialReads(t *testing.T) {
	// 5 pages of 200 read, a sixth exists: unconfirmed, not "not_member".
	r := srcWorld()
	r.groups[changesUserID] = manyGroups(1001)
	_, env, out := runSource(t, r, "alice@example.com", "Admins")
	if env.Result.Membership.State != memberUnconfirmed || env.Result.Membership.PagesRead != 5 || env.Result.Source != "unknown" || env.Result.Reason != reasonUnconfirmed {
		t.Fatalf("%s", out)
	}
	// The group on page 3 is found.
	r = srcWorld()
	r.groups[changesUserID] = manyGroups(450, okta.Group{ID: adminsID, Name: "Admins"})
	_, env, out = runSource(t, r, "alice@example.com", "Admins")
	if env.Result.Membership.State != memberYes || env.Result.Membership.PagesRead != 3 || env.Result.Reason != reasonRuleUnverified {
		t.Fatalf("%s", out)
	}
	// Only a group with the same name (different ID) is not membership.
	r = srcWorld()
	r.groups[changesUserID] = []okta.Group{{ID: "00g1lookalike000009", Name: "Admins"}}
	_, env, _ = runSource(t, r, "alice@example.com", "Admins")
	if env.Result.Membership.State != memberNo {
		t.Errorf("state = %s", env.Result.Membership.State)
	}
}

func TestGroupSourceRuleLookupStates(t *testing.T) {
	t.Run("rule deleted", func(t *testing.T) {
		r := srcWorld()
		r.srcRules = nil
		code, env, out := runSource(t, r, "alice@example.com", "Admins")
		if code != exitOK || env.Result.Reason != reasonRuleUnverified || env.Result.Rule.Lookup != "not_found" || env.Result.Rule.Current != nil || env.Result.Rule.ID != srcRuleID {
			t.Fatalf("%s", out)
		}
		if !strings.Contains(strings.Join(env.Result.Caveats, " "), "not found now") {
			t.Errorf("caveats = %v", env.Result.Caveats)
		}
	})
	t.Run("rule edited away from the group", func(t *testing.T) {
		r := srcWorld()
		cur := r.srcRules[srcRuleID]
		cur.TargetsGroup, cur.Status = false, "INACTIVE"
		r.srcRules[srcRuleID] = cur
		_, env, out := runSource(t, r, "alice@example.com", "Admins")
		c := strings.Join(env.Result.Caveats, " ")
		if env.Result.Reason != reasonRuleUnverified || env.Result.Rule.Current.TargetsGroup || !strings.Contains(c, "does not assign users to this group now") || strings.Contains(c, "changed") || strings.Contains(c, "no longer") || !strings.Contains(c, "not ACTIVE") {
			t.Fatalf("%s", out)
		}
	})
	t.Run("lookup fails: no partial result", func(t *testing.T) {
		r := srcWorld()
		r.srcRuleErr = okta.NewAPIError("get group rule", 500)
		code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "source", "alice@example.com", "Admins", "-o", "json")
		env := decodeEnvelope(t, out)
		if code != exitError || env.OK || env.Result != nil {
			t.Fatalf("%d %s", code, out)
		}
	})
	t.Run("lookup returns another rule", func(t *testing.T) {
		r := srcWorld()
		r.srcRules[srcRuleID] = okta.GroupRule{ID: "0pr1other000000001", Name: "x"}
		code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "source", "alice@example.com", "Admins", "-o", "json")
		if code != exitError || decodeEnvelope(t, out).Result != nil {
			t.Fatalf("%d %s", code, out)
		}
	})
}

func TestGroupSourceErrorsAreFailClosed(t *testing.T) {
	for name, mut := range map[string]func(r *fakeReader){
		"events": func(r *fakeReader) { r.srcErr = okta.NewAPIError("list group membership events", 503) },
		"groups": func(r *fakeReader) { r.err = okta.NewAPIError("list user groups", 500) },
	} {
		t.Run(name, func(t *testing.T) {
			r := srcWorld()
			mut(r)
			code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "source", changesUserID, adminsID, "-o", "json")
			env := decodeEnvelope(t, out)
			if code != exitError || env.OK || env.Result != nil || env.Error == nil {
				t.Fatalf("%d %s", code, out)
			}
		})
	}
	r := srcWorld()
	r.srcErr = errors.New("boom")
	if code, _, _ := runCLI(t, depsWith(validEnv, r), "group", "source", changesUserID, adminsID, "-o", "json"); code != exitError {
		t.Errorf("code = %d", code)
	}
}

func TestGroupSourceResolutionAndUsage(t *testing.T) {
	r := srcWorld()
	for name, args := range map[string][]string{
		"unknown user":    {"nobody@example.com", "Admins"},
		"unknown group":   {"alice@example.com", "Nope"},
		"ambiguous group": {"alice@example.com", "Ops"},
		"bad user id":     {"00u1", "Admins"}, // resolves in fake, but is not an Okta user ID
	} {
		t.Run(name, func(t *testing.T) {
			rr := srcWorld()
			rr.users["00u1"] = okta.User{ID: "00u1", Login: "x"}
			code, out, _ := runCLI(t, depsWith(validEnv, rr), append([]string{"group", "source"}, append(args, "-o", "json")...)...)
			env := decodeEnvelope(t, out)
			if code != exitError || env.Error == nil || env.Result != nil {
				t.Fatalf("%d %s", code, out)
			}
			if rr.srcQuery != nil {
				t.Error("events read despite failed resolution")
			}
		})
	}
	for name, args := range map[string][]string{
		"since too long": {"alice@example.com", "Admins", "--since", "91d"},
		"since zero":     {"alice@example.com", "Admins", "--since", "0d"},
		"since junk":     {"alice@example.com", "Admins", "--since", "soon"},
		"blank group":    {"alice@example.com", " "},
		"one arg":        {"alice@example.com"},
		"bad flag":       {"alice@example.com", "Admins", "--limit", "5"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"group", "source"}, append(args, "-o", "json")...)...)
			env := decodeEnvelope(t, out)
			if code != exitError || env.Error == nil || env.Error.Code != "USAGE" {
				t.Fatalf("%d %s", code, out)
			}
		})
	}
	if r.srcQuery != nil {
		t.Error("events read on a usage error")
	}
}

func TestGroupSourceTextIsSanitizedAndCompact(t *testing.T) {
	withFixedClock(t)
	r := srcWorld()
	r.users[changesUserID] = okta.User{ID: changesUserID, Login: "al\x1b[31mice@example.com", Status: "ACTIVE"}
	r.users["alice@example.com"] = r.users[changesUserID]
	r.srcEvents.Latest.Actor = okta.ChangeActor{ID: "pcr1", Login: "ad\x07min", Type: "User"}
	r.srcRules[srcRuleID] = okta.GroupRule{ID: srcRuleID, Name: "n\x1b]0;x\x07", Status: "ACTIVE", Expression: "a\nb\u202e", TargetsGroup: true}
	code, out, _ := runCLI(t, depsWith(validEnv, r), "group", "source", "alice@example.com", "Admins", "-o", "text")
	if code != exitOK {
		t.Fatalf("%d %s", code, out)
	}
	for _, bad := range []string{"\x1b", "\x07", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q in %q", bad, out)
		}
	}
	for _, want := range []string{"Source: unknown (rule_target_unverified)", "current expression:", "Last event:", "Caveat:", "Window:", "Membership now: member"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestGroupSourceJSONHasOnlyContractFields(t *testing.T) {
	r := srcWorld()
	_, _, out := runSource(t, r, "alice@example.com", "Admins")
	var env struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatal(err)
	}
	for k := range env.Result {
		switch k {
		case "user", "group", "membership", "source", "reason", "rule", "last_event", "window", "caveats":
		default:
			t.Errorf("unexpected result field %q", k)
		}
	}
	for _, leak := range []string{"debug", "uuid", "client", "ipAddress", "00g1other0000000009"} {
		if strings.Contains(out, leak) {
			t.Errorf("output leaks %q", leak)
		}
	}
}

func TestGroupSourceDescribeAndScopes(t *testing.T) {
	var spec *commandSpec
	d := testDescribe()
	for i := range d.Commands {
		if d.Commands[i].Command == "group source" {
			spec = &d.Commands[i]
		}
	}
	if spec == nil || !spec.ReadOnly || strings.Join(spec.RequiredScopes, ",") != strings.Join([]string{scopeUsers, scopeGroups, scopeLogs}, ",") {
		t.Fatalf("spec = %+v", spec)
	}
	if !strings.HasPrefix(spec.Usage, "okt group source <user> <group>") && !strings.Contains(spec.Usage, "source <user> <group>") {
		t.Errorf("usage = %q", spec.Usage)
	}
	var since bool
	for _, f := range spec.Flags {
		since = since || (f.Name == "since" && f.Default == "90d")
	}
	if !since {
		t.Errorf("flags = %+v", spec.Flags)
	}
}

func TestGroupSourceNeverReportsRuleOrManualSource(t *testing.T) {
	for _, mut := range []func(r *fakeReader){
		func(r *fakeReader) {},
		func(r *fakeReader) { r.srcEvents.Latest.RuleID = ""; r.srcEvents.Latest.Actor.Type = "User" },
	} {
		r := srcWorld()
		mut(r)
		_, env, out := runSource(t, r, "alice@example.com", "Admins")
		if env.Result.Source != "unknown" || strings.Contains(out, `"source":"rule"`) || strings.Contains(out, `"source":"manual"`) {
			t.Fatalf("%s", out)
		}
	}
}

func TestGroupSourceExhaustedIsReportedAsReceived(t *testing.T) {
	r := srcWorld()
	r.srcEvents.Exhausted = false // early return after passing the newest event
	_, env, _ := runSource(t, r, "alice@example.com", "Admins")
	if env.Result.Window.Exhausted || env.Result.Reason != reasonRuleUnverified {
		t.Errorf("window = %+v reason = %s", env.Result.Window, env.Result.Reason)
	}
}
