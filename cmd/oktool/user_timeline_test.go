package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

func timelineWorld() *fakeReader {
	r := changesWorld()
	r.changes = okta.UserChanges{Events: []okta.UserChange{
		{Published: "2026-05-02T10:00:00Z", EventType: "group.user_membership.remove", Change: "GROUP_REMOVED",
			Actor:  okta.ChangeActor{ID: "00uADMIN", Login: "admin@example.com", Type: "User"},
			Object: &okta.ChangeObject{Type: "UserGroup", ID: "00gG1", Name: "Engineering"}},
		{Published: "2026-05-02T08:00:00Z", EventType: "user.mfa.factor.reset_all", Change: "MFA_RESET", Actor: okta.ChangeActor{Type: "SystemPrincipal"}},
	}}
	r.logs = okta.SessionFailures{Events: []okta.SessionFailureEvent{
		{Published: "2026-05-02T10:00:00Z", EventType: "user.session.start", Outcome: "FAILURE", Reason: "INVALID_CREDENTIALS"},
		{Published: "2026-05-02T09:00:00Z", EventType: "policy.evaluate_sign_on", Outcome: "DENY"},
	}}
	return r
}

func timelineRun(t *testing.T, r *fakeReader, args ...string) (int, string, output.Envelope) {
	t.Helper()
	withFixedClock(t)
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user", "timeline"}, args...)...)
	return code, stdout, decodeEnvelope(t, stdout)
}

func TestUserTimelineMergeOrderTieBreakAndShape(t *testing.T) {
	r := timelineWorld()
	code, _, env := timelineRun(t, r, "alice@example.com", "-o", "json")
	if code != exitOK || !env.OK || env.Command != "user timeline" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	res := env.Result.(map[string]any)
	if len(res) != 8 || res["user_id"] != changesUserID || res["login"] != "alice@example.com" || res["truncated"] != false ||
		res["changes_truncated"] != false || res["failures_truncated"] != false || res["since"] != "2026-05-01T11:00:00.123Z" {
		t.Errorf("result = %v", res)
	}
	es := res["entries"].([]any)
	var got []string
	for _, e := range es {
		m := e.(map[string]any)
		got = append(got, m["time"].(string)+" "+m["source"].(string)+" "+m["kind"].(string))
	}
	want := []string{
		"2026-05-02T10:00:00Z change GROUP_REMOVED", // tie: change before failure
		"2026-05-02T10:00:00Z failure user.session.start FAILURE",
		"2026-05-02T09:00:00Z failure policy.evaluate_sign_on DENY",
		"2026-05-02T08:00:00Z change MFA_RESET",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("order = %v", got)
	}
	first := es[0].(map[string]any)
	if first["actor"].(map[string]any)["login"] != "admin@example.com" || first["object"].(map[string]any)["name"] != "Engineering" || first["reason"] != nil {
		t.Errorf("change entry = %v", first)
	}
	second := es[1].(map[string]any)
	if second["reason"] != "INVALID_CREDENTIALS" || second["actor"] != nil || second["object"] != nil {
		t.Errorf("failure entry = %v", second)
	}
}

func TestUserTimelineSameWindowAndLimitToBothReaders(t *testing.T) {
	r := timelineWorld()
	code, _, _ := timelineRun(t, r, "alice@example.com", "--since", "7d", "--limit", "9", "-o", "json")
	c, f := r.changesQuery, r.logQuery
	if code != exitOK || c == nil || f == nil {
		t.Fatalf("code=%d c=%v f=%v", code, c, f)
	}
	if !c.Since.Equal(f.Since) || !c.Until.Equal(f.Until) || c.Until.Sub(c.Since) != 7*24*time.Hour {
		t.Errorf("windows differ: %+v %+v", c, f)
	}
	if c.UserID != changesUserID || f.Actor != changesUserID || f.ActorLogin != "alice@example.com" || f.Outcome != okta.OutcomeAll || c.Limit != 9 || f.Limit != 9 {
		t.Errorf("queries: %+v %+v", c, f)
	}
}

func TestUserTimelineCutToLimitSetsTruncated(t *testing.T) {
	r := timelineWorld()
	_, _, env := timelineRun(t, r, "alice@example.com", "--limit", "3", "-o", "json")
	res := env.Result.(map[string]any)
	if len(res["entries"].([]any)) != 3 || res["truncated"] != true || res["changes_truncated"] != false || res["failures_truncated"] != false {
		t.Errorf("result = %v", res)
	}
}

func TestUserTimelinePerSourceTruncationPassthrough(t *testing.T) {
	r := timelineWorld()
	r.logs.Truncated = true
	_, _, env := timelineRun(t, r, "alice@example.com", "-o", "json")
	res := env.Result.(map[string]any)
	if res["truncated"] != true || res["changes_truncated"] != false || res["failures_truncated"] != true {
		t.Errorf("result = %v", res)
	}
	r = timelineWorld()
	r.changes.Truncated = true
	_, _, env = timelineRun(t, r, "alice@example.com", "-o", "json")
	res = env.Result.(map[string]any)
	if res["truncated"] != true || res["changes_truncated"] != true || res["failures_truncated"] != false {
		t.Errorf("result = %v", res)
	}
}

func TestUserTimelineSourceErrorsGiveNoPartialOutput(t *testing.T) {
	for name, mod := range map[string]func(*fakeReader){
		"changes":  func(r *fakeReader) { r.changesErr = fmt.Errorf("x: %w", okta.ErrAPI) },
		"failures": func(r *fakeReader) { r.logsErr = fmt.Errorf("x: %w", okta.ErrLogPageBudget) },
	} {
		r := timelineWorld()
		mod(r)
		code, stdout, env := timelineRun(t, r, "alice@example.com", "-o", "json")
		if code != exitError || env.OK || env.Error == nil || env.Result != nil || strings.Contains(stdout, "GROUP_REMOVED") || strings.Contains(stdout, "INVALID_CREDENTIALS") {
			t.Errorf("%s: code=%d env=%+v", name, code, env)
		}
	}
}

func TestUserTimelineUnknownUserIsNotFoundBeforeLogs(t *testing.T) {
	r := timelineWorld()
	code, _, env := timelineRun(t, r, "nobody@example.com", "-o", "json")
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound || r.changesQuery != nil || r.logQuery != nil {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestUserTimelineUsageErrorsNeedNoOkta(t *testing.T) {
	for _, args := range [][]string{
		{}, {"a", "b"}, {"a", "--since", "8d"}, {"a", "--limit", "0"}, {"a", "--limit", "101"}, {"a", "--bogus"}, {" "},
	} {
		r := timelineWorld()
		code, _, env := timelineRun(t, r, append(args, "-o", "json")...)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.changesQuery != nil || r.logQuery != nil {
			t.Errorf("%v: code=%d env=%+v", args, code, env)
		}
	}
}

func TestUserTimelineDefaultLimit(t *testing.T) {
	r := timelineWorld()
	timelineRun(t, r, "alice@example.com", "-o", "json")
	if r.changesQuery.Limit != 50 || r.logQuery.Limit != 50 {
		t.Errorf("limits: %d %d", r.changesQuery.Limit, r.logQuery.Limit)
	}
}

func TestUserTimelineText(t *testing.T) {
	withFixedClock(t)
	r := timelineWorld()
	r.changes.Truncated = true
	code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "timeline", "alice@example.com")
	if code != exitOK {
		t.Fatalf("code=%d out=%q", code, out)
	}
	for _, want := range []string{"Org: ", "Timeline of alice@example.com (" + changesUserID + ")", "newest first",
		"change", "GROUP_REMOVED", "by admin@example.com (User) UserGroup Engineering",
		"failure", "user.session.start FAILURE", "INVALID_CREDENTIALS", "Partial: changes truncated"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	r = timelineWorld()
	r.changes, r.logs = okta.UserChanges{}, okta.SessionFailures{}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "user", "timeline", "alice@example.com")
	if !strings.Contains(out, "None recorded") || !strings.Contains(out, "covers only") {
		t.Errorf("empty text: %s", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "user", "timeline", "alice@example.com", "-o", "json")
	if !strings.Contains(compact(out), `"entries":[]`) {
		t.Errorf("empty json: %s", out)
	}
}

func TestMergeTimelineStableWithinSource(t *testing.T) {
	ch := okta.UserChanges{Events: []okta.UserChange{
		{Published: "2026-05-02T10:00:00Z", Change: "A"}, {Published: "2026-05-02T10:00:00Z", Change: "B"},
	}}
	res := mergeTimeline(ch, okta.SessionFailures{}, 10)
	if res.Entries[0].Kind != "A" || res.Entries[1].Kind != "B" {
		t.Errorf("entries = %+v", res.Entries)
	}
}

func TestMergeTimelineOrdersByParsedTime(t *testing.T) {
	ch := okta.UserChanges{Events: []okta.UserChange{{Published: "2026-05-02T10:00:00Z", Change: "A"}}}
	fl := okta.SessionFailures{Events: []okta.SessionFailureEvent{{Published: "2026-05-02T10:00:00.5Z", EventType: "user.session.start", Outcome: "FAILURE"}}}
	res := mergeTimeline(ch, fl, 10)
	if res.Entries[0].Source != sourceFailure || res.Entries[1].Kind != "A" {
		t.Errorf("entries = %+v", res.Entries)
	}
}
