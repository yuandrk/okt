package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

const changesUserID = "00u1abcd2EFGH3ij4k5L"

func changesWorld() *fakeReader {
	return &fakeReader{
		users: map[string]okta.User{
			"alice@example.com": {ID: changesUserID, Login: "alice@example.com", Status: "ACTIVE"},
			changesUserID:       {ID: changesUserID, Login: "alice@example.com", Status: "ACTIVE"},
			"weird":             {ID: "not-an-okta-id", Login: "weird"},
		},
		changes: okta.UserChanges{
			Events: []okta.UserChange{
				{Published: "2026-05-02T10:00:00Z", EventType: "group.user_membership.remove", Change: "GROUP_REMOVED",
					Actor:  okta.ChangeActor{ID: "00uADMIN", Login: "admin@example.com", Type: "User"},
					Object: &okta.ChangeObject{Type: "UserGroup", ID: "00gG1", Name: "Engineering"}},
				{Published: "2026-05-02T09:00:00Z", EventType: "user.mfa.factor.reset_all", Change: "MFA_RESET",
					Actor: okta.ChangeActor{Type: "SystemPrincipal"}},
			},
			Truncated: true,
		},
	}
}

func TestLogsChangesJSON(t *testing.T) {
	withFixedClock(t)
	r := changesWorld()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", "alice@example.com", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	q := r.changesQuery
	if q == nil || q.UserID != changesUserID || q.Limit != 20 || q.Until.Sub(q.Since) != 24*time.Hour ||
		!q.Until.Equal(time.Date(2026, 5, 2, 11, 0, 0, 123_000_000, time.UTC)) {
		t.Fatalf("query = %+v", q)
	}
	if r.logQuery != nil {
		t.Error("session failures must not be queried")
	}
	env := decodeEnvelope(t, stdout)
	if !env.OK || env.Command != "logs changes" {
		t.Fatalf("envelope = %+v", env)
	}
	res, _ := env.Result.(map[string]any)
	if len(res) != 5 || res["user_id"] != changesUserID || res["truncated"] != true || res["since"] != "2026-05-01T11:00:00.123Z" {
		t.Errorf("result = %v", res)
	}
	events, _ := res["events"].([]any)
	first, _ := events[0].(map[string]any)
	actor, _ := first["actor"].(map[string]any)
	obj, _ := first["object"].(map[string]any)
	if len(events) != 2 || len(first) != 5 || first["change"] != "GROUP_REMOVED" || actor["login"] != "admin@example.com" || actor["type"] != "User" || obj["name"] != "Engineering" || obj["id"] != "00gG1" {
		t.Errorf("event = %v", first)
	}
	second, _ := events[1].(map[string]any)
	if _, ok := second["object"]; ok {
		t.Errorf("no object expected: %v", second)
	}
}

func TestLogsChangesEmptyIsListAndFlagsPassThrough(t *testing.T) {
	withFixedClock(t)
	r := changesWorld()
	r.changes = okta.UserChanges{}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", changesUserID, "--since", "90m", "--limit", "7", "-o", "json")
	if code != exitOK || !strings.Contains(compact(stdout), `"events":[]`) || r.changesQuery.Limit != 7 || r.changesQuery.Until.Sub(r.changesQuery.Since) != 90*time.Minute {
		t.Errorf("code=%d q=%+v out=%s", code, r.changesQuery, stdout)
	}
}

func TestLogsChangesUnknownUserIsNotFoundAndQueriesNoLog(t *testing.T) {
	withFixedClock(t)
	r := changesWorld()
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", "nobody@example.com", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound || r.changesQuery != nil {
		t.Errorf("code=%d env=%+v q=%v", code, env, r.changesQuery)
	}
}

func TestLogsChangesRejectsOddResolvedID(t *testing.T) {
	withFixedClock(t)
	r := changesWorld()
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", "weird", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeOktaAPI || r.changesQuery != nil {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestLogsChangesUsageErrorsNeedNoOkta(t *testing.T) {
	withFixedClock(t)
	for _, args := range [][]string{
		{"logs", "changes"},
		{"logs", "changes", "--user", "a", "--since", "169h"},
		{"logs", "changes", "--user", "a", "--since", "8d"},
		{"logs", "changes", "--user", "a", "--limit", "0"},
		{"logs", "changes", "--user", "a", "--limit", "101"},
		{"logs", "changes", "--user", "a", "--bogus"},
		{"logs", "changes", "--user", "a", "extra"},
		{"logs", "changes", "--user", " a"},
	} {
		r := changesWorld()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), append(args, "-o", "json")...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.changesQuery != nil {
			t.Errorf("%v: code=%d env=%+v", args, code, env)
		}
	}
}

func TestLogsChangesErrorsAreStableAndEmpty(t *testing.T) {
	withFixedClock(t)
	for _, tt := range []struct {
		err  error
		want string
	}{
		{okta.ErrUnauthorized, codeUnauthorized},
		{okta.ErrForbidden, codeForbidden},
		{okta.ErrRateLimited, codeRateLimited},
		{okta.ErrAPI, codeOktaAPI},
		{okta.ErrLogPageBudget, codeLogPageLimit},
	} {
		r := changesWorld()
		r.changesErr = fmt.Errorf("list user changes: %w", tt.err)
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", "alice@example.com", "-o", "json")
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.OK || env.Error == nil || env.Error.Code != tt.want || env.Result != nil || strings.Contains(stdout, "GROUP_REMOVED") {
			t.Errorf("%v: code=%d env=%+v", tt.err, code, env)
		}
	}
}

func TestLogsChangesNeedsSSWSNotBrowserSession(t *testing.T) {
	withFixedClock(t)
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "logs", "changes", "--user", "a", "-o", "json")
	env := decodeEnvelope(t, stdout)
	if code != exitError || env.Error == nil || env.Error.Code != codeMissingConfig {
		t.Errorf("code=%d env=%+v", code, env)
	}
}

func TestLogsChangesText(t *testing.T) {
	withFixedClock(t)
	_, stdout, _ := runCLI(t, depsWith(validEnv, changesWorld()), "logs", "changes", "--user", "alice@example.com")
	for _, want := range []string{"SUCCESS only", "GROUP_REMOVED", "by admin@example.com (User)", "UserGroup Engineering", "MFA_RESET", "(SystemPrincipal)", "More matching events exist"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q:\n%s", want, stdout)
		}
	}
	r := changesWorld()
	r.changes = okta.UserChanges{}
	_, stdout, _ = runCLI(t, depsWith(validEnv, r), "logs", "changes", "--user", "alice@example.com")
	if !strings.Contains(stdout, "None recorded") || !strings.Contains(stdout, "allowlisted") {
		t.Errorf("empty text: %s", stdout)
	}
}

func TestDescribeListsLogsChanges(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatal(code)
	}
	for _, want := range []string{`"command": "logs changes"`, `"name": "user"`, `"default": "24h"`, "administrative changes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("describe lacks %s", want)
		}
	}
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	if got := strings.Join(d.AuthModes[1].Commands, ","); !strings.Contains(got, "logs changes") || !strings.Contains(got, "logs failures") {
		t.Errorf("browser_session must serve logs changes and logs failures: %s", got)
	}
}
