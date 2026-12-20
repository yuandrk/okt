package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

var unusedNow = time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)

type unusedEnv struct {
	OK     bool            `json:"ok"`
	Result appUnusedResult `json:"result"`
}

func unusedReader() *fakeReader {
	r := appMembersReader()
	// alice (00u1) and bob (00u2) assigned; carol (00u3) signed in recently.
	r.sso = okta.AppSSOScan{
		Complete:       true,
		EffectiveSince: unusedNow.AddDate(0, 0, -30),
		LastSSO:        map[string]time.Time{"00u3": unusedNow.Add(-2 * time.Hour)},
	}
	return r
}

func runUnused(t *testing.T, r *fakeReader, args ...string) (int, string, string) {
	t.Helper()
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	return runCLI(t, depsWith(validEnv, r), append([]string{"app", "unused"}, args...)...)
}

func TestAppUnusedJSONCountsAndResolution(t *testing.T) {
	for _, ref := range []string{"Slack", "slack", slackID} {
		r := unusedReader()
		code, out, _ := runUnused(t, r, ref, "-o", "json")
		var env unusedEnv
		if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || !env.OK {
			t.Fatalf("%s: code=%d err=%v\n%s", ref, code, err, out)
		}
		res := env.Result
		if res.App.ID != slackID || res.Days != 30 || !res.ScanComplete || res.All ||
			res.Since != "2026-04-10T12:00:00.000Z" || res.Until != "2026-05-10T12:00:00.000Z" || res.EffectiveSince != res.Since ||
			res.Counts != (unusedCounts{Assigned: 3, SignedIn: 1, NotSignedIn: 2}) {
			t.Fatalf("%s: %+v", ref, res)
		}
		// Not ACTIVE users stay listed with their status; sorted by login.
		if len(res.Users) != 2 || res.Users[0].Login != "alice@example.com" || res.Users[0].Status != "LOCKED_OUT" || res.Users[0].Scope != okta.ScopeGroup ||
			res.Users[1].Login != "bob@example.com" || res.Users[0].LastSSO != nil {
			t.Fatalf("%s: users %+v", ref, res.Users)
		}
		if !strings.Contains(out, `"last_sso": null`) {
			t.Errorf("last_sso must be null: %s", out)
		}
		q := r.ssoQuery
		if q == nil || q.AppID != slackID || !q.Since.Equal(unusedNow.AddDate(0, 0, -30)) || !q.Until.Equal(unusedNow) || len(q.Users) != 3 {
			t.Fatalf("scan query: %+v", q)
		}
	}
}

func TestAppUnusedAllAndDays(t *testing.T) {
	r := unusedReader()
	code, out, _ := runUnused(t, r, "Slack", "--all", "--days", "7", "-o", "json")
	var env unusedEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if len(env.Result.Users) != 3 || !env.Result.All || env.Result.Days != 7 || !r.ssoQuery.Since.Equal(unusedNow.AddDate(0, 0, -7)) {
		t.Fatalf("%+v", env.Result)
	}
	var carol *unusedUser
	for i := range env.Result.Users {
		if env.Result.Users[i].ID == "00u3" {
			carol = &env.Result.Users[i]
		}
	}
	if carol == nil || carol.LastSSO == nil || *carol.LastSSO != "2026-05-10T10:00:00.000Z" {
		t.Fatalf("carol: %+v", carol)
	}
}

func TestAppUnusedDaysValidation(t *testing.T) {
	for _, d := range []string{"0", "-1", "91", "abc"} {
		r := unusedReader()
		code, out, _ := runUnused(t, r, "Slack", "--days", d, "-o", "json")
		if code != exitError || errCode(t, out) != codeUsage || r.ssoQuery != nil || len(r.appMemMax) != 0 {
			t.Errorf("--days %s: code=%d %s", d, code, out)
		}
	}
	code, out, _ := runUnused(t, unusedReader(), "Slack", "--days", "91", "-o", "json")
	if !strings.Contains(out, "90 days") || code != exitError {
		t.Errorf("retention not mentioned: %s", out)
	}
	for _, args := range [][]string{{}, {" "}, {"a", "b"}} {
		if code, out, _ := runUnused(t, unusedReader(), append(args, "-o", "json")...); code != exitError || errCode(t, out) != codeUsage {
			t.Errorf("%q: %d %s", args, code, out)
		}
	}
}

func TestAppUnusedResolutionErrors(t *testing.T) {
	r := unusedReader()
	r.apps = append(r.apps, okta.App{ID: "0oa1slack00000000002", Label: "Slack", Status: "ACTIVE"})
	if code, out, _ := runUnused(t, r, "Slack", "-o", "json"); code != exitError || errCode(t, out) != codeAmbiguous || r.ssoQuery != nil {
		t.Errorf("ambiguous: %d %s", code, out)
	}
	if code, out, _ := runUnused(t, unusedReader(), "Nope", "-o", "json"); code != exitError || errCode(t, out) != codeNotFound {
		t.Errorf("not found: %d %s", code, out)
	}
}

func TestAppUnusedIncompleteScan(t *testing.T) {
	r := unusedReader()
	r.sso.Complete, r.sso.EffectiveSince = false, unusedNow.Add(-72*time.Hour)
	code, out, _ := runUnused(t, r, "Slack", "-o", "json")
	var env unusedEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || env.Result.ScanComplete || env.Result.EffectiveSince != "2026-05-07T12:00:00.000Z" {
		t.Fatalf("%d %v %+v", code, err, env.Result)
	}
	_, text, _ := runUnused(t, r, "Slack")
	if !strings.Contains(text, "App: Slack ("+slackID+") · last 30 days · times UTC\nScan limit reached: only SSO since May 7 12:00 is known; narrow --days.\nAssigned: 3") ||
		strings.Contains(text, ".000Z") {
		t.Errorf("text: %s", text)
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "@example.com") && (strings.Contains(line, "never") || strings.Contains(line, "none in") || !strings.Contains(line, "none since May 7 12:00")) {
			t.Errorf("row overclaims: %q", line)
		}
	}
}

func TestAppUnusedRecentlyAssigned(t *testing.T) {
	r := unusedReader()
	r.appUsers[slackID][0].AssignedAt = unusedNow.Add(-24 * time.Hour) // carol, signed in anyway
	r.appUsers[slackID][1].AssignedAt = unusedNow.Add(-24 * time.Hour) // alice: new, cannot be judged
	r.appUsers[slackID][2].AssignedAt = unusedNow.AddDate(0, 0, -200)  // bob: long ago
	code, out, _ := runUnused(t, r, "Slack", "-o", "json")
	var env unusedEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK {
		t.Fatal(err, out)
	}
	u := env.Result.Users
	if len(u) != 2 || !u[0].RecentlyAssigned || u[1].RecentlyAssigned || env.Result.Counts.RecentlyAssigned != 1 {
		t.Fatalf("%+v", env.Result)
	}
	if _, text, _ := runUnused(t, r, "Slack"); !strings.Contains(text, "none (assigned recently)") {
		t.Errorf("text: %s", text)
	}
}

func TestAppUnusedText(t *testing.T) {
	code, out, _ := runUnused(t, unusedReader(), "Slack")
	if code != exitOK {
		t.Fatal(code, out)
	}
	for _, want := range []string{
		"App: Slack (" + slackID + ") · last 30 days · times UTC\nAssigned: 3  Signed in: 1  Not signed in: 2\n",
		"LOGIN", "STATUS", "SCOPE", "LAST SSO", "alice@example.com", "LOCKED_OUT", "none in 30d",
		"user.authentication.sso", "not using the app", "group membership",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "never") || strings.Contains(out, "carol@example.com") || strings.Contains(out, "scan incomplete") {
		t.Errorf("unexpected content:\n%s", out)
	}
	_, all, _ := runUnused(t, unusedReader(), "Slack", "--all")
	if !strings.Contains(all, "carol@example.com") || !strings.Contains(all, "May 10 10:00") || strings.Contains(all, ".000Z") {
		t.Errorf("--all:\n%s", all)
	}
}

func TestAppUnusedTextYearBoundaryAndSingularDay(t *testing.T) {
	logsNow = func() time.Time { return time.Date(2026, 1, 5, 12, 0, 30, 0, time.UTC) }
	t.Cleanup(func() { logsNow = time.Now })
	r := unusedReader()
	r.sso.EffectiveSince = time.Date(2025, 12, 20, 0, 0, 0, 0, time.UTC)
	r.sso.LastSSO = map[string]time.Time{"00u3": time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC)}
	_, out, _ := runCLI(t, depsWith(validEnv, r), "app", "unused", "Slack", "--all", "--days", "30")
	if !strings.Contains(out, "Dec 31 2025 23:59") {
		t.Errorf("year missing across year boundary:\n%s", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "app", "unused", "Slack", "--days", "1")
	if !strings.Contains(out, "last 1 day · times UTC") || !strings.Contains(out, "none in 1d") {
		t.Errorf("singular day:\n%s", out)
	}
}

func TestAppUnusedNobodyAssignedOrEveryoneSignedIn(t *testing.T) {
	r := unusedReader()
	code, out, _ := runUnused(t, r, emptyAppID, "-o", "json")
	var env unusedEnv
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || r.ssoQuery != nil ||
		env.Result.Counts != (unusedCounts{}) || env.Result.Users == nil || !env.Result.ScanComplete || strings.Contains(out, `"users":null`) {
		t.Fatalf("%d %v %s", code, err, out)
	}
	r = unusedReader()
	r.sso.LastSSO = map[string]time.Time{"00u1": unusedNow, "00u2": unusedNow, "00u3": unusedNow}
	if _, text, _ := runUnused(t, r, "Slack"); !strings.Contains(text, "Nobody to list.") || !strings.Contains(text, "Not signed in: 0") {
		t.Errorf("text: %s", text)
	}
}

func TestAppUnusedAssignmentLimit(t *testing.T) {
	r := unusedReader()
	var many []okta.AppUser
	for i := 0; i <= maxUnusedAssigned; i++ {
		many = append(many, okta.AppUser{ID: fmt.Sprintf("00u%05d", i), Login: fmt.Sprintf("u%d@example.com", i), Status: "ACTIVE", Scope: okta.ScopeUser})
	}
	r.appUsers[slackID] = many
	code, out, _ := runUnused(t, r, "Slack", "-o", "json")
	if code != exitError || errCode(t, out) != codeAppTooLarge || r.ssoQuery != nil {
		t.Fatalf("%d %s", code, out)
	}
	// Exactly the cap is fine and is read in 1000-user pages.
	r = unusedReader()
	r.appUsers[slackID] = many[:maxUnusedAssigned]
	r.appMemMax = nil
	if code, out, _ := runUnused(t, r, "Slack", "-o", "json"); code != exitOK || len(r.appMemMax) != 2 || r.appMemMax[0] != 1000 {
		t.Fatalf("%d %v %.200s", code, r.appMemMax, out)
	}
}

func TestAppUnusedCSVIncompleteWording(t *testing.T) {
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	r := unusedReader()
	r.sso.Complete, r.sso.EffectiveSince = false, unusedNow.Add(-72*time.Hour)
	_, out, _ := runCLI(t, depsWith(validEnv, r), "app", "unused", "Slack", "-o", "csv")
	if !strings.Contains(out, "none since 2026-05-07T12:00:00.000Z") || strings.Contains(out, "none in") {
		t.Errorf("csv: %s", out)
	}
}

type loopReader struct {
	*fakeReader
	calls   int
	cursors func(i int) string
}

func (l *loopReader) ListAppUsers(_ context.Context, _, _ string, _ int) (okta.AppUsers, error) {
	l.calls++
	return okta.AppUsers{NextAfter: l.cursors(l.calls)}, nil
}

func TestAppUnusedAssignmentPagingIsBounded(t *testing.T) {
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	for name, cursors := range map[string]func(int) string{
		"endless empty pages": func(i int) string { return fmt.Sprintf("c%d", i) },
		"cursor cycle":        func(i int) string { return []string{"", "c1", "c2", "c1"}[min(i, 3)] },
	} {
		l := &loopReader{fakeReader: unusedReader(), cursors: cursors}
		code, out, _ := runCLI(t, depsWith(validEnv, l), "app", "unused", "Slack", "-o", "json")
		if code != exitError || errCode(t, out) != codeOktaAPI || l.calls > 4 || l.ssoQuery != nil {
			t.Errorf("%s: code=%d calls=%d %s", name, code, l.calls, out)
		}
	}
}

func TestAppUnusedErrorsFailClosed(t *testing.T) {
	r := unusedReader()
	r.ssoErr = fmt.Errorf("scan app sso: %w", okta.ErrLogPageBudget)
	if code, out, _ := runUnused(t, r, "Slack", "-o", "json"); code != exitError || errCode(t, out) != codeLogPageLimit {
		t.Errorf("scan error: %d %s", code, out)
	}
	r = unusedReader()
	r.appMemErr = okta.ErrAPI
	if code, out, _ := runUnused(t, r, "Slack", "-o", "json"); code != exitError || errCode(t, out) != codeOktaAPI || r.ssoQuery != nil {
		t.Errorf("assignment error: %d %s", code, out)
	}
}

func TestAppUnusedCSV(t *testing.T) {
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	r := unusedReader()
	r.appUsers[slackID][1].Login = "=cmd@example.com"
	code, out, errOut := runCLI(t, depsWith(validEnv, r), "app", "unused", "Slack", "-o", "csv")
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil || code != exitOK || len(rows) != 3 {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if strings.Join(rows[0], ",") != "app_id,user_id,login,status,scope,last_sso,recently_assigned" || rows[1][2] != "'=cmd@example.com" || rows[1][5] != "none in 30d" {
		t.Errorf("rows: %v", rows)
	}
	var meta map[string]any
	if err := json.Unmarshal([]byte(errOut), &meta); err != nil || meta["scan_complete"] != true || meta["not_signed_in"] != float64(2) || meta["app_id"] != slackID {
		t.Errorf("meta: %v %v", meta, err)
	}
}

func TestAppUnusedStyledOutputSanitized(t *testing.T) {
	const evil = "a\x1b[31mb\tc"
	mk := func() *fakeReader {
		r := unusedReader()
		r.appUsers[slackID] = []okta.AppUser{{ID: "00u9", Login: evil, Status: evil, Scope: evil}}
		r.apps[0].Label = evil
		r.apps[0].ID = slackID
		return r
	}
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	_, plain, _ := runCLI(t, depsWith(validEnv, mk()), "app", "unused", slackID)
	_, styled, _ := runCLI(t, styledDeps(mk(), nil), "app", "unused", slackID)
	if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\t") {
		t.Errorf("raw control in plain output: %q", plain)
	}
	if got := stripSGR(styled); got != plain || strings.Contains(got, "\x1b") {
		t.Errorf("styled minus SGR != plain\n%q\n%q", got, plain)
	}
}

func TestAppUnusedDescribe(t *testing.T) {
	d := buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
	for _, c := range d.Commands {
		if c.Command == "app unused" {
			if !c.ReadOnly || c.WritesLocalState || strings.Join(c.RequiredScopes, ",") != "okta.apps.read,okta.logs.read" {
				t.Errorf("describe: %+v", c)
			}
			defaults := map[string]string{"days": "30", "all": "false"}
			for _, f := range c.Flags {
				if want, ok := defaults[f.Name]; ok {
					if f.Default != want {
						t.Errorf("%s default %q, want %q", f.Name, f.Default, want)
					}
					delete(defaults, f.Name)
				}
			}
			if len(defaults) > 0 {
				t.Errorf("missing flags: %v", defaults)
			}
			return
		}
	}
	t.Error("app unused missing from describe")
}
