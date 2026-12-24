package main

import (
	"encoding/csv"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/yuandrk/okt/internal/okta"
)

// Tenant-output safety matrix. One hostile synthetic string (marker,
// ESC sequence, NUL, CR/LF with a forged line, bidi override, line separator
// and a very long tail) is appended to every tenant-controlled string a fake
// org returns. The matrix then runs every command in the describe inventory in
// text, and every command with CSV support in CSV, and asserts that the
// tainted fields really reach the output (not vacuous) and are rendered
// escaped. JSON carries the original string by design (JSON string escaping
// only) and is out of scope here; see docs/automation.md.
//
// Everything is in-process: fake readers, no network, no credentials, no
// real tenant.

const (
	taintMarker = "TAINTMARK"
	taintTail   = 3000 // length of the very long tail
)

var taintHostile = taintMarker + "\x1b[31m\x1b]0;pwn\a\x00\r\nINJECTED: forged line\u202e\u2028\u200b" + strings.Repeat("L", taintTail)

// taintSkip lists fields that are not free tenant text and that commands
// branch on or parse (identifiers, enums, outcomes, timestamps, URLs). They
// stay untouched so the commands keep working.
func taintSkip(name string) bool {
	if strings.HasSuffix(name, "ID") || strings.HasSuffix(name, "Id") {
		return true
	}
	switch name {
	case "Status", "Scope", "Cursor", "NextAfter", "After", "Expiry", "EventType",
		"Published", "Created", "StatusChanged", "LastLogin", "FirstSeen", "LastSeen", "AssignedAt", "Href", "UUID":
		return true
	}
	return false
}

// taint appends taintHostile to every free-text string in v (recursively).
func taint(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(v.String() + taintHostile)
	case reflect.Ptr:
		if !v.IsNil() {
			taint(v.Elem())
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if taintSkip(v.Type().Field(i).Name) {
				continue
			}
			if f := v.Field(i); f.CanSet() { // unexported fields are skipped
				taint(f)
			}
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			taint(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			taint(e)
			v.SetMapIndex(k, e)
		}
	}
}

// tenantWorld merges the fixtures of every tenant-data command into one fake
// org, then taints it. Map keys, IDs and enums stay clean so lookups work.
func tenantWorld() *fakeReader { return buildTenantWorld(true) }

func buildTenantWorld(tainted bool) *fakeReader {
	r := scopeFake()
	r.users["me"] = r.users["alice@example.com"]
	r.usersPages = usersWorld().usersPages
	r.usersPages["ACTIVE/"] = okta.UsersStatusPage{NextAfter: "s2", Users: []okta.StatusUser{{ID: "00u9", Login: "stale@example.com", Status: "ACTIVE", LastLogin: "2001-01-01T00:00:00Z"}}}
	r.searchPages = searchWorld().searchPages
	r.appsPages = appsWorld().appsPages
	r.groupStats = map[string]okta.GroupStatsPage{"": {Groups: []okta.GroupStats{gs("00gEmptyaaaaaaaaaaaa", "Empty", i32(0))}, NextAfter: "p2"}}
	r.groupApps = map[string]okta.AppsPage{adminsID + "|": {Apps: []okta.App{{ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "SAML_2_0"}}, NextAfter: "p2"}}
	r.userApps = map[string]okta.UserAppsPage{"00u1|": {Apps: []okta.UserApp{
		{App: okta.App{ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "SAML_2_0"}, Scope: okta.ScopeGroup, AssignmentStatus: "ACTIVE"},
		{App: okta.App{ID: enduserID, Label: "Dash", Name: "dash", Status: "ACTIVE"}, Scope: okta.ScopeUser, AssignmentStatus: "ACTIVE"},
	}}}
	r.appCfg = appGetReader().appCfg
	r.sso = unusedReader().sso
	r.event = eventWorld().event
	r.spray = sprayWorld().spray
	fd := fdReader()
	r.users[changesUserID] = fd.users[changesUserID]
	r.factorDet, r.devices = fd.factorDet, fd.devices
	s := srcWorld()
	r.srcEvents, r.srcRules = s.srcEvents, s.srcRules
	r.logs = okta.SessionFailures{Events: []okta.SessionFailureEvent{
		{Published: "2026-05-02T10:00:00Z", EventType: "user.session.start", Outcome: "FAILURE", Reason: "INVALID_CREDENTIALS"},
	}}
	r.deviceEvents = deviceAccessWorld().deviceEvents
	if tainted {
		// Explicit tenant-data fields only; call counters, errors and queries stay clean.
		for _, p := range []any{&r.users, &r.groups, &r.factors, &r.apps, &r.appGrps, &r.logs, &r.changes, &r.deviceEvents,
			&r.spray, &r.event, &r.grpList, &r.grpMembers, &r.usersPages, &r.searchPages, &r.appsPages, &r.groupApps, &r.groupStats, &r.userApps, &r.appCfg,
			&r.appLinks, &r.appUsers, &r.appGroupAs, &r.adminList, &r.factorDet, &r.devices,
			&r.srcEvents, &r.srcRules} {
			taint(reflect.ValueOf(p).Elem())
		}
		// whoami prints every identity field; ID and Status are skipped by taintSkip, so set them here.
		r.users["me"] = okta.User{ID: "00umine" + taintHostile, Login: "me@example.com" + taintHostile,
			DisplayName: "Me" + taintHostile, Status: "SUSPENDED" + taintHostile}
	}
	return r
}

// tenantArgs is one invocation per command that can render tenant data. Apps
// and groups are addressed by ID because tainting their names breaks name
// matching on purpose.
var tenantArgs = map[string][]string{
	"why":                {"why", "alice@example.com", slackID},
	"access check":       {"access", "check", "alice@example.com", slackID},
	"user get":           {"user", "get", "alice@example.com"},
	"users":              {"users", "--status", "LOCKED_OUT"},
	"users stale":        {"users", "stale"},
	"users no-mfa":       {"users", "no-mfa"},
	"audit":              {"audit"},
	"apps":               {"apps"},
	"user factors":       {"user", "factors", changesUserID},
	"user devices":       {"user", "devices", changesUserID},
	"user psso":          {"user", "psso", changesUserID},
	"user diff":          {"user", "diff", "alice@example.com", "bob@example.com"},
	"user peers":         {"user", "peers", "alice@example.com"},
	"user access":        {"user", "access", "alice@example.com"},
	"user search":        {"user", "search", "alice"},
	"group apps":         {"group", "apps", adminsID},
	"group empty":        {"group", "empty"},
	"group members":      {"group", "members", adminsID},
	"group diff":         {"group", "diff", adminsID, adminsXID},
	"group source":       {"group", "source", changesUserID, adminsID},
	"app get":            {"app", "get", slackID},
	"app link":           {"app", "link", slackID},
	"app members":        {"app", "members", slackID},
	"app orphaned":       {"app", "orphaned"},
	"app unused":         {"app", "unused", slackID},
	"admins":             {"admins"},
	"logs failures":      {"logs", "failures", "--user", "alice@example.com", "--details"},
	"logs changes":       {"logs", "changes", "--user", changesUserID},
	"logs device-access": {"logs", "device-access", "--user", changesUserID},
	"logs spray":         {"logs", "spray"},
	"user timeline":      {"user", "timeline", changesUserID},
	"user fastpass":      {"user", "fastpass", changesUserID},
	"user troubleshoot":  {"user", "troubleshoot", changesUserID},
	"whoami":             {"whoami"},
	"event":              {"event", "5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d"},
}

// noTenantText accounts for every command in describe that is not in
// tenantArgs, and why it cannot render tenant-controlled strings.
var noTenantText = map[string]string{
	"describe":   "static contract generated from the command tree",
	"config":     "local configuration only (org URL and profile come from the user's own files or environment)",
	"doctor":     "fixed check names and fix hints; no tenant data is printed",
	"logout":     "local state only",
	"mac status": "reads this Mac only; prints allowlisted plain values, no tenant data",
	"update":     "prints only a validated release tag and the build version; no tenant data",
	"init":       "interactive; never runs in text or CSV automation",
	"login":      "interactive; never runs in text or CSV automation",
	"open user":  "prints a console URL built from the org host and a validated ID",
	"open app":   "prints a console URL built from the org host and a validated ID",
	"open group": "prints a console URL built from the org host and a validated ID",
}

// csvArgs are the commands that support --output csv.
var csvArgs = []string{"app members", "app orphaned", "app unused", "group apps", "group empty", "group members", "user access", "user search", "users", "users no-mfa", "users stale", "apps"}

func describedCommands(t *testing.T) map[string]bool {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	if code != exitOK {
		t.Fatalf("describe: %d %s", code, stderr)
	}
	var d struct {
		Result struct {
			Commands []struct {
				Command string `json:"command"`
				Usage   string `json:"usage"`
			} `json:"commands"`
			Usage string `json:"usage"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &d); err != nil {
		t.Fatal(err)
	}
	m := map[string]bool{}
	for _, c := range d.Result.Commands {
		m[c.Command] = true
	}
	return m
}

func TestTenantMatrixMatchesDescribe(t *testing.T) {
	inv := describedCommands(t)
	var problems []string
	for c := range inv {
		_, a := tenantArgs[c]
		_, b := noTenantText[c]
		if a == b {
			problems = append(problems, c+": must be in exactly one of tenantArgs and noTenantText")
		}
	}
	for c := range tenantArgs {
		if !inv[c] {
			problems = append(problems, c+": in tenantArgs but not in describe")
		}
	}
	for c := range noTenantText {
		if !inv[c] {
			problems = append(problems, c+": in noTenantText but not in describe")
		}
	}
	for _, c := range csvArgs {
		if _, ok := tenantArgs[c]; !ok {
			problems = append(problems, c+": CSV command missing from tenantArgs")
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Fatalf("tenant-output matrix out of sync with describe:\n%s", strings.Join(problems, "\n"))
	}
	// The CSV list must match what the CLI says supports CSV.
	_, stdout, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	for _, c := range csvArgs {
		if !strings.Contains(stdout, c) {
			t.Errorf("%s not in describe", c)
		}
	}
	for c := range tenantArgs {
		if isCSV(c) {
			continue
		}
		code, _, errOut := runCLI(t, depsWith(validEnv, tenantWorld()), append(append([]string{}, tenantArgs[c]...), "-o", "csv")...)
		if code != exitError || !strings.Contains(errOut, "csv") {
			t.Errorf("%s: -o csv should be rejected as unsupported, got exit %d: %s", c, code, errOut)
		}
	}
}

func isCSV(c string) bool {
	for _, x := range csvArgs {
		if x == c {
			return true
		}
	}
	return false
}

// unsafeRune reports runes that must never reach a terminal raw.
func unsafeRune(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

func assertNoUnsafe(t *testing.T, what, s string) {
	t.Helper()
	for i, r := range s {
		if unsafeRune(r) {
			t.Errorf("%s: raw %U at byte %d: %.200q", what, r, i, s[max(0, i-40):min(len(s), i+40)])
			return
		}
	}
}

func assertNoForgedLine(t *testing.T, what, s string) {
	t.Helper()
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "INJECTED") {
			t.Errorf("%s: tenant text forged a line: %.120q", what, line)
		}
	}
}

func TestTenantTextIsEscaped(t *testing.T) {
	withFixedClock(t)
	logsNow = func() time.Time { return unusedNow }
	names := make([]string, 0, len(tenantArgs))
	for n := range tenantArgs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, depsWith(validEnv, tenantWorld()), tenantArgs[name]...)
			if code != exitOK && code != exitProblem {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			if !strings.Contains(stdout, taintMarker) {
				t.Fatalf("no tainted field reached stdout (vacuous test)\n%.600s", stdout)
			}
			if !strings.Contains(stdout, `\x1b`) {
				t.Errorf("ESC was dropped or passed instead of being shown escaped:\n%.400s", stdout)
			}
			for stream, s := range map[string]string{"stdout": stdout, "stderr": stderr} {
				assertNoUnsafe(t, name+" "+stream, s)
				assertNoForgedLine(t, name+" "+stream, s)
			}
		})
	}
}

// app link with links: the adapter validates hrefs, but the renderer must not
// trust that. Name and Href both carry the hostile string.
func TestTenantAppLinkTextIsEscaped(t *testing.T) {
	for _, n := range []int{1, 2} {
		r := buildTenantWorld(false)
		var links []okta.AppLink
		for i := 0; i < n; i++ {
			links = append(links, okta.AppLink{Name: "Slack" + taintHostile, Href: slackLink + taintHostile})
		}
		r.appLinks = map[string]okta.AppLinks{slackID: {ID: slackID, Links: links}}
		code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "app", "link", slackID)
		if code != exitOK || !strings.Contains(stdout, taintMarker) {
			t.Fatalf("%d links: exit %d, marker missing (vacuous)\n%.400s %s", n, code, stdout, stderr)
		}
		for stream, s := range map[string]string{"stdout": stdout, "stderr": stderr} {
			assertNoUnsafe(t, "app link "+stream, s)
			assertNoForgedLine(t, "app link "+stream, s)
		}
	}
}

func TestTenantCSVIsEscapedAndShapePreserved(t *testing.T) {
	logsNow = func() time.Time { return unusedNow }
	t.Cleanup(func() { logsNow = time.Now })
	for _, name := range csvArgs {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{}, tenantArgs[name]...), "-o", "csv")
			code, stdout, stderr := runCLI(t, depsWith(validEnv, tenantWorld()), args...)
			if code != exitOK {
				t.Fatalf("exit %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
			}
			rows, err := csv.NewReader(strings.NewReader(stdout)).ReadAll() // errors on a ragged shape
			if err != nil {
				t.Fatalf("not valid CSV: %v\n%.600s", err, stdout)
			}
			if len(rows) < 2 {
				t.Fatalf("no data rows (vacuous test): %q", stdout)
			}
			// Same command on the untainted org: tainting must not add, drop or split records.
			_, cleanOut, _ := runCLI(t, depsWith(validEnv, buildTenantWorld(false)), args...)
			clean, err := csv.NewReader(strings.NewReader(cleanOut)).ReadAll()
			if err != nil || len(clean) != len(rows) {
				t.Fatalf("record count changed by tainted data: %d, clean %d (%v)", len(rows), len(clean), err)
			}
			tainted := 0
			for _, row := range rows[1:] {
				if len(row) != len(rows[0]) {
					t.Errorf("row has %d fields, header %d: %q", len(row), len(rows[0]), row)
				}
				for _, cell := range row {
					if strings.Contains(cell, taintMarker) {
						tainted++
					}
				}
			}
			if tainted == 0 {
				t.Fatalf("no tainted cell reached the CSV (vacuous test):\n%.600s", stdout)
			}
			// A newline inside a quoted cell is valid CSV, so only controls are
			// checked on the raw bytes; every record was already shape-checked.
			assertNoUnsafe(t, name+" csv stdout", stdout)
			assertNoUnsafe(t, name+" csv stderr", stderr) // page metadata is JSON on stderr
			var meta map[string]any
			if err := json.Unmarshal([]byte(stderr), &meta); err != nil {
				t.Errorf("stderr is not one JSON object: %v: %q", err, stderr)
			}
		})
	}
}

// Direct renderer regressions for defense in depth: fields that are validated
// or fixed upstream still must not reach a terminal raw.
func TestTenantDirectRenderers(t *testing.T) {
	h := taintHostile
	res := whoamiResult{
		AuthMode: "browser_session", Profile: "p" + h, OrgURL: "https://o.example.com" + h, Session: "active" + h,
		Scopes:   []string{"okta.users.read" + h, "okta.logs.read"},
		Identity: &whoamiIdentity{ID: "00u" + h, Login: "l" + h, DisplayName: "d" + h, Status: "SUSPENDED" + h},
		Fix:      "fix" + h,
	}
	var identityless = res
	identityless.Identity = nil
	identityless.IdentityUnknownReason = "R" + h
	render := map[string]func(w *strings.Builder) error{
		"whoami": func(w *strings.Builder) error { return printWhoami(w, res, time.Now()) },
		"whoami without identity": func(w *strings.Builder) error {
			return printWhoami(w, identityless, time.Now())
		},
		"group members cursor": func(w *strings.Builder) error {
			return printGroupMembersText(w, groupMembersResult{Group: okta.GroupRef{ID: adminsID, Name: "g"}, Truncated: true, NextCursor: "c" + h}, styler{})
		},
		"users cursor": func(w *strings.Builder) error {
			return printUsersText(w, usersResult{Status: "ACTIVE", Truncated: true, NextCursor: "c" + h}, styler{})
		},
		"apps cursor": func(w *strings.Builder) error {
			return printAppsText(w, appsResult{Truncated: true, NextCursor: "c" + h}, styler{})
		},
		"user get cursor": func(w *strings.Builder) error {
			return printUserText(w, userGetResult{User: okta.User{ID: "00u1", Login: "a"}, NextCursor: "c" + h}, styler{})
		},
		"app members cursor": func(w *strings.Builder) error {
			return printAppMembersText(w, appMembersResult{App: appRef{ID: slackID, Label: "Slack"}, NextCursor: "c" + h}, styler{})
		},
	}
	for name, f := range render {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			if err := f(&b); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if !strings.Contains(out, taintMarker) || !strings.Contains(out, `\x1b`) {
				t.Fatalf("hostile field not rendered escaped (vacuous?):\n%.400s", out)
			}
			assertNoUnsafe(t, name, out)
			assertNoForgedLine(t, name, out)
		})
	}
}

// Direct regressions for fields the matrix leaves clean because commands
// branch on them (IDs, status, scope, event type, UUID, timestamps).
func TestTenantDirectRenderersSkippedFields(t *testing.T) {
	h := taintHostile
	total := 1
	render := map[string]func(w *strings.Builder) error{
		"user tree cursor": func(w *strings.Builder) error {
			return writeUserTree(w, userGetResult{User: okta.User{ID: "00u1", Login: "a"}, GroupsTruncated: true, NextCursor: "c" + h}, styler{})
		},
		"user get": func(w *strings.Builder) error {
			return printUserText(w, userGetResult{
				User:   okta.User{ID: "00u" + h, Login: "a", Status: "ACTIVE" + h},
				Dates:  okta.UserDates{Created: "t1" + h, Activated: "t2" + h, StatusChanged: "t3" + h, LastLogin: "t4" + h, LastUpdated: "t5" + h, PasswordChanged: "t6" + h},
				Groups: []okta.Group{{ID: "00g" + h, Name: "g"}}, GroupsTotal: &total,
				Factors: []okta.Factor{{ID: "f" + h, Type: "push", Provider: "OKTA", Status: "ACTIVE" + h}},
			}, styler{})
		},
		"user psso": func(w *strings.Builder) error {
			return printUserPSSOText(w, userPSSOResult{UserID: "00u" + h, Login: "a" + h, Devices: []pssoDevice{{ID: "g" + h, Platform: "p" + h, OSVersion: "v" + h,
				Accounts: []okta.DeviceAccount{{Username: "u" + h, Enrollments: []okta.LinkedEnrollment{{Type: "t" + h, Status: "s" + h, AuthenticationMethod: "m" + h, LastAuthenticated: "l" + h}}}}}}})
		},
		"user factors": func(w *strings.Builder) error {
			return printUserFactorsText(w, userFactorsResult{UserID: "00u" + h, Login: "a", Factors: []okta.FactorDetail{
				{ID: "f" + h, Type: "push", Provider: "OKTA", Status: "ACTIVE" + h, Created: "t" + h},
			}})
		},
		"app members": func(w *strings.Builder) error {
			return printAppMembersText(w, appMembersResult{
				App:           appRef{ID: slackID + h, Label: "Slack", Name: "slack", Status: "ACTIVE" + h},
				GroupsQueried: true,
				Users:         []okta.AppUser{{ID: "00u" + h, Login: "a", Status: "ACTIVE" + h, Scope: "USER" + h}},
				Groups:        []okta.Group{{ID: "00g" + h, Name: "g"}},
			}, styler{})
		},
		"logs failures": func(w *strings.Builder) error {
			return printLogsFailuresText(w, logsFailuresResult{Since: "s" + h, Until: "u" + h, Events: []okta.SessionFailureEvent{
				{Published: "p" + h, EventType: "user.session.start" + h, Outcome: "FAILURE" + h, Reason: "r"},
			}}, styler{})
		},
		"logs failures app": func(w *strings.Builder) error {
			return printLogsFailuresText(w, logsFailuresResult{AppID: "0oa" + h, Since: "s" + h, Until: "u" + h, Events: []okta.SessionFailureEvent{
				{Published: "p", EventType: "policy.evaluate_sign_on", Outcome: "DENY"},
			}}, styler{})
		},
		"logs changes": func(w *strings.Builder) error {
			return printLogsChangesText(w, logsChangesResult{UserID: "00u" + h, Since: "s" + h, Until: "u" + h, Events: []okta.UserChange{
				{Published: "p" + h, EventType: "e" + h, Change: "c" + h, Actor: okta.ChangeActor{ID: "00u" + h}, Object: &okta.ChangeObject{Type: "t" + h, ID: "00g" + h}},
			}})
		},
		"logs device-access": func(w *strings.Builder) error {
			return printLogsDeviceAccessText(w, logsDeviceAccessResult{UserID: "00u" + h, Outcome: "all" + h, Since: "s" + h, Until: "u" + h, Events: []okta.DeviceAccessEvent{
				{EventID: "i" + h, Published: "p" + h, Area: "a" + h, Action: "x" + h, Outcome: "o" + h, Reason: "r" + h, Factor: "f" + h, App: &okta.AppDetails{Name: "n" + h}, Device: &okta.DeviceRef{ID: "d" + h}},
			}})
		},
		"event": func(w *strings.Builder) error {
			return printEventText(w, eventResult{Event: okta.LogEventDetail{UUID: "u" + h, Published: "p" + h, EventType: "e" + h, Severity: "s" + h,
				Outcome: okta.EventOutcome{Result: "FAILURE" + h, Reason: "r" + h}, Actor: okta.EventParty{ID: "a" + h, Type: "t" + h}}})
		},
		"user fastpass": func(w *strings.Builder) error {
			e := okta.DeviceAccessEvent{EventID: "e" + h, Published: "p" + h, Outcome: "FAILURE" + h, Reason: "r" + h, App: &okta.AppDetails{Name: "a" + h}, Device: &okta.DeviceRef{Name: "d" + h}}
			return printUserFastPassText(w, userFastPassResult{UserID: "u" + h, Login: "l" + h, Status: fastPassFailing, Since: "s", Until: "u",
				Factors: []okta.FactorDetail{{ID: "f" + h, Status: "ACTIVE" + h, DeviceName: "d" + h, Platform: "p" + h, Created: "c" + h}},
				Devices: []fastPassDevice{{ID: "g" + h, DisplayName: "n" + h, Platform: "p" + h, OSVersion: "o" + h, Status: "s" + h}},
				Usage:   fastPassUsage{LastSuccess: &e, LastProblem: &e, OtherFactors: []fastPassFactorUse{{"push" + h, 1}}}})
		},
		"user troubleshoot": func(w *strings.Builder) error {
			return printUserTroubleshootText(w, userTroubleshootResult{UserID: "00u" + h, Login: "a", Status: "ACTIVE" + h, LastLogin: "t" + h, PasswordChanged: "t" + h, Since: "s" + h, Until: "u" + h,
				Factors: troubleshootFactors{Observed: 1, Counts: []troubleshootFactorCount{{Type: "push" + h, Status: "ACTIVE" + h, Count: 1}}},
				SignIns: troubleshootSignIns{Failures: 1, Latest: &troubleshootLatest{Time: "p" + h, EventType: "user.session.start" + h, Outcome: "FAILURE" + h, Reason: "r" + h, Hint: "h" + h}}}, styler{})
		},
		"user timeline": func(w *strings.Builder) error {
			return printUserTimelineText(w, userTimelineResult{UserID: "00u" + h, Login: "a", Since: "s" + h, Until: "u" + h, Entries: []timelineEntry{
				{Time: "p" + h, Source: sourceFailure, Kind: "k" + h, Reason: "r"},
			}})
		},
	}
	for name, f := range render {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			if err := f(&b); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if strings.Count(out, taintMarker) < 1 || !strings.Contains(out, `\x1b`) {
				t.Fatalf("hostile field not rendered escaped (vacuous?):\n%.400s", out)
			}
			assertNoUnsafe(t, name, out)
			assertNoForgedLine(t, name, out)
		})
	}
}
