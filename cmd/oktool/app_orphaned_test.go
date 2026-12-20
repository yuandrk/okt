package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func (f *fakeReader) GetAppAssignmentPresence(_ context.Context, appID string) (bool, error) {
	f.presenceCalls = append(f.presenceCalls, appID)
	if err := f.presenceErr[appID]; err != nil {
		return false, err
	}
	return f.presence[appID], nil
}

const (
	orphA = "0oa1aaaaaaaaaaaaaaaa"
	orphB = "0oa2aaaaaaaaaaaaaaaa"
	orphC = "0oa3aaaaaaaaaaaaaaaa"
	orphD = "0oa4aaaaaaaaaaaaaaaa"
)

// orphanedWorld: A assigned, B (=formula label, INACTIVE) and D orphaned, C
// assigned; a second page holds one more orphan.
func orphanedWorld() *fakeReader {
	return &fakeReader{
		appsPages: map[string]okta.AppsPage{
			"": {NextAfter: "p2", Apps: []okta.App{
				{ID: orphA, Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "SAML_2_0"},
				{ID: orphB, Label: "=Evil", Name: "evil", Status: "INACTIVE", SignOnMode: "OPENID_CONNECT"},
				{ID: orphC, Label: "Zoom", Name: "zoom", Status: "ACTIVE"},
			}},
			"p2": {Apps: []okta.App{{ID: orphD, Label: "Svc", Name: "svc", Status: "ACTIVE", SignOnMode: "SERVICE"}}},
		},
		presence: map[string]bool{orphA: true, orphC: true},
	}
}

type orphanedEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		Scanned    int             `json:"scanned"`
		Apps       json.RawMessage `json:"apps"`
		Truncated  bool            `json:"truncated"`
		NextCursor string          `json:"next_cursor"`
		Caveat     string          `json:"caveat"`
	} `json:"result"`
}

func runOrphaned(t *testing.T, r okta.Reader, args ...string) (int, orphanedEnv, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"app", "orphaned"}, args...)...)
	var env orphanedEnv
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("bad JSON: %v\n%s", err, out)
		}
	}
	return code, env, out
}

func TestAppOrphanedListsOnlyUnassignedAnyStatus(t *testing.T) {
	r := orphanedWorld()
	code, env, out := runOrphaned(t, r, "-o", "json")
	if code != exitOK || !env.OK || env.Result.Scanned != 3 || !env.Result.Truncated || env.Result.NextCursor == "" {
		t.Fatalf("%d\n%s", code, out)
	}
	c := compact(string(env.Result.Apps))
	if !strings.Contains(c, `"id":"`+orphB+`"`) || !strings.Contains(c, `"status":"INACTIVE"`) || strings.Contains(c, "Slack") || strings.Contains(c, "Zoom") {
		t.Errorf("apps %s", c)
	}
	for _, w := range []string{"not evidence", "safe to delete", "service", "atomic", "caller"} {
		if !strings.Contains(env.Result.Caveat, w) {
			t.Errorf("caveat lacks %q: %s", w, env.Result.Caveat)
		}
	}
	// one unfiltered page of the default size; every app probed once, in order.
	if len(r.appsCalls) != 1 || r.appsCalls[0] != "||"+"|5" {
		t.Errorf("apps calls %v", r.appsCalls)
	}
	if strings.Join(r.presenceCalls, ",") != strings.Join([]string{orphA, orphB, orphC}, ",") {
		t.Errorf("presence calls %v", r.presenceCalls)
	}
}

func TestAppOrphanedPagingAndCursorBinding(t *testing.T) {
	r := orphanedWorld()
	_, env, _ := runOrphaned(t, r, "--limit", "3", "-o", "json")
	cur := env.Result.NextCursor
	if !strings.HasPrefix(cur, "ao1.3.") {
		t.Fatalf("cursor %q", cur)
	}
	code, env, out := runOrphaned(t, r, "--after", cur, "-o", "json")
	if code != exitOK || r.appsCalls[1] != "||p2|3" || env.Result.Truncated || strings.Contains(out, "next_cursor") || env.Result.Scanned != 1 || !strings.Contains(string(env.Result.Apps), orphD) {
		t.Fatalf("%d %v\n%s", code, r.appsCalls, out)
	}
	if code, _, _ := runOrphaned(t, r, "--after", cur, "--limit", "3", "-o", "json"); code != exitOK {
		t.Errorf("repeated limit: %d", code)
	}
	n := len(r.appsCalls)
	code, out2, _ := runCLI(t, depsWith(validEnv, r), "app", "orphaned", "--after", cur, "--limit", "4", "-o", "json")
	if code != exitError || errCode(t, out2) != codeUsage || len(r.appsCalls) != n {
		t.Errorf("limit mismatch: %d %s", code, out2)
	}
}

func TestAppOrphanedInvalidInputNeverReachesOkta(t *testing.T) {
	good := appOrphanedCursor{after: "p2", limit: 5}.encode()
	for name, args := range map[string][]string{
		"arg":           {"extra"},
		"limit 0":       {"--limit", "0"},
		"limit 11":      {"--limit", "11"},
		"limit neg":     {"--limit", "-1"},
		"junk after":    {"--after", "junk"},
		"empty after":   {"--after", ""},
		"apps cursor":   {"--after", appsCursor{after: "p2", limit: 5}.encode()},
		"other version": {"--after", strings.Replace(good, "ao1", "ao2", 1)},
		"limit 0 tok":   {"--after", "ao1.0." + b64("p2")},
		"limit 11 tok":  {"--after", "ao1.11." + b64("p2")},
		"empty after t": {"--after", "ao1.5." + b64("")},
		"bad base64":    {"--after", "ao1.5.!!"},
		"control after": {"--after", "ao1.5." + b64("a\nb")},
		"noncanonical":  {"--after", "ao1.05." + b64("p2")},
		"too long":      {"--after", "ao1.5." + strings.Repeat("A", 5000)},
		"status flag":   {"--status", "ACTIVE"},
	} {
		r := orphanedWorld()
		code, out, errOut := runCLI(t, depsWith(validEnv, r), append([]string{"app", "orphaned"}, append(args, "-o", "json")...)...)
		if code != exitError || errCode(t, out) != codeUsage || len(r.appsCalls) != 0 || len(r.presenceCalls) != 0 {
			t.Errorf("%s: %d %s %s calls=%v %v", name, code, out, errOut, r.appsCalls, r.presenceCalls)
		}
	}
}

func TestAppOrphanedNoMatchesStillTruncatesAndEmptyOrgIsNotNull(t *testing.T) {
	r := orphanedWorld()
	r.appsPages[""] = okta.AppsPage{NextAfter: "p2", Apps: []okta.App{{ID: orphA, Label: "Slack", Name: "slack", Status: "ACTIVE"}}}
	code, env, out := runOrphaned(t, r, "-o", "json")
	if code != exitOK || string(env.Result.Apps) != "[]" || !env.Result.Truncated || env.Result.NextCursor == "" || env.Result.Scanned != 1 {
		t.Fatalf("%d\n%s", code, out)
	}
	code, env, out = runOrphaned(t, &fakeReader{}, "-o", "json")
	if code != exitOK || string(env.Result.Apps) != "[]" || env.Result.Truncated || strings.Contains(out, "next_cursor") || strings.Contains(compact(out), `"apps":null`) || env.Result.Caveat == "" {
		t.Fatalf("empty org: %d\n%s", code, out)
	}
}

func TestAppOrphanedTextAndCSV(t *testing.T) {
	r := orphanedWorld()
	code, out, _ := runCLI(t, depsWith(validEnv, r), "app", "orphaned")
	if code != exitOK || strings.Contains(out, "\x1b") || !strings.Contains(out, "INACTIVE") || strings.Contains(out, "Zoom") ||
		!strings.Contains(out, "safe to delete") || !strings.Contains(out, "Truncated: resume with --after") || !strings.Contains(out, "Scanned: 3") {
		t.Fatalf("text %d\n%s", code, out)
	}
	code, out, meta := runCLI(t, depsWith(validEnv, r), "app", "orphaned", "-o", "csv")
	if code != exitOK || !strings.HasPrefix(out, "id,label,name,status,sign_on_mode\n") || strings.Contains(out, "Zoom") || !strings.Contains(out, "'=Evil") {
		t.Fatalf("csv %d\n%s", code, out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(meta)), &m); err != nil || m["scanned"] != float64(3) || m["truncated"] != true || m["next_cursor"] == "" ||
		!strings.Contains(fmt.Sprint(m["caveat"]), "not evidence") {
		t.Errorf("meta %v %q", err, meta)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "app", "orphaned", "-o", "csv")
	if out != "id,label,name,status,sign_on_mode\n" {
		t.Errorf("empty csv %q", out)
	}
}

func TestAppOrphanedAnyErrorIsExit2WithNoPartialOutput(t *testing.T) {
	for name, err := range map[string]error{
		"403":    okta.ErrForbidden,
		"404":    okta.ErrNotFound,
		"budget": okta.ErrRequestBudgetExceeded,
		"api":    okta.ErrAPI,
		"plain":  errors.New("boom"),
	} {
		for _, mode := range []string{"json", "text", "csv"} {
			r := orphanedWorld()
			r.presenceErr = map[string]error{orphC: err} // A and B succeeded first
			code, out, _ := runCLI(t, depsWith(validEnv, r), "app", "orphaned", "-o", mode)
			if code != exitError || strings.Contains(out, "id,label") || strings.Contains(out, "Scanned") || strings.Contains(out, orphB) ||
				(mode == "json" && (decodeEnvelope(t, out).OK || decodeEnvelope(t, out).Result != nil)) {
				t.Errorf("%s/%s: %d %q", name, mode, code, out)
			}
		}
	}
	r := &fakeReader{err: okta.ErrForbidden}
	if code, _, _ := runOrphaned(t, r, "-o", "json"); code != exitError || len(r.presenceCalls) != 0 {
		t.Errorf("list error: %d %v", code, r.presenceCalls)
	}
}

func TestAppOrphanedBadPageIsErrorBeforeAnyPresenceRead(t *testing.T) {
	a := okta.App{ID: orphA, Label: "A", Name: "a", Status: "ACTIVE"}
	bad := map[string]okta.AppsPage{
		"unsafe id":  {Apps: []okta.App{a, {ID: "0oa1/../x", Label: "B"}}},
		"empty id":   {Apps: []okta.App{a, {Label: "B"}}},
		"duplicate":  {Apps: []okta.App{a, a}},
		"bad next":   {NextAfter: "has space", Apps: []okta.App{a}},
		"over limit": {Apps: []okta.App{a, {ID: orphB, Label: "B"}}},
	}
	for name, p := range bad {
		args := []string{"-o", "json"}
		if name == "over limit" {
			args = append(args, "--limit", "1")
		}
		r := &fakeReader{appsPages: map[string]okta.AppsPage{"": p}}
		code, env, out := runOrphaned(t, r, args...)
		if code != exitError || env.OK || len(r.presenceCalls) != 0 {
			t.Errorf("%s: %d %v %s", name, code, r.presenceCalls, out)
		}
	}
}

func TestAppOrphanedHelpStatesLimits(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(emptyEnv, nil), "app", "orphaned", "--help")
	if code != exitOK {
		t.Fatal(code)
	}
	for _, w := range []string{"not evidence", "safe to delete", "caller", "service", "atomic", "--limit", "1.." + strconv.Itoa(maxOrphanedLimit), "default " + strconv.Itoa(defaultOrphanedLimit), "--after", "truncated", "exit 2", "no partial"} {
		if !strings.Contains(out, w) {
			t.Errorf("help lacks %q", w)
		}
	}
}
