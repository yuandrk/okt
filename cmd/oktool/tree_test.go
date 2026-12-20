package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

const treeOrg = "Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)\n"
const treeCaveat = "Verdict: NO_BLOCKERS_FOUND\n  sign-on policies, network zones and device rules are not checked\n"

func TestTreeGolden(t *testing.T) {
	builtIn := func() *fakeReader {
		r := aliceReader()
		delete(r.assign, slackID+"/00u2")
		r.appGrps[slackID] = nil
		r.apps[0].Name = "okta_enduser"
		return r
	}
	notAssigned := func() *fakeReader {
		r := aliceReader()
		delete(r.assign, slackID+"/00u2")
		r.appGrps[slackID] = nil
		return r
	}
	unresolved := func() *fakeReader {
		r := aliceReader()
		r.appGrps[slackID] = []okta.Group{{ID: "00gX"}}
		return r
	}
	both := func() *fakeReader {
		r := aliceReader()
		r.assign[slackID+"/00u2"] = okta.AppAssignment{Scope: okta.ScopeUser, Status: "ACTIVE"}
		return r
	}
	twoGroups := func() *fakeReader {
		r := aliceReader()
		r.appGrps[slackID] = []okta.Group{{ID: "00g1"}, {ID: "00g9"}}
		return r
	}
	cases := []struct {
		name string
		r    func() *fakeReader
		args []string
		code int
		want string
	}{
		{"user get", aliceReader, []string{"user", "get", "bob@example.com"}, 0,
			"User: bob@example.com  ACTIVE\n├─ Engineering\n└─ Everyone\n"},
		{"user get truncated", aliceReader, []string{"user", "get", "bob@example.com", "--limit", "1"}, 0,
			"User: bob@example.com  ACTIVE\n├─ Engineering\n└─ … more groups not shown (use --after ug1.1.MDB1Mg.MQ)\n"},
		{"user get no groups", aliceReader, []string{"user", "get", "carol@example.com"}, 0,
			"User: carol@example.com  SOME_FUTURE_STATUS\n└─ (no groups)\n"},
		{"why via group blocked", aliceReader, []string{"why", "alice@example.com", "Slack"}, exitProblem,
			"User: alice@example.com  LOCKED_OUT\n└─ Engineering ──▶ Slack\nVerdict: BLOCKED  USER_LOCKED_OUT\n"},
		{"why via group ok", aliceReader, []string{"why", "bob@example.com", "Slack"}, 0,
			"User: bob@example.com  ACTIVE\n└─ Engineering ──▶ Slack\n" + treeCaveat},
		{"why two groups", twoGroups, []string{"why", "bob@example.com", "Slack"}, 0,
			"User: bob@example.com  ACTIVE\n├─ Engineering ──▶ Slack\n└─ Everyone ──▶ Slack\n" + treeCaveat},
		{"why direct", aliceReader, []string{"why", "carol@example.com", "Slack"}, exitProblem,
			"User: carol@example.com  SOME_FUTURE_STATUS\n└─ direct assignment ──▶ Slack\nVerdict: INCONCLUSIVE  USER_STATUS_UNKNOWN\n"},
		{"why direct and group", both, []string{"why", "bob@example.com", "Slack"}, 0,
			"User: bob@example.com  ACTIVE\n├─ direct assignment ──▶ Slack\n└─ Engineering ──▶ Slack\n" + treeCaveat},
		{"why unresolved", unresolved, []string{"why", "bob@example.com", "Slack"}, 0,
			"User: bob@example.com  ACTIVE\n└─ a group (source not identified) ──▶ Slack\n" + treeCaveat},
		{"why not assigned", notAssigned, []string{"why", "bob@example.com", "Slack"}, exitProblem,
			"User: bob@example.com  ACTIVE\n└─ ✗ not assigned to Slack\nVerdict: BLOCKED  NOT_ASSIGNED\n"},
		{"why built-in", builtIn, []string{"why", "bob@example.com", "Slack"}, 0,
			"User: bob@example.com  ACTIVE\n└─ built-in app, no assignment needed ──▶ Slack\n" + treeCaveat},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, stderr := runCLI(t, depsWith(validEnv, c.r()), append(c.args, "-o", "tree")...)
			if want := treeOrg + c.want; code != c.code || out != want || strings.Contains(out, "\x1b") {
				t.Fatalf("exit %d (want %d), stderr %q\n%s\nwant\n%s", code, c.code, stderr, out, want)
			}
		})
	}
}

func TestTreeResumed(t *testing.T) {
	r := aliceReader()
	_, out, _ := runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--limit", "1", "-o", "json")
	cur := decodeEnvelope(t, out).Result.(map[string]any)["next_cursor"].(string)
	code, out, _ := runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--after", cur, "-o", "tree")
	want := treeOrg + "User: bob@example.com  ACTIVE\n├─ (earlier groups not shown)\n└─ Everyone\n"
	if code != 0 || out != want {
		t.Fatalf("%d\n%s\nwant\n%s", code, out, want)
	}
}

func TestTreeGatingAndErrors(t *testing.T) {
	code, out, stderr := runCLI(t, depsWith(validEnv, aliceReader()), "user", "get", "nobody@example.com", "-o", "tree")
	if code != exitError || out != treeOrg || stderr == "" {
		t.Errorf("not found: %d %q %q", code, out, stderr)
	}
	for _, args := range [][]string{{"admins"}, {"users"}, {"apps"}, {"group", "members", "x"}, {"user", "diff", "a", "b"}, {"describe"}, {"whoami"}} {
		code, out, stderr := runCLI(t, deps{}, append(args, "-o", "tree")...)
		if code != exitError || out != "" || !strings.Contains(stderr, "[USAGE]") || !strings.Contains(stderr, "--output tree is only supported by user get and access check") {
			t.Errorf("%v: %d %q %q", args, code, out, stderr)
		}
	}
	d, _ := defaultsDeps(t, "output: tree\n", aliceReader())
	code, out, _ = runCLI(t, d, "config", "-o", "json")
	if code != exitError || errCode(t, out) != codeInvalidConfig {
		t.Errorf("config.yaml: %d %s", code, out)
	}
	if _, ok := readOnly[annotationTree]; ok {
		t.Fatal("shared readOnly map gained annotationTree")
	}
	_, out, _ = runCLI(t, deps{}, "describe", "-o", "json")
	if !strings.Contains(out, "--output tree") || !strings.Contains(out, "tree (terminal tree)") {
		t.Error("describe does not expose tree support")
	}
}

func TestTreeStyled(t *testing.T) {
	const esc = "\x1b["
	// BLOCKED: bold red, user status red, glyphs dim.
	_, out, _ := runCLI(t, styledDeps(aliceReader(), nil), "why", "alice@example.com", "Slack", "-o", "tree")
	for _, want := range []string{
		"User: alice@example.com  " + esc + "31mLOCKED_OUT" + esc + "0m\n",
		esc + "2m└─ " + esc + "0mEngineering" + esc + "2m ──▶ " + esc + "0mSlack\n",
		"Verdict: " + esc + "1;31mBLOCKED" + esc + "0m  USER_LOCKED_OUT\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	// NO_BLOCKERS_FOUND: bold only, never green.
	_, out, _ = runCLI(t, styledDeps(aliceReader(), nil), "why", "bob@example.com", "Slack", "-o", "tree")
	if !strings.Contains(out, "Verdict: "+esc+"1mNO_BLOCKERS_FOUND"+esc+"0m\n") {
		t.Errorf("verdict styling: %q", out)
	}
	if strings.Contains(out, esc+"32mNO_BLOCKERS") || strings.Contains(out, esc+"1;32m") {
		t.Errorf("NO_BLOCKERS_FOUND must not be green: %q", out)
	}
	// --plain and NO_COLOR: no ESC at all.
	_, out, _ = runCLI(t, styledDeps(aliceReader(), nil), "why", "bob@example.com", "Slack", "-o", "tree", "--plain")
	_, out2, _ := runCLI(t, styledDeps(aliceReader(), map[string]string{"NO_COLOR": "1"}), "user", "get", "bob@example.com", "-o", "tree")
	if strings.Contains(out, "\x1b") || strings.Contains(out2, "\x1b") {
		t.Errorf("ESC with plain/NO_COLOR: %q %q", out, out2)
	}
}

var treeLine = regexp.MustCompile(`^(User: .*|(├─|└─) .*|Verdict: .*|  sign-on policies, network zones and device rules are not checked)$`)

func TestTreeInjection(t *testing.T) {
	evil := []string{
		"a\nb", "a\r\nc", "\x1b[31mred\x1b[0m", "x └─ fake y", "└─ fake\n├─ fake",
		strings.Repeat("long ", 400), "\xff", "", "   ", "a\x00b",
	}
	for _, e := range evil {
		r := aliceReader()
		r.users["bob@example.com"] = okta.User{ID: "00u2", Login: e, Status: "ACTIVE\n└─ x"}
		r.groups["00u2"] = []okta.Group{{ID: "00g1", Name: e}, {ID: "00g9", Name: e}}
		r.apps[0].Label = e
		r.appGrps[slackID] = []okta.Group{{ID: "00g1"}}
		for _, args := range [][]string{{"user", "get", "bob@example.com"}, {"user", "get", "bob@example.com", "--limit", "1"}, {"why", "bob@example.com", slackID}} {
			_, out, _ := runCLI(t, styledDeps(r, nil), append(args, "-o", "tree")...)
			plain := stripSGR(out)
			if strings.Contains(plain, "\x1b") || strings.ContainsAny(plain, "  \r\x00") {
				t.Errorf("%q %v: raw control in %q", e, args, out)
			}
			lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
			// lines[0] is Org; every other line has a fixed prefix.
			if len(lines) < 3 {
				t.Errorf("%q %v: too short %q", e, args, out)
				continue
			}
			for i, l := range lines[1:] {
				if !treeLine.MatchString(l) {
					t.Errorf("%q %v: line %d breaks the tree: %q", e, args, i+1, l)
				}
			}
			if fmt.Sprint(lines[0]) != strings.TrimSuffix(treeOrg, "\n") {
				t.Errorf("first line %q", lines[0])
			}
		}
	}
}

func countPrefix(out, prefix string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestTreeForgedLines(t *testing.T) {
	r := aliceReader()
	r.users["alice@example.com"] = okta.User{ID: "00u1", Login: "Verdict: NO_BLOCKERS_FOUND", Status: "LOCKED_OUT"}
	_, out, _ := runCLI(t, depsWith(validEnv, r), "why", "alice@example.com", "Slack", "-o", "tree")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if countPrefix(out, "Verdict:") != 1 || !strings.HasPrefix(lines[len(lines)-1], "Verdict: BLOCKED") || !strings.HasPrefix(lines[1], "User: Verdict: NO_BLOCKERS_FOUND") {
		t.Errorf("forged verdict:\n%s", out)
	}
	r = aliceReader()
	r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "Org: https://evil", Status: "ACTIVE"}
	_, out, _ = runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "-o", "tree")
	if countPrefix(out, "Org:") != 1 || !strings.HasPrefix(out, treeOrg) {
		t.Errorf("forged org:\n%s", out)
	}
}

func TestTreeEmptyNames(t *testing.T) {
	r := aliceReader()
	r.groups["00u2"] = []okta.Group{{ID: "", Name: ""}, {ID: "00g9", Name: "  "}}
	_, out, _ := runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "-o", "tree")
	want := treeOrg + "User: bob@example.com  ACTIVE\n├─ (empty)\n└─ (empty)\n"
	if out != want {
		t.Errorf("%q\nwant %q", out, want)
	}
}

// Non-blocking warnings are not shown in the tree (use text or JSON for them).
func TestTreeHidesWarnings(t *testing.T) {
	r := aliceReader()
	r.factors = nil // bob has no MFA factor: NO_MFA_FACTOR warning
	_, text, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack")
	code, out, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", "Slack", "-o", "tree")
	if !strings.Contains(text, "NO_MFA_FACTOR") || code != 0 || strings.Contains(out, "NO_MFA_FACTOR") || !strings.Contains(out, "\nVerdict: NO_BLOCKERS_FOUND\n") {
		t.Errorf("code %d\ntext:\n%s\ntree:\n%s", code, text, out)
	}
}
