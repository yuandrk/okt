package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yuandrk/okt/internal/okta"
)

func TestMermaidGolden(t *testing.T) {
	const defs = "  classDef bad fill:#f8d7da,stroke:#b02a37\n  classDef warn fill:#fff3cd,stroke:#b08900\n"
	unresolved := func() *fakeReader {
		r := aliceReader()
		r.appGrps[slackID] = []okta.Group{{ID: "00gX"}}
		return r
	}
	notAssigned := func() *fakeReader {
		r := aliceReader()
		delete(r.assign, slackID+"/00u2")
		r.appGrps[slackID] = nil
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
			"flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  g1[\"Engineering\"]\n  u --> g1\n  g2[\"Everyone\"]\n  u --> g2\n"},
		{"user get truncated", aliceReader, []string{"user", "get", "bob@example.com", "--limit", "1"}, 0,
			"flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  g1[\"Engineering\"]\n  u --> g1\n  more[\"more groups not shown (use --after)\"]\n  u -.-> more\n"},
		{"user get locked out", aliceReader, []string{"user", "get", "alice@example.com"}, 0,
			"flowchart LR\n  u[\"alice@example.com (LOCKED_OUT)\"]\n  g1[\"Engineering\"]\n  u --> g1\n" + defs + "  class u bad\n"},
		{"why via group blocked", aliceReader, []string{"why", "alice@example.com", "Slack"}, exitProblem,
			"flowchart LR\n  u[\"alice@example.com (LOCKED_OUT)\"]\n  app[\"Slack: BLOCKED USER_LOCKED_OUT\"]\n  g1[\"Engineering\"]\n  u --> g1\n  g1 --> app\n" + defs + "  class app bad\n  class u bad\n"},
		{"why via group ok", aliceReader, []string{"why", "bob@example.com", "Slack"}, 0,
			"flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  app[\"Slack: NO_BLOCKERS_FOUND (sign-on policies, network zones, device rules not checked)\"]\n  g1[\"Engineering\"]\n  u --> g1\n  g1 --> app\n" + defs},
		{"why direct", aliceReader, []string{"why", "carol@example.com", "Slack"}, exitProblem,
			"flowchart LR\n  u[\"carol@example.com (SOME_FUTURE_STATUS)\"]\n  app[\"Slack: INCONCLUSIVE USER_STATUS_UNKNOWN\"]\n  u --> app\n" + defs + "  class app warn\n"},
		{"why unresolved", unresolved, []string{"why", "bob@example.com", "Slack"}, 0,
			"flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  app[\"Slack: NO_BLOCKERS_FOUND (sign-on policies, network zones, device rules not checked)\"]\n  ug[\"a group (source group not identified)\"]\n  u -.-> ug\n  ug -.-> app\n" + defs},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, stderr := runCLI(t, depsWith(validEnv, c.r()), append(c.args, "-o", "mermaid")...)
			if code != c.code || out != c.want || strings.Contains(out, "Org:") {
				t.Fatalf("exit %d (want %d), stderr %q\n%s\nwant\n%s", code, c.code, stderr, out, c.want)
			}
		})
	}
	// Not assigned: dashed edge, never a group.
	code, out, _ := runCLI(t, depsWith(validEnv, notAssigned()), "why", "bob@example.com", "Slack", "-o", "mermaid")
	if code != exitProblem || !strings.Contains(out, "u -.->|not assigned| app\n") || strings.Contains(out, " g1") {
		t.Fatalf("%d\n%s", code, out)
	}
}

func TestMermaidErrorsAndGating(t *testing.T) {
	code, out, stderr := runCLI(t, depsWith(validEnv, aliceReader()), "user", "get", "nobody@example.com", "-o", "mermaid")
	if code != exitError || out != "" || stderr == "" {
		t.Errorf("not found: %d %q %q", code, out, stderr)
	}
	for _, args := range [][]string{{"admins"}, {"users"}, {"apps"}, {"group", "members", "x"}, {"user", "diff", "a", "b"}, {"describe"}, {"whoami"}} {
		code, out, stderr := runCLI(t, deps{}, append(args, "-o", "mermaid")...)
		if code != exitError || out != "" || !strings.Contains(stderr, "[USAGE]") || !strings.Contains(stderr, "--output mermaid is only supported by user get and access check") {
			t.Errorf("%v: %d %q %q", args, code, out, stderr)
		}
	}
	code, _, stderr = runCLI(t, deps{}, "admins", "-o", "bogus")
	if code != exitError || !strings.Contains(stderr, "mermaid") {
		t.Errorf("invalid message: %q", stderr)
	}
	d, _ := defaultsDeps(t, "output: mermaid\n", aliceReader())
	code, out, _ = runCLI(t, d, "config", "-o", "json")
	if code != exitError || errCode(t, out) != codeInvalidConfig {
		t.Errorf("config.yaml: %d %s", code, out)
	}
	if _, ok := readOnly[annotationMermaid]; ok {
		t.Fatal("shared readOnly map gained annotationMermaid")
	}
}

func TestMermaidDescribe(t *testing.T) {
	_, out, _ := runCLI(t, deps{}, "describe", "-o", "json")
	if !strings.Contains(out, "Only user get and access check (and legacy why) support --output mermaid") || !strings.Contains(out, "mermaid (diagram source) or tree (terminal tree) for user get and access check") {
		t.Fatal("describe does not expose mermaid support")
	}
}

// Every emitted line must be one of these statement shapes.
var mermaidShapes = regexp.MustCompile(`^(flowchart LR|  (u|g\d+|more|earlier|ug|app)\["(?:[^"#;\[\]{}|\\%<>&` + "`" + `]|#(?:quot|lt|gt|amp|\d+);)*"\]|  (u|g\d+|more|earlier|ug) (-->|-\.->) (g\d+|more|earlier|ug|app)|  u -\.->\|[a-z ,-]+\| app|  g\d+ --> app|  classDef (bad|warn) fill:#[0-9a-f]{6},stroke:#[0-9a-f]{6}|  class (u|app) (bad|warn))$`)

// shapeCheck asserts the output is a valid-looking diagram of allowed statements.
func shapeCheck(t *testing.T, what, out string) {
	t.Helper()
	if !strings.HasPrefix(out, "flowchart LR\n") || strings.Contains(out, "\x1b") || strings.Contains(out, "\nclick") || !utf8.ValidString(out) {
		t.Errorf("%s: bad output %q", what, out)
	}
	for _, sep := range []string{"\u2028", "\u2029", "\r", "\t", "\x00"} {
		if strings.Contains(out, sep) {
			t.Errorf("%s: raw %q in output %q", what, sep, out)
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !mermaidShapes.MatchString(line) {
			t.Errorf("%s: line escapes allowlist: %q", what, line)
		}
	}
}

func TestMermaidInjection(t *testing.T) {
	evil := []string{
		`x"] --> evil[("pwn`,
		`<img src=x onerror=alert(1)>`,
		"a\nclick u \"https://evil\"",
		`%%{init: {"theme":"dark"}}%%`,
		`#quot;`,
		"back`tick",
		"semi;colon\r\n\u2028end\u2029",
		"\x1b[31mred",
		`a\"b`,
		strings.Repeat(`"`, 100),
		strings.Repeat("a", 79) + `"`,
		strings.Repeat("#", 90),
		"😀 Zürich 東京 \u202e",
		"bad\xffutf8",
		"",
		"   ",
	}
	// Every why shape: via group, direct, direct+group, unresolved, not assigned, built-in.
	shapes := map[string]func(r *fakeReader){
		"via group": func(r *fakeReader) {},
		"direct": func(r *fakeReader) {
			r.assign[slackID+"/00u2"] = okta.AppAssignment{Scope: okta.ScopeUser, Status: "ACTIVE"}
			r.appGrps[slackID] = nil
		},
		"direct and group": func(r *fakeReader) {
			r.assign[slackID+"/00u2"] = okta.AppAssignment{Scope: okta.ScopeUser, Status: "ACTIVE"}
		},
		"unresolved": func(r *fakeReader) { r.appGrps[slackID] = []okta.Group{{ID: "00gX"}} },
		"not assigned": func(r *fakeReader) {
			delete(r.assign, slackID+"/00u2")
			r.appGrps[slackID] = nil
		},
		"built-in": func(r *fakeReader) {
			delete(r.assign, slackID+"/00u2")
			r.appGrps[slackID] = nil
			r.apps[0].Name = "okta_enduser"
		},
	}
	for _, e := range evil {
		for name, mut := range shapes {
			r := aliceReader()
			r.users["bob@example.com"] = okta.User{ID: "00u2", Login: e, Status: "ACTIVE\nclassDef x" + e}
			r.groups["00u2"] = []okta.Group{{ID: "00g1", Name: e}, {ID: "00g9", Name: e}}
			r.apps[0].Label = e
			r.appGrps[slackID] = []okta.Group{{ID: "00g1"}}
			mut(r)
			for _, args := range [][]string{{"user", "get", "bob@example.com"}, {"why", "bob@example.com", slackID}, {"user", "get", "bob@example.com", "--limit", "1"}} {
				_, out, _ := runCLI(t, styledDeps(r, nil), append(args, "-o", "mermaid")...)
				shapeCheck(t, fmt.Sprintf("%q %s %v", e, name, args), out)
			}
		}
	}
}

func TestMermaidLabelRules(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "(empty)",
		"  ":                     "(empty)",
		"bad\xffutf8":            "bad#65533;utf8",
		"😀東京":                    "😀東京",
		"a\u2028b":               `#quot;a#92;u2028b#quot;`,
		strings.Repeat(`"`, 100): strings.Repeat("#quot;", 79) + "…",
	} {
		if got := mermaidLabel(in); got != want {
			t.Errorf("mermaidLabel(%q) = %q, want %q", in, got, want)
		}
	}
	// A long app label is truncated; the verdict and the caveat survive.
	r := aliceReader()
	r.apps[0].Label = strings.Repeat("x", 300)
	_, out, _ := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", slackID, "-o", "mermaid")
	if !strings.Contains(out, "…: NO_BLOCKERS_FOUND (sign-on policies, network zones, device rules not checked)\"]") || strings.Contains(out, strings.Repeat("x", 81)) {
		t.Errorf("long label:\n%s", out)
	}
}

func TestMermaidMoreGoldens(t *testing.T) {
	const defs = "  classDef bad fill:#f8d7da,stroke:#b02a37\n  classDef warn fill:#fff3cd,stroke:#b08900\n"
	const head = "flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  app[\"Slack: NO_BLOCKERS_FOUND (sign-on policies, network zones, device rules not checked)\"]\n"
	builtIn := func() *fakeReader {
		r := aliceReader()
		delete(r.assign, slackID+"/00u2")
		r.appGrps[slackID] = nil
		r.apps[0].Name = "okta_enduser"
		return r
	}
	both := func() *fakeReader {
		r := aliceReader()
		r.assign[slackID+"/00u2"] = okta.AppAssignment{Scope: okta.ScopeUser, Status: "ACTIVE"}
		return r
	}
	mixed := func() *fakeReader { // blocking + inconclusive: only blocking codes shown
		r := aliceReader()
		r.apps[0].Status = "WEIRD"
		r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "SUSPENDED"}
		return r
	}
	pwd := func() *fakeReader {
		r := aliceReader()
		r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "PASSWORD_EXPIRED"}
		return r
	}
	cases := []struct {
		name string
		r    func() *fakeReader
		args []string
		code int
		want string
	}{
		{"built-in", builtIn, []string{"why", "bob@example.com", "Slack"}, 0,
			head + "  u -.->|built-in app, no assignment needed| app\n" + defs},
		{"direct and group", both, []string{"why", "bob@example.com", "Slack"}, 0,
			head + "  u --> app\n  g1[\"Engineering\"]\n  u --> g1\n  g1 --> app\n" + defs},
		{"blocked and inconclusive", mixed, []string{"why", "bob@example.com", "Slack"}, exitProblem,
			"flowchart LR\n  u[\"bob@example.com (SUSPENDED)\"]\n  app[\"Slack: BLOCKED USER_SUSPENDED\"]\n  g1[\"Engineering\"]\n  u --> g1\n  g1 --> app\n" + defs + "  class app bad\n  class u bad\n"},
		{"password expired", pwd, []string{"user", "get", "bob@example.com", "--limit", "1"}, 0,
			"flowchart LR\n  u[\"bob@example.com (PASSWORD_EXPIRED)\"]\n  g1[\"Engineering\"]\n  u --> g1\n  more[\"more groups not shown (use --after)\"]\n  u -.-> more\n" + defs + "  class u warn\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out, stderr := runCLI(t, depsWith(validEnv, c.r()), append(c.args, "-o", "mermaid")...)
			if code != c.code || out != c.want {
				t.Fatalf("exit %d (want %d), stderr %q\n%s\nwant\n%s", code, c.code, stderr, out, c.want)
			}
			shapeCheck(t, c.name, out)
		})
	}
}

func TestMermaidResumedUserGet(t *testing.T) {
	r := aliceReader()
	_, out, _ := runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--limit", "1", "-o", "json")
	cur := decodeEnvelope(t, out).Result.(map[string]any)["next_cursor"].(string)
	code, out, stderr := runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--after", cur, "-o", "mermaid")
	want := "flowchart LR\n  u[\"bob@example.com (ACTIVE)\"]\n  earlier[\"earlier groups not shown\"]\n  u -.-> earlier\n  g1[\"Everyone\"]\n  u --> g1\n"
	if code != 0 || out != want {
		t.Fatalf("%d %q\n%s\nwant\n%s", code, stderr, out, want)
	}
	shapeCheck(t, "resumed", out)
	// Resumed and still truncated: both notes.
	r.groups["00u2"] = append(r.groups["00u2"], okta.Group{ID: "00g10", Name: "Third"})
	_, out, _ = runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--limit", "1", "-o", "json")
	cur = decodeEnvelope(t, out).Result.(map[string]any)["next_cursor"].(string)
	_, out, _ = runCLI(t, depsWith(validEnv, r), "user", "get", "bob@example.com", "--after", cur, "-o", "mermaid")
	if !strings.Contains(out, "earlier groups not shown") || !strings.Contains(out, "more groups not shown") {
		t.Errorf("both notes expected:\n%s", out)
	}
}
