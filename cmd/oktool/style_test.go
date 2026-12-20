package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/yuandrk/okt/internal/okta"
)

var sgrRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

func stripSGR(s string) string { return sgrRE.ReplaceAllString(s, "") }

func yes() bool { return true }

// styledDeps forces stdout (and stderr) to be terminals and lets env vars be
// added on top of validEnv.
func styledDeps(r okta.Reader, env map[string]string) deps {
	d := depsWith(func(k string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return validEnv(k)
	}, r)
	d.stdoutTTY, d.stderrTTY = yes, yes
	return d
}

func TestStylingExamples(t *testing.T) {
	withFixedClock(t)
	const esc = "\x1b["
	cases := []struct {
		name string
		r    func() okta.Reader
		args []string
		want []string
	}{
		{"org line", func() okta.Reader { return usersWorld() }, []string{"users", "--status", "LOCKED_OUT"},
			[]string{esc + "2mOrg: https://dev-123.oktapreview.com (OKTA_ORG_URL)" + esc + "0m\n", esc + "1m  LOGIN", esc + "1mSTATUS CHANGED" + esc + "0m"}},
		{"users status", func() okta.Reader { return usersWorld() }, []string{"users", "--status", "LOCKED_OUT"},
			[]string{"Status: " + esc + "31mLOCKED_OUT" + esc + "0m\n"}},
		{"doctor", func() okta.Reader { return &probeFake{} }, []string{"doctor"},
			[]string{esc + "32mPASS" + esc + "0m    ssws_env", esc + "1;32mPASS" + esc + "0m\n"}},
		{"why", func() okta.Reader { return aliceReader() }, []string{"why", "alice@example.com", "slack"},
			[]string{"RESULT" + esc + "0m       " + esc + "1;31mBLOCKED" + esc + "0m\n", esc + "31mFAIL" + esc + "0m    LOCKED_OUT", esc + "1;31mBLOCKERS" + esc + "0m\n"}},
		{"apps", func() okta.Reader { return appsWorld() }, []string{"apps"},
			[]string{esc + "1mLABEL" + esc + "0m  " + esc + "1mSTATUS" + esc + "0m"}},
		{"logs failures", func() okta.Reader {
			return &fakeReader{logs: okta.SessionFailures{Events: []okta.SessionFailureEvent{failureEvent("2026-05-02T10:00:00Z", "LOCKED_OUT")}}}
		}, []string{"logs", "failures", "--user", "alice@example.com"},
			[]string{esc + "31mFAILURE" + esc + "0m"}},
	}
	for _, c := range cases {
		_, out, _ := runCLI(t, styledDeps(c.r(), nil), c.args...)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: missing %q in %q", c.name, w, out)
			}
		}
		// Stripping SGR must give exactly the plain output.
		plainD := depsWith(validEnv, c.r())
		_, plain, _ := runCLI(t, plainD, c.args...)
		if got := stripSGR(out); got != plain {
			t.Errorf("%s: styled minus SGR differs from plain:\n%q\n%q", c.name, got, plain)
		}
	}
}

func TestStylingErrorOutput(t *testing.T) {
	// stderr styled only when stderr is a terminal.
	d := styledDeps(&fakeReader{}, nil)
	_, _, errOut := runCLI(t, d, "users", "--status", "bogus")
	if !strings.HasPrefix(errOut, "\x1b[31mError [USAGE]:\x1b[0m ") || !strings.Contains(errOut, "\x1b[2mHint:\x1b[0m ") {
		t.Errorf("styled error: %q", errOut)
	}
	d.stderrTTY = nil
	_, _, errOut = runCLI(t, d, "users", "--status", "bogus")
	if strings.Contains(errOut, "\x1b") || !strings.HasPrefix(errOut, "Error [USAGE]: ") {
		t.Errorf("stderr not a terminal must be plain: %q", errOut)
	}
}

func TestStylingDisabled(t *testing.T) {
	mk := func() okta.Reader { return usersWorld() }
	args := []string{"users", "--status", "LOCKED_OUT"}
	_, plain, _ := runCLI(t, depsWith(validEnv, mk()), args...)
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("non-TTY output has SGR: %q", plain)
	}
	for name, run := range map[string]func() string{
		"NO_COLOR": func() string {
			_, o, _ := runCLI(t, styledDeps(mk(), map[string]string{"NO_COLOR": "1"}), args...)
			return o
		},
		"TERM=dumb": func() string {
			_, o, _ := runCLI(t, styledDeps(mk(), map[string]string{"TERM": "dumb"}), args...)
			return o
		},
		"--plain": func() string {
			_, o, _ := runCLI(t, styledDeps(mk(), nil), append([]string{"--plain"}, args...)...)
			return o
		},
		"stdout!=tty": func() string {
			d := styledDeps(mk(), nil)
			d.stdoutTTY = func() bool { return false }
			_, o, _ := runCLI(t, d, args...)
			return o
		},
		"stdout nil": func() string {
			d := styledDeps(mk(), nil)
			d.stdoutTTY = nil
			_, o, _ := runCLI(t, d, args...)
			return o
		},
		"stderr only": func() string {
			d := styledDeps(mk(), nil)
			d.stdoutTTY = nil
			_, o, _ := runCLI(t, d, args...)
			return o
		},
		"NO_COLOR set": func() string {
			_, o, _ := runCLI(t, styledDeps(mk(), map[string]string{"NO_COLOR": "x"}), args...)
			return o
		},
	} {
		if got := run(); got != plain {
			t.Errorf("%s: output differs from plain:\n%q\n%q", name, got, plain)
		}
	}
	// An empty NO_COLOR does not disable styling.
	if _, o, _ := runCLI(t, styledDeps(mk(), map[string]string{"NO_COLOR": ""}), args...); !strings.Contains(o, "\x1b[") {
		t.Errorf("empty NO_COLOR should keep styling: %q", o)
	}
}

func TestJSONAndCSVNeverStyled(t *testing.T) {
	for _, args := range [][]string{
		{"users", "--status", "LOCKED_OUT", "-o", "json"},
		{"users", "--status", "LOCKED_OUT", "-o", "csv"},
		{"apps", "-o", "json"},
		{"apps", "-o", "csv"},
		{"doctor", "-o", "json"},
	} {
		mk := func() okta.Reader {
			if args[0] == "apps" {
				return appsWorld()
			}
			if args[0] == "doctor" {
				return &probeFake{}
			}
			return usersWorld()
		}
		c1, o1, e1 := runCLI(t, styledDeps(mk(), nil), args...)
		c2, o2, e2 := runCLI(t, depsWith(validEnv, mk()), args...)
		if c1 != c2 || o1 != o2 || e1 != e2 || strings.Contains(o1+e1, "\x1b") {
			t.Errorf("%v: styled TTY differs from plain\n%q\n%q", args, o1, o2)
		}
	}
}

func TestContentFixes(t *testing.T) {
	_, out, _ := runCLI(t, depsWith(validEnv, usersWorld()), "users", "--status", "LOCKED_OUT")
	if !strings.Contains(out, "\n  LOGIN ") || !strings.Contains(out, "STATUS CHANGED  ") {
		t.Errorf("users header missing:\n%s", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "apps")
	if strings.Contains(out, "LABEL") || !strings.Contains(out, "No apps found.") {
		t.Errorf("empty apps must not print a header:\n%s", out)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "logs", "failures", "--app", "0oa1aaaaaaaaaaaaaaaa")
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if len(l) > proseWidth && strings.Contains(l, " ") && !strings.HasPrefix(l, "Org:") {
			t.Errorf("line longer than %d: %q", proseWidth, l)
		}
	}
	if !strings.Contains(out, "None recorded") {
		t.Errorf("caveat missing:\n%s", out)
	}
}

func TestWrapProse(t *testing.T) {
	got := wrapProse("aaa bbb ccc ddd", 7)
	if got != "aaa bbb\nccc ddd" {
		t.Errorf("%q", got)
	}
	if got := wrapProse("verylongwordexceedingwidth x", 5); got != "verylongwordexceedingwidth\nx" {
		t.Errorf("%q", got)
	}
	if got := wrapProse("short line", 100); got != "short line" {
		t.Errorf("%q", got)
	}
}

func TestStatusUnknownNeverStyled(t *testing.T) {
	st := styler{on: true}
	if got := st.status("\x1b[31mEVIL"); got != "\x1b[31mEVIL" {
		t.Errorf("unknown status styled: %q", got)
	}
	if (styler{}).bold("x") != "x" {
		t.Error("plain styler must be identity")
	}
}

func TestOktaStringsSanitizedInTables(t *testing.T) {
	const evil = "a\x1b[31mb\tc"
	mkApp := func() *fakeReader {
		r := appMembersReader()
		r.appUsers[slackID] = []okta.AppUser{{ID: "00u9", Login: evil, Status: evil, Scope: evil}}
		r.appGroupAs = map[string][]okta.Group{slackID: {{ID: "00g9", Name: "x\ny"}}}
		return r
	}
	mkAdm := func() *fakeReader {
		return &fakeReader{adminList: []okta.Admin{{ID: "00u1", Login: evil, Status: evil, Roles: []okta.AdminRole{
			{Type: "CUSTOM", Label: evil, AssignmentType: okta.ScopeGroup},
		}}}}
	}
	for name, c := range map[string]struct {
		mk   func() *fakeReader
		args []string
	}{
		"app members": {mkApp, []string{"app", "members", slackID}},
		"admins":      {mkAdm, []string{"admins"}},
	} {
		_, plain, _ := runCLI(t, depsWith(validEnv, c.mk()), c.args...)
		_, styled, _ := runCLI(t, styledDeps(c.mk(), nil), c.args...)
		if strings.Contains(plain, "\x1b") || strings.Contains(plain, "\t") {
			t.Errorf("%s: raw control in plain output: %q", name, plain)
		}
		if got := stripSGR(styled); got != plain {
			t.Errorf("%s: styled minus SGR != plain\n%q\n%q", name, got, plain)
		}
		if strings.Contains(stripSGR(styled), "\x1b") {
			t.Errorf("%s: unexpected ESC from data: %q", name, styled)
		}
	}
	_, out, _ := runCLI(t, depsWith(validEnv, mkApp()), "app", "members", slackID)
	if strings.Contains(out, "x\ny") {
		t.Errorf("group name newline not escaped: %q", out)
	}
}

func TestTableMatchesTabwriter(t *testing.T) {
	type block [][]string
	cases := map[string][]block{
		"single row":     {{{"a", "b", "c"}}},
		"uniform":        {{{"LOGIN", "ID", "S"}, {"alice@example.com", "00u1", "x"}, {"b", "00u22", "yy"}}},
		"empty cells":    {{{"a", "", "c"}, {"", "bb", ""}, {"ccc", "", ""}}},
		"trailing empty": {{{"a", "b", ""}, {"aaa", "bbbb", ""}}},
		"multibyte":      {{{"✓", "naïve", "z"}, {"日本語", "é", "z"}}},
		"two blocks":     {{{"a", "b"}, {"aaaa", "b"}}, {{"x", "y"}, {"xx", "y"}}},
		"one column":     {{{"only"}, {"rows"}}},
	}
	for name, blocks := range cases {
		var want, got strings.Builder
		tw := tabwriter.NewWriter(&want, 0, 0, 2, ' ', 0)
		tb := styler{}.newTable(&got)
		for _, b := range blocks {
			for _, r := range b {
				fmt.Fprintln(tw, strings.Join(r, "\t"))
				cells := make([]cell, len(r))
				for i, c := range r {
					cells[i] = cell{text: c}
				}
				tb.row(cells...)
			}
			if err := tw.Flush(); err != nil {
				t.Fatal(err)
			}
			if err := tb.flush(); err != nil {
				t.Fatal(err)
			}
		}
		if got.String() != want.String() {
			t.Errorf("%s:\n got %q\nwant %q", name, got.String(), want.String())
		}
	}
}

func TestTableZeroCellRowDoesNotPanic(t *testing.T) {
	var sb strings.Builder
	tb := styler{}.newTable(&sb)
	tb.row()
	tb.row(cell{text: "a"}, cell{text: "b"})
	if err := tb.flush(); err != nil {
		t.Fatal(err)
	}
	if sb.String() != "\na  b\n" {
		t.Errorf("%q", sb.String())
	}
}
