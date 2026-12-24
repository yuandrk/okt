package main

import (
	"fmt"
	"github.com/yuandrk/okt/internal/okta"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/why"
)

// The agent skill file must not drift from the real CLI contract. Offline.

const skillPath = "../../skills/oktool/SKILL.md"

var (
	codeSpanRe = regexp.MustCompile("`([^`\n]+)`")
	snakeRe    = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)
	wordRe     = regexp.MustCompile(`\b[A-Z][A-Z0-9]+\b`)
	flagRe     = regexp.MustCompile(`(?:^|\s)(--?[a-zA-Z][a-zA-Z-]*)`)
)

// Non-code literals the skill may mention in code spans.
var skillAllowlist = map[string]bool{
	"OKTA_ORG_URL": true, "OKTA_API_TOKEN": true, // environment variables
	"DEBUG": true, // prefix of the --debug stderr lines
	// System Log outcome values, tied to the constants the code filters on.
	okta.ResultFailure: true, okta.ResultDeny: true,
}

func init() {
	// users --status values, tied to the allowlist the code filters on.
	for _, st := range okta.UserStatuses {
		skillAllowlist[st] = true
	}
}

var positionals = map[string]int{
	"access check": 2,
	"why":          2, "admins": 0, "app get": 1, "app link": 1, "app members": 1, "app orphaned": 0, "app unused": 1, "open user": 1, "open app": 1, "open group": 1, "group apps": 1, "group members": 1, "group empty": 0, "group diff": 2, "group source": 2, "user diff": 2, "user peers": 1, "user access": 1, "user search": 1, "user factors": 1, "user devices": 1, "user psso": 1, "user fastpass": 1, "user get": 1, "users": 0, "users stale": 0, "users no-mfa": 0, "audit": 0, "user timeline": 1, "user troubleshoot": 1, "logs failures": 0, "logs changes": 0, "logs device-access": 0, "logs spray": 0, "event": 1, "mac status": 0, "update": 0,
}

type cmdInfo struct {
	flags map[string]string // name or shorthand -> type
}

func contractOf(d describeResult) (map[string]cmdInfo, map[string]string, map[string]bool) {
	cmds := map[string]cmdInfo{}
	for _, c := range d.Commands {
		ci := cmdInfo{flags: map[string]string{}}
		for _, f := range c.Flags {
			ci.flags[f.Name] = f.Type
			if f.Shorthand != "" {
				ci.flags[f.Shorthand] = f.Type
			}
		}
		cmds[c.Command] = ci
	}
	global := map[string]string{}
	for _, f := range d.GlobalFlags {
		global[f.Name] = f.Type
		if f.Shorthand != "" {
			global[f.Shorthand] = f.Type
		}
	}
	codes := map[string]bool{verdictBlocked: true, verdictInconclusive: true, verdictNoBlocker: true}
	for _, e := range d.ErrorCodes {
		codes[e.Code] = true
	}
	for _, r := range why.Codes() {
		codes[r.Code] = true
	}
	return cmds, global, codes
}

// checkSkill returns every way md disagrees with the CLI contract d.
func checkSkill(md string, d describeResult) []string {
	cmds, global, codes := contractOf(d)
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	checkCode := func(span string, re *regexp.Regexp) {
		for _, c := range re.FindAllString(span, -1) {
			if !codes[c] && !skillAllowlist[c] {
				bad("code %q is not an error, reason or verdict code (in %q)", c, span)
			}
		}
	}

	fenced := false
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		var spans []string
		if fenced {
			spans = []string{line}
		} else {
			for _, m := range codeSpanRe.FindAllStringSubmatch(line, -1) {
				spans = append(spans, m[1])
			}
		}
		// Underscore codes are checked in prose too; single words only in code.
		checkCode(line, snakeRe)

		lineCmd := ""
		for _, sp := range spans {
			if name, _ := parseInvocation(sp, cmds); name != "" {
				lineCmd = name
				break
			}
		}
		for _, sp := range spans {
			checkCode(sp, wordRe)
			if i := strings.Index(sp, "okt "); i >= 0 {
				for _, p := range checkInvocation(sp[i:], cmds, global) {
					bad("%s", p)
				}
				continue
			}
			for _, m := range flagRe.FindAllStringSubmatch(sp, -1) {
				name := strings.TrimLeft(m[1], "-")
				if global[name] != "" {
					continue
				}
				if lineCmd == "" {
					bad("flag %q outside any okt command context (in %q)", m[1], sp)
				} else if cmds[lineCmd].flags[name] == "" && global[name] == "" {
					bad("flag %q does not exist on %q (in %q)", m[1], lineCmd, sp)
				}
			}
		}
	}
	return problems
}

// parseInvocation returns the command name and the tokens after it.
func parseInvocation(span string, cmds map[string]cmdInfo) (string, []string) {
	i := strings.Index(span, "okt ")
	if i < 0 {
		return "", nil
	}
	fields := strings.Fields(span[i:])[1:]
	for n := 2; n >= 1; n-- {
		if len(fields) >= n {
			if c := strings.Join(fields[:n], " "); cmds[c].flags != nil {
				return c, fields[n:]
			}
		}
	}
	return "", fields
}

func checkInvocation(inv string, cmds map[string]cmdInfo, global map[string]string) []string {
	var out []string
	name, rest := parseInvocation(inv, cmds)
	if name == "" {
		return []string{fmt.Sprintf("unknown okt command in %q", inv)}
	}
	pos := 0
	for i := 0; i < len(rest); i++ {
		f := rest[i]
		if !strings.HasPrefix(f, "-") {
			pos++
			continue
		}
		key := strings.TrimLeft(f, "-")
		if eq := strings.Index(key, "="); eq >= 0 {
			key = key[:eq]
		}
		typ := cmds[name].flags[key]
		if typ == "" {
			typ = global[key]
		}
		if typ == "" {
			out = append(out, fmt.Sprintf("flag %q does not exist on %q (in %q)", f, name, inv))
			continue
		}
		if typ != "bool" && !strings.Contains(f, "=") {
			i++ // the flag consumes the next token
		}
	}
	if want, ok := positionals[name]; ok && pos != want {
		out = append(out, fmt.Sprintf("%q takes %d positional args, got %d (in %q)", name, want, pos, inv))
	}
	return out
}

func testDescribe() describeResult {
	return buildDescribe(newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)}))
}

func TestSkillFile(t *testing.T) {
	b, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.HasPrefix(s, "---\n") {
		t.Fatal("missing frontmatter")
	}
	end := strings.Index(s[4:], "\n---\n")
	if end < 0 {
		t.Fatal("unterminated frontmatter")
	}
	fm := s[4 : 4+end]
	if !regexp.MustCompile(`(?m)^name: oktool$`).MatchString(fm) {
		t.Error("frontmatter needs `name: oktool`")
	}
	if !regexp.MustCompile(`(?m)^description: \S.+$`).MatchString(fm) {
		t.Error("frontmatter needs a non-empty description")
	}
	if n := strings.Count(s, "\n"); n > 80 {
		t.Errorf("SKILL.md has %d lines, want <= 80", n)
	}
	if !strings.Contains(s, "okt access check <user> <app> -o json") || strings.Contains(s, "okt why ") {
		t.Fatal("skill must use the canonical access check invocation")
	}
	for _, p := range checkSkill(s, testDescribe()) {
		t.Error(p)
	}
}

func TestUserAccessPaginationGuidance(t *testing.T) {
	b, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^.*okt user access .*`).FindString(string(b))
	for _, key := range []string{"apps_truncated", "next_cursor", "rows_incomplete", "user_groups_incomplete", "incomplete"} {
		if !strings.Contains(line, "`"+key+"`") {
			t.Errorf("user access guidance missing %s", key)
		}
	}
	for _, cmd := range testDescribe().Commands {
		if cmd.Command == "user access" {
			for _, flag := range cmd.Flags {
				if flag.Name == "after" && strings.Contains(flag.Usage, "next_cursor") {
					return
				}
			}
		}
	}
	t.Error("describe must explain how to resume user access with next_cursor")
}

// The checker must itself catch drift, or the test above proves nothing.
func TestSkillCheckerCatchesDrift(t *testing.T) {
	d := testDescribe()

	good := "`okt access check <user> <app> -o json`\n`okt logs failures --user <u> --since 1h --details`\n" +
		"```sh\noktool user diff a b -o json\n```\nCodes `BLOCKED`, `AMBIGUOUS`.\n" +
		"`okt logs failures` takes `--limit`.\n"
	if p := checkSkill(good, d); len(p) != 0 {
		t.Fatalf("valid markdown rejected: %v", p)
	}

	cases := map[string]string{
		"unknown one-word code":      "Verdict `DENIED`.",
		"unknown snake code":         "See NO_SUCH_CODE here.",
		"unknown command":            "`okt nope x`",
		"flag on wrong command":      "`okt why a b --since 1h`",
		"flag on wrong cmd in prose": "`okt why a b` and `--details`",
		"flag with no command":       "Use `--details` always.",
		"missing positional":         "`okt access check <user>`",
		"extra positional":           "`okt user get a b`",
		"fenced wrong flag":          "```sh\noktool user diff a b --details\n```",
		"fenced unknown code":        "```\nDENIED\n```",
		"unknown flag":               "`okt why a b --nope`",
		"removed clone command":      "`okt clone a b -o json`",
	}
	for name, md := range cases {
		if p := checkSkill(md, d); len(p) == 0 {
			t.Errorf("%s: checker accepted %q", name, md)
		}
	}
}

func TestSkillAdminsCaveat(t *testing.T) {
	b, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"Who has admin roles? (may be incomplete)", "group-only admins may not be listed", "service apps are not covered", "not proof there are no other admins"} {
		if !strings.Contains(s, want) {
			t.Errorf("SKILL.md lacks %q", want)
		}
	}
}

func TestSkillBrowserSessionAndScopeHandling(t *testing.T) {
	b, err := os.ReadFile(skillPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"INSUFFICIENT_SCOPE", "covers every read command", "grant it to the app", "okt login"} {
		if !strings.Contains(s, want) {
			t.Errorf("SKILL.md lacks %q", want)
		}
	}
	for _, stale := range []string{"works for `logs failures` only", "covers only `logs failures`"} {
		if strings.Contains(s, stale) {
			t.Errorf("SKILL.md still says %q", stale)
		}
	}
}
