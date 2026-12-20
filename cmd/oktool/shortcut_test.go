package main

import (
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/auth"
)

func TestShortcutProfileWithEnvIsUsage(t *testing.T) {
	withProfile := func(k string) string {
		if k == "OKTOOL_PROFILE" {
			return "prod"
		}
		return validEnv(k)
	}
	for _, args := range [][]string{
		{"user", "alice@example.com", "--profile", "prod", "-o", "json"},
		{"app", "Slack", "--profile", "prod", "-o", "json"},
		{"user", "get", "alice@example.com", "--profile", "prod", "-o", "json"},
	} {
		code, out, _ := runCLI(t, depsWith(validEnv, appGetReader()), args...)
		if code != exitError || errCode(t, out) != "USAGE" {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	for _, args := range [][]string{{"user", "alice@example.com", "-o", "json"}, {"app", "Slack", "-o", "json"}} {
		code, out, _ := runCLI(t, depsWith(withProfile, appGetReader()), args...)
		if code != exitError || errCode(t, out) != "USAGE" {
			t.Errorf("OKTOOL_PROFILE %v: %d %s", args, code, out)
		}
	}
}

func TestShortcutScopeCheckNamesLeaf(t *testing.T) {
	for _, tc := range []struct{ missing, want string }{{"okta.users.read", "user get"}, {"okta.apps.read", "app get"}} {
		var granted []string
		for _, s := range auth.Scopes {
			if s != tc.missing {
				granted = append(granted, s)
			}
		}
		e := newSessionEnv(t, scopeFake(), granted)
		ref := "alice@example.com"
		if strings.HasPrefix(tc.want, "app") {
			ref = "Slack"
		}
		code, out, _ := runCLI(t, e.d, strings.Fields(tc.want)[0], ref, "-o", "json")
		env := decodeEnvelope(t, out)
		if code != exitError || env.Error == nil || env.Error.Code != codeInsufficientScope || env.Command != tc.want {
			t.Errorf("%s: %d %s", tc.want, code, out)
		}
		if len(e.tokens) != 0 || e.sswsBuilt != 0 {
			t.Error("a reader was built")
		}
	}
}

func TestShortcutTextStartsWithOrgLine(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", "alice@example.com")
	if code != exitOK || !strings.HasPrefix(strings.SplitN(out, "\n", 2)[0], "Org: ") {
		t.Errorf("%d %q", code, out)
	}
}

func TestShortcutErrorsNameGet(t *testing.T) {
	for _, args := range [][]string{
		{"user", "a@example.com", "b@example.com", "-o", "json"},
		{"user", "alice@example.com", "--limit", "abc", "-o", "json"},
		{"user", "-o", "json", "--limit", "abc", "alice@example.com"},
	} {
		code, out, _ := runCLI(t, depsWith(validEnv, datesReader()), args...)
		if code != exitError || decodeEnvelope(t, out).Command != "user get" || errCode(t, out) != "USAGE" {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
}

// TestRewriteShortcutArgv pins exactly which argv forms gain an implicit `get`.
func TestRewriteShortcutArgv(t *testing.T) {
	d := depsWith(emptyEnv, nil)
	cases := []struct{ in, want string }{
		{"user alice", "user get alice"},
		{"app Slack", "app get Slack"},
		{"-o json user alice", "-o json user get alice"},
		{"user --profile prod alice", "user get --profile prod alice"},
		{"user --profile=prod alice", "user get --profile=prod alice"},
		{"user -ojson alice", "user get -ojson alice"},
		{"user -- get", "user get -- get"},
		{"user get alice", "user get alice"},
		{"-o json user get x", "-o json user get x"},
		{"user diff a b", "user diff a b"},
		{"user access alice", "user access alice"},
		{"user --help", "user --help"},
		{"user -o json", "user -o json"},
		{"user", "user"},
		{"app members Slack", "app members Slack"},
		{"open user alice", "open user alice"},
		{"why user app", "why user app"},
		{"describe", "describe"},
	}
	for _, c := range cases {
		got := strings.Join(rewriteShortcut(strings.Fields(c.in), d), " ")
		if got != c.want {
			t.Errorf("rewriteShortcut(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
