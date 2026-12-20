package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func datesReader() *fakeReader {
	return &fakeReader{users: map[string]okta.User{
		"alice@example.com": {ID: "00u1", Login: "alice@example.com", Status: "ACTIVE",
			Dates: okta.UserDates{Created: "2024-01-02T03:04:05Z", LastLogin: "2025-03-04T05:06:07Z"}},
		"bob@example.com": {ID: "00u2", Login: "bob@example.com", Status: "STAGED"},
	}}
}

func TestUserGetDatesJSON(t *testing.T) {
	code, stdout, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", "get", "alice@example.com", "-o", "json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	env := decodeEnvelope(t, stdout)
	var res map[string]json.RawMessage
	b, _ := json.Marshal(env.Result)
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if got := string(res["dates"]); got != `{"created":"2024-01-02T03:04:05Z","last_login":"2025-03-04T05:06:07Z"}` {
		t.Errorf("dates = %s", got)
	}
	if strings.Contains(string(res["user"]), "created") || strings.Contains(string(res["user"]), "last_login") {
		t.Errorf("user object must not carry dates: %s", res["user"])
	}
}

func TestUserGetDatesEmptyAndText(t *testing.T) {
	_, stdout, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", "get", "bob@example.com", "-o", "json")
	if !strings.Contains(stdout, `"dates": {}`) {
		t.Errorf("want empty dates object:\n%s", stdout)
	}
	_, text, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", "get", "alice@example.com")
	for _, want := range []string{"Created:", "2024-01-02T03:04:05Z", "Last login:", "2025-03-04T05:06:07Z"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Activated:") {
		t.Errorf("absent date printed:\n%s", text)
	}
}

func TestWhyOutputIgnoresUserDates(t *testing.T) {
	r := datesReader()
	r.apps = []okta.App{{ID: "0oa1", Label: "Slack", Status: "ACTIVE"}}
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "why", "alice@example.com", "Slack", "-o", "json")
	for _, bad := range []string{"created", "last_login", "dates"} {
		if strings.Contains(stdout, bad) {
			t.Errorf("why output contains %q:\n%s", bad, stdout)
		}
	}
}

func TestUserShortcut(t *testing.T) {
	for _, ref := range []string{"alice@example.com", "bob@example.com"} {
		code, out, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", ref, "-o", "json")
		if env := decodeEnvelope(t, out); code != exitOK || env.Command != "user get" {
			t.Errorf("%s: %d %s", ref, code, out)
		}
	}
	code, out, _ := runCLI(t, depsWith(validEnv, datesReader()), "user", "alice@example.com", "--limit", "5", "-o", "json")
	if code != exitOK {
		t.Errorf("get flag via shortcut: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, datesReader()), "user", "alice@example.com", "--limit", "0", "-o", "json")
	if code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("bad limit: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, datesReader()), "user", "nobody@example.com", "-o", "json")
	if code != exitError || decodeEnvelope(t, out).Command != "user get" {
		t.Errorf("not found: %d %s", code, out)
	}
	// a subcommand name always wins: `user diff` needs two logins
	code, out, _ = runCLI(t, depsWith(validEnv, datesReader()), "user", "diff", "alice@example.com", "-o", "json")
	if code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("diff precedence: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, datesReader()), "user")
	if code != exitOK || !strings.Contains(out, "Available Commands") {
		t.Errorf("help: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, datesReader()), "user", "a@example.com", "b@example.com", "-o", "json")
	if code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("two args: %d %s", code, out)
	}
}
