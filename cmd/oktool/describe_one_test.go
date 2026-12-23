package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Every command in the inventory can be described alone, with the same entry
// as in the full contract and a fraction of its size.
func TestDescribeOneMatchesFullContract(t *testing.T) {
	_, fullOut, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "-o", "json")
	var full struct{ Result describeResult }
	if err := json.Unmarshal([]byte(fullOut), &full); err != nil {
		t.Fatal(err)
	}
	if len(full.Result.Commands) == 0 {
		t.Fatal("empty inventory")
	}
	for _, want := range full.Result.Commands {
		args := append(append([]string{"describe"}, strings.Fields(want.Command)...), "-o", "json")
		code, out, stderr := runCLI(t, depsWith(emptyEnv, nil), args...)
		if code != exitOK {
			t.Errorf("%s: exit %d: %s", want.Command, code, stderr)
			continue
		}
		if env := decodeEnvelope(t, out); env.Command != "describe" {
			t.Errorf("%s: envelope command = %q", want.Command, env.Command)
		}
		var one struct{ Result describeOneResult }
		if err := json.Unmarshal([]byte(out), &one); err != nil {
			t.Fatal(err)
		}
		r := one.Result
		if len(r.Commands) != 1 || !reflect.DeepEqual(r.Commands[0], want) {
			t.Errorf("%s: entry differs from the full contract: %+v", want.Command, r.Commands)
		}
		if !reflect.DeepEqual(r.ExitCodes, full.Result.ExitCodes) || len(r.GlobalFlagNames) != len(full.Result.GlobalFlags) {
			t.Errorf("%s: exit codes or global flags differ", want.Command)
		}
		if len(out)*10 > len(fullOut) {
			t.Errorf("%s: %d bytes is not compact (full: %d)", want.Command, len(out), len(fullOut))
		}
	}
}

func TestDescribeOneQuotedNameAndText(t *testing.T) {
	_, words, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "access", "check", "-o", "json")
	_, quoted, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "access check", "-o", "json")
	if words != quoted {
		t.Error("quoted command name gives a different result")
	}
	code, text, _ := runCLI(t, depsWith(emptyEnv, nil), "describe", "access", "check")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"okt access check <user> <app>", "--policies", "Required scopes: okta.", "With --policies also: okta.policies.read", "Global flags: --"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestDescribeOneUnknownAndGroup(t *testing.T) {
	if h := jsonHint(t, "describe", "user"); !strings.Contains(h, "user get") || strings.Contains(h, "users stale") {
		t.Errorf("group hint = %q", h)
	}
	for _, args := range [][]string{{"describe", "nosuchSECRET"}, {"describe", ""}, {"describe", "user", "get", "SECRET"}} {
		if h := jsonHint(t, args...); strings.Contains(h, "SECRET") || !strings.Contains(h, "okt describe") {
			t.Errorf("%q: hint = %q", args, h)
		}
	}
}
