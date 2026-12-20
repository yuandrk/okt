package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

// legacy and canonical differ only in the command name; everything else must
// be identical. Normalise the one expected difference in JSON.
func asCanonical(s string) string {
	return strings.Replace(s, `"command": "why"`, `"command": "access check"`, 1)
}

func TestAccessCheckMatchesWhyOnSyntheticReaders(t *testing.T) {
	notFound := func() *fakeReader { r := aliceReader(); r.err = okta.ErrNotFound; return r }
	apiErr := func() *fakeReader { r := aliceReader(); r.err = errors.New("boom"); return r }
	cases := []struct {
		name   string
		reader func() *fakeReader
		args   []string
		code   int
	}{
		{"blocked via group", aliceReader, []string{"alice@example.com", "Slack"}, exitProblem},
		{"no blockers", aliceReader, []string{"bob@example.com", "Slack"}, exitOK},
		{"direct", aliceReader, []string{"carol@example.com", "Slack"}, exitProblem},
		{"unknown user", aliceReader, []string{"nobody@example.com", "Slack"}, exitError},
		{"unknown app", aliceReader, []string{"alice@example.com", "No such app"}, exitError},
		{"blank user", aliceReader, []string{" ", "Slack"}, exitError},
		{"not found", notFound, []string{"alice@example.com", "Slack"}, exitError},
		{"api error", apiErr, []string{"alice@example.com", "Slack"}, exitError},
		{"policies", policyReader, []string{"bob@example.com", "Slack", "--policies"}, exitOK},
		{"policies blocked", policyReader, []string{"alice@example.com", "Slack", "--policies"}, exitProblem},
	}
	for _, c := range cases {
		for _, format := range []string{"json", "text", "tree", "mermaid"} {
			t.Run(c.name+"/"+format, func(t *testing.T) {
				if format != "json" && format != "text" && strings.Contains(strings.Join(c.args, " "), "--policies") {
					t.Skip("--policies supports only text and json (usage error is covered below)")
				}
				args := append(append([]string(nil), c.args...), "-o", format)
				rOld, rNew := c.reader(), c.reader()
				codeOld, outOld, errOld := runCLI(t, depsWith(validEnv, rOld), append([]string{"why"}, args...)...)
				codeNew, outNew, errNew := runCLI(t, depsWith(validEnv, rNew), append([]string{"access", "check"}, args...)...)
				if codeOld != codeNew || codeOld != c.code {
					t.Fatalf("exit why=%d access check=%d want %d\n%s\n%s", codeOld, codeNew, c.code, outOld, outNew)
				}
				if format == "json" {
					outOld = asCanonical(outOld)
				}
				if outOld != outNew || errOld != errNew {
					t.Errorf("output differs\nwhy:\n%s\n%s\naccess check:\n%s\n%s", outOld, errOld, outNew, errNew)
				}
				if len(rOld.simQueries) != len(rNew.simQueries) || !reflect.DeepEqual(rOld.simQueries, rNew.simQueries) {
					t.Errorf("simulation requests differ: %v vs %v", rOld.simQueries, rNew.simQueries)
				}
			})
		}
	}
}

func TestAccessCheckPoliciesErrorsMatchWhy(t *testing.T) {
	simFail := func() *fakeReader { r := policyReader(); r.simErr = errors.New("sim down"); return r }
	for _, c := range []struct {
		name   string
		reader func() *fakeReader
		args   []string
	}{
		{"simulation fails", simFail, []string{"bob@example.com", "Slack", "--policies", "-o", "json"}},
		{"mermaid refused", policyReader, []string{"bob@example.com", "Slack", "--policies", "-o", "mermaid"}},
		{"tree refused", policyReader, []string{"bob@example.com", "Slack", "--policies", "-o", "tree"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rOld, rNew := c.reader(), c.reader()
			codeOld, outOld, errOld := runCLI(t, depsWith(validEnv, rOld), append([]string{"why"}, c.args...)...)
			codeNew, outNew, errNew := runCLI(t, depsWith(validEnv, rNew), append([]string{"access", "check"}, c.args...)...)
			if codeOld != exitError || codeOld != codeNew || asCanonical(outOld) != outNew || errOld != errNew || len(rOld.simQueries) != len(rNew.simQueries) {
				t.Errorf("why: %d %q %q sims=%d\naccess check: %d %q %q sims=%d", codeOld, outOld, errOld, len(rOld.simQueries), codeNew, outNew, errNew, len(rNew.simQueries))
			}
		})
	}
}

func TestAccessCheckJSONCommandNameOnSuccessAndErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"access", "check", "bob@example.com", "Slack", "-o", "json"}, "access check"},
		{[]string{"access", "check", "alice@example.com", "Slack", "-o", "json"}, "access check"},
		{[]string{"access", "check", "nobody@example.com", "Slack", "-o", "json"}, "access check"},
		{[]string{"access", "check", "only-one", "-o", "json"}, "access check"}, // usage error
		{[]string{"why", "bob@example.com", "Slack", "-o", "json"}, "why"},
		{[]string{"why", "nobody@example.com", "Slack", "-o", "json"}, "why"},
		{[]string{"why", "only-one", "-o", "json"}, "why"},
	} {
		_, out, _ := runCLI(t, depsWith(validEnv, aliceReader()), tc.args...)
		if env := decodeEnvelope(t, out); env.Command != tc.want {
			t.Errorf("%v: command = %q, want %q", tc.args, env.Command, tc.want)
		}
	}
}

func TestAccessCheckAndWhyPoliciesCostTheSameRequests(t *testing.T) {
	var results []costResult
	for _, prefix := range [][]string{{"why"}, {"access", "check"}} {
		args := append(prefix, "alice@example.com", "Slack", "--policies", "-o", "json")
		got := measureCost(t, costCase{name: strings.Join(prefix, " "), args: args})
		if got.Exit != exitProblem || got.Total != 7 || got.ByEndpoint["POST /api/v1/policies/simulate"] != 1 {
			t.Fatalf("unexpected simulation cost: %+v", got)
		}
		results = append(results, got)
	}
	if results[0].Exit != results[1].Exit || results[0].Total != results[1].Total || !reflect.DeepEqual(results[0].ByEndpoint, results[1].ByEndpoint) {
		t.Errorf("why %+v vs access check %+v", results[0], results[1])
	}
}

func TestAccessCheckPoliciesScopeAndCredentialsMatchWhy(t *testing.T) {
	run := func(args ...string) (int, string, string, int, int) {
		r := policyReader()
		e := newSessionEnv(t, r, auth.Scopes) // no okta.policies.read
		code, out, errOut := runCLI(t, e.d, args...)
		return code, out, errOut, len(e.tokens), len(r.simQueries)
	}
	c1, _, e1, t1, s1 := run("why", "bob@example.com", "Slack", "--policies", "-o", "json")
	c2, o2, e2, t2, s2 := run("access", "check", "bob@example.com", "Slack", "--policies", "-o", "json")
	if c1 != exitError || c1 != c2 || e1 != e2 || t1 != 0 || t2 != 0 || s1 != 0 || s2 != 0 {
		t.Fatalf("%d %d %q %q %d %d", c1, c2, e1, e2, t1, t2)
	}
	if !strings.Contains(o2, "okta.policies.read") || !strings.Contains(o2, "access check --policies") && !strings.Contains(o2, "--add-scope okta.policies.read") {
		t.Errorf("missing-scope error for access check: %s", o2)
	}
	if strings.Contains(o2, `"command": "why"`) {
		t.Errorf("access check error carries the legacy command name: %s", o2)
	}
	// Opted-in session: one simulation and one token each.
	for _, args := range [][]string{{"why"}, {"access", "check"}} {
		r := policyReader()
		e := policyEnv(t, r, auth.PolicyScopes)
		code, _, _ := runCLI(t, e.d, append(args, "bob@example.com", "Slack", "--policies", "-o", "json")...)
		if code != exitOK || len(r.simQueries) != 1 || len(e.tokens) != 1 {
			t.Errorf("%v: code=%d sims=%d tokens=%d", args, code, len(r.simQueries), len(e.tokens))
		}
	}
}

func TestAccessParentRequiresSubcommandInJSON(t *testing.T) {
	code, out, _ := runCLI(t, deps{}, "access", "-o", "json")
	if code != exitError || decodeEnvelope(t, out).Command != "access" || errCode(t, out) != codeUsage {
		t.Fatalf("access without subcommand: %d %s", code, out)
	}
}

func TestWhyIsHiddenButInTheMachineContract(t *testing.T) {
	root := newRootCmd(&rootOptions{})
	help := root.UsageString()
	if strings.Contains(help, "\n  why ") || !strings.Contains(help, "access") {
		t.Errorf("root help:\n%s", help)
	}
	why, _, err := root.Find([]string{"why"})
	if err != nil || !why.Hidden {
		t.Fatalf("why hidden=%v err=%v", why != nil && why.Hidden, err)
	}
	check, _, err := root.Find([]string{"access", "check"})
	if err != nil || check.Hidden {
		t.Fatalf("access check missing or hidden: %v", err)
	}
	if !strings.Contains(check.Example, "okt access check") || strings.Contains(check.Long+check.Example, "okt why") {
		t.Errorf("access check help mentions the legacy name:\n%s\n%s", check.Long, check.Example)
	}
	// One handler: same flags, same RunE shape (built by the same function).
	if !reflect.DeepEqual(flagNames(why), flagNames(check)) {
		t.Errorf("flags differ: %v vs %v", flagNames(why), flagNames(check))
	}
	d := buildDescribe(root)
	seen := map[string]commandSpec{}
	for _, c := range d.Commands {
		seen[c.Command] = c
	}
	for _, name := range []string{"why", "access check"} {
		c, ok := seen[name]
		if !ok {
			t.Fatalf("describe lacks %q", name)
		}
		if strings.Join(c.RequiredScopes, ",") != "okta.users.read,okta.apps.read" || len(c.ConditionalScopes) != 1 || c.ConditionalScopes[0].Flag != "policies" {
			t.Errorf("%s scopes: %+v", name, c)
		}
	}
	if _, ok := seen["access"]; ok {
		t.Error("the help-only parent must not be in the inventory")
	}
	// Completion offers the canonical path and not the hidden legacy name.
	_, out, _ := runCLI(t, deps{}, "__complete", "")
	if strings.Contains(out, "why\t") || !strings.Contains(out, "access\t") {
		t.Errorf("completion:\n%s", out)
	}
	_, out, _ = runCLI(t, deps{}, "__complete", "access", "")
	if !strings.Contains(out, "check\t") {
		t.Errorf("completion under access:\n%s", out)
	}
}

func flagNames(c *cobra.Command) []string {
	var out []string
	c.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) { out = append(out, f.Name+"="+f.DefValue+"|"+f.Usage) })
	return out
}
