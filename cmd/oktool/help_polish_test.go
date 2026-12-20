package main

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Help text names the tool okt. Real identifiers stay: the repository path,
// OKTOOL_PROFILE and the config folder are not tool names.
func TestHelpNamesOktNotOktool(t *testing.T) {
	keep := strings.NewReplacer("repos/yuandrk/okt", "", "OKTOOL_PROFILE", "")
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		texts := []string{c.Short, c.Long, c.Example}
		c.Flags().VisitAll(func(f *pflag.Flag) { texts = append(texts, f.Usage) })
		for _, s := range texts {
			if strings.Contains(keep.Replace(s), "oktool") {
				t.Errorf("%s help names oktool: %q", c.CommandPath(), s)
			}
		}
		if !c.Hidden && (strings.Contains(c.Example, "okt why") || strings.Contains(c.Long, "okt why")) {
			t.Errorf("%s help advertises legacy why", c.CommandPath())
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(newRootCmd(&rootOptions{}))
}

func TestGlobalFlagHelpIsConcise(t *testing.T) {
	root := newRootCmd(&rootOptions{})
	for _, name := range []string{"plain", "api-stats", "max-requests", "max-wait", "profile", "debug", "output"} {
		f := root.PersistentFlags().Lookup(name)
		if f == nil {
			t.Fatalf("missing flag %s", name)
		}
		for _, line := range strings.Split(f.Usage, "\n") {
			if len(line) > 96 {
				t.Errorf("--%s usage line is %d bytes, keep it short: %q", name, len(line), line)
			}
		}
	}
	must := map[string][]string{
		"max-requests": {"REQUEST_BUDGET_EXCEEDED", "exit 2"},
		"max-wait":     {"WAIT_BUDGET_EXCEEDED", "exit 2", "logs failures --follow"},
		"profile":      {"OKTOOL_PROFILE", "OKTA_ORG_URL/OKTA_API_TOKEN"},
	}
	for name, parts := range must {
		u := root.PersistentFlags().Lookup(name).Usage
		for _, p := range parts {
			if !strings.Contains(u, p) {
				t.Errorf("--%s usage lost %q: %q", name, p, u)
			}
		}
	}
}

func TestAccessCheckHelpKeepsConditionalFlag(t *testing.T) {
	_, out, _ := runCLI(t, depsWith(validEnv, &fakeReader{}), "access", "check", "--help")
	for _, p := range []string{"okt access check alice@example.com Slack --policies", "okta.policies.read", "does not change the verdict", "exit 2", "INCONCLUSIVE"} {
		if !strings.Contains(out, p) {
			t.Errorf("access check help lost %q", p)
		}
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "--help")
	if strings.Contains(out, "okt why") || strings.Contains(out, "\n  why ") {
		t.Error("root help must not list legacy why")
	}
}
