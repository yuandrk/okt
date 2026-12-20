package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandNameIsOkt(t *testing.T) {
	code, out, _ := runCLI(t, depsWith(validEnv, &fakeReader{}), "--version")
	if code != exitOK || strings.TrimSpace(out) != "okt version "+version {
		t.Errorf("version: %d %q", code, out)
	}
	root := newRootCmd(&rootOptions{})
	if root.Use != "okt" || root.Name() != "okt" {
		t.Errorf("root name = %q", root.Use)
	}
	_, out, _ = runCLI(t, depsWith(validEnv, &fakeReader{}), "describe", "-o", "json")
	env := decodeEnvelope(t, out)
	res, _ := env.Result.(map[string]any)
	if res["tool"] != "okt" {
		t.Errorf("describe tool = %v", res["tool"])
	}
	for _, c := range res["commands"].([]any) {
		u := c.(map[string]any)["usage"].(string)
		if !strings.HasPrefix(u, "okt ") {
			t.Errorf("usage %q must start with okt", u)
		}
	}
}

func TestHintsNameOkt(t *testing.T) {
	_, _, stderr := runCLI(t, depsWith(func(string) string { return "" }, &fakeReader{}), "user", "get", "alice")
	if !strings.Contains(stderr, "okt init") || strings.Contains(stderr, "oktool ") {
		t.Errorf("hint must say okt: %q", stderr)
	}
	for _, e := range errorSpecs {
		if strings.Contains(e.Hint, "oktool ") {
			t.Errorf("catalog hint names oktool: %q", e.Hint)
		}
	}
}

// Existing saved profiles and sessions live under the old name: the config
// directory stays <UserConfigDir>/oktool.
func TestConfigDirKeepsOktoolName(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("HOME", base)
	d := realAuthDeps()
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Skip("no user config dir")
	}
	if d.configDir != filepath.Join(dir, "oktool") {
		t.Errorf("configDir = %q, want %q", d.configDir, filepath.Join(dir, "oktool"))
	}
}
