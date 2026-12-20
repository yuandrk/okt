package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The command is `okt`; a backticked `oktool <command>` (even wrapped over a
// line break) is a stale example.
func TestDocsNameNoOktoolCommands(t *testing.T) {
	files, _ := filepath.Glob("../../docs/*.md")
	files = append(files, "../../README.md", "../../skills/oktool/SKILL.md")
	re := regexp.MustCompile("`(?:[^`]*[^`/\\w.-])?oktool\\s+(config|init|login|logout|doctor|whoami|why|user|users|app|group|logs|admins|event|open|describe)\\b[^`]*`")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllString(string(b), -1) {
			t.Errorf("%s: stale command name in %q", f, m)
		}
	}
}
