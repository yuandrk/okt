package main

import (
	"strings"

	"github.com/spf13/cobra"
)

// usageHint builds the hint of a USAGE error from the command that was
// executed: its own syntax and one genuine example. Both come from the command
// tree, never from the user's input, so nothing typed is reflected back.
func usageHint(c *cobra.Command) string {
	if c == nil || !c.HasParent() {
		return "Usage: okt <command> [flags]; Example: okt --help"
	}
	use, path := c.UseLine(), c.CommandPath()
	if path == "okt why" {
		// Hidden legacy alias: show the supported name, like its examples do.
		use = strings.Replace(use, path, "okt access check", 1)
		path = "okt access check"
	}
	example := path + " --help"
	for _, ex := range splitExamples(c.Example) {
		if ex == path || strings.HasPrefix(ex, path+" ") {
			example = ex
			break
		}
	}
	return "Usage: " + use + "; Example: " + example
}
