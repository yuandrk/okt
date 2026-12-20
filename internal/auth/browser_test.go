package auth

import (
	"runtime"
	"testing"
)

func TestLauncherDarwinUsesAbsoluteOpen(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin only")
	}
	cmd, ok := launcher("https://dev-1.okta.com/x")
	if !ok || cmd.Path != "/usr/bin/open" || len(cmd.Args) != 2 || cmd.Args[1] != "https://dev-1.okta.com/x" {
		t.Fatalf("%v %v", cmd, ok)
	}
}
