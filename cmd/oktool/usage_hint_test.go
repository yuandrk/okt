package main

import (
	"strings"
	"testing"
)

func usageCase(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	code, out, errOut := runCLI(t, depsWith(emptyEnv, nil), args...)
	if code != exitError {
		t.Fatalf("%v: exit = %d, want %d", args, code, exitError)
	}
	return out, errOut
}

func jsonHint(t *testing.T, args ...string) string {
	t.Helper()
	out, _ := usageCase(t, append(args, "-o", "json")...)
	env := decodeEnvelope(t, out)
	if env.Error == nil || env.Error.Code != codeUsage {
		t.Fatalf("%v: error = %+v", args, env.Error)
	}
	return env.Error.Hint
}

func TestUsageHintNestedWrongArguments(t *testing.T) {
	h := jsonHint(t, "user", "get")
	for _, want := range []string{"Usage: okt user get", "Example: okt user get alice@example.com"} {
		if !strings.Contains(h, want) {
			t.Errorf("hint %q lacks %q", h, want)
		}
	}
	if strings.Contains(h, "describe") {
		t.Errorf("hint still points at describe: %q", h)
	}
	if h := jsonHint(t, "access", "check", "only-one"); !strings.Contains(h, "Usage: okt access check") || !strings.Contains(h, "Example: okt access check alice@example.com Slack") {
		t.Errorf("access check hint = %q", h)
	}
}

func TestUsageHintBadFlagAndNoReflection(t *testing.T) {
	h := jsonHint(t, "user", "get", "--bogus-SECRETFLAG")
	if !strings.Contains(h, "Usage: okt user get") || strings.Contains(h, "SECRETFLAG") {
		t.Errorf("hint = %q", h)
	}
	h = jsonHint(t, "nosuchSECRET")
	if strings.Contains(h, "SECRET") || !strings.Contains(h, "Usage: okt") || !strings.Contains(h, "Example:") {
		t.Errorf("root fallback hint = %q", h)
	}
}

func TestUsageHintTextStderr(t *testing.T) {
	_, errOut := usageCase(t, "user", "get")
	if !strings.Contains(errOut, "Hint: Usage: okt user get") || !strings.Contains(errOut, "Example: okt user get ") || strings.Contains(errOut, "describe") {
		t.Errorf("stderr = %q", errOut)
	}
}

func TestUsageHintHelpFallback(t *testing.T) {
	root := newRootCmd(&rootOptions{})
	c, _, err := root.Find([]string{"describe"})
	if err != nil {
		t.Fatal(err)
	}
	c.Example = ""
	if h := usageHint(c); !strings.HasSuffix(h, "Example: okt describe --help") {
		t.Errorf("fallback hint = %q", h)
	}
	if h := usageHint(nil); !strings.Contains(h, "okt --help") {
		t.Errorf("nil hint = %q", h)
	}
}

func TestUsageHintSnapshotRoutingAndNonUsage(t *testing.T) {
	out, stderr := usageCase(t, "group", "members", "--snapshot", "-o", "json")
	if out != "" || !strings.Contains(stderr, "Error [USAGE]") {
		t.Errorf("snapshot routing changed: stdout=%q stderr=%q", out, stderr)
	}
	if got := hintFor(codeNotFound); strings.Contains(got, "Usage:") {
		t.Errorf("non-USAGE hint altered: %q", got)
	}
}
