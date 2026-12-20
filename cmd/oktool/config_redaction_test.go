package main

import (
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/config"
)

// A rejected org URL must not be echoed on any CLI output path.
func TestInvalidOrgURLIsRedacted(t *testing.T) {
	const (
		userMark  = "SYNTH-USERINFO"
		passMark  = "SYNTH-PASSWORD"
		pathMark  = "SYNTH-PATH"
		queryMark = "SYNTH-QUERY"
		fragMark  = "SYNTH-FRAGMENT"
		badMark   = "SYNTH-MALFORMED"
	)
	inputs := map[string]string{
		"userinfo":  "https://" + userMark + ":" + passMark + "@dev-123.okta.com",
		"path":      "https://dev-123.okta.com/" + pathMark,
		"query":     "https://dev-123.okta.com/?q=" + queryMark,
		"fragment":  "https://dev-123.okta.com/#" + fragMark,
		"malformed": "https://dev " + badMark + ".okta.com",
	}
	marks := []string{userMark, passMark, pathMark, queryMark, fragMark, badMark}

	for name, raw := range inputs {
		getenv := func(k string) string {
			switch k {
			case config.EnvOrgURL:
				return raw
			case config.EnvAPIToken:
				return "test-token-not-real"
			}
			return ""
		}
		for _, mode := range []string{"text", "json"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				code, stdout, stderr := runCLI(t, depsWith(getenv, nil), "config", "-o", mode)
				if code != exitError {
					t.Errorf("exit code = %d, want %d", code, exitError)
				}
				for _, m := range marks {
					if strings.Contains(stdout, m) || strings.Contains(stderr, m) {
						t.Errorf("output leaks %q\nstdout: %s\nstderr: %s", m, stdout, stderr)
					}
				}
				if mode == "json" {
					if stderr != "" {
						t.Errorf("JSON mode wrote to stderr: %s", stderr)
					}
					env := decodeEnvelope(t, stdout)
					if env.OK || env.Error == nil || env.Error.Code != codeInvalidConfig {
						t.Errorf("want ok=false code %s, got %+v", codeInvalidConfig, env)
					}
				} else if stderr == "" {
					t.Error("text mode wrote no diagnostic to stderr")
				}
			})
		}
	}
}
