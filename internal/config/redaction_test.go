package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The canary is synthetic; it only has to be unmistakable in output.
const tokenCanary = "SYNTH-SSWS-CANARY-7f3a91c2"

// Every formatting verb and wrapper a caller might use on a Config must hide
// the token while still showing the (non-secret) org URL.
func TestConfigFormattersNeverPrintToken(t *testing.T) {
	cfg := Config{OrgURL: "https://dev-123.okta.com", Token: tokenCanary}
	type wrapper struct {
		Name string
		Cfg  Config
		Ptr  *Config
	}
	values := map[string]any{
		"value":   cfg,
		"pointer": &cfg,
		"struct":  wrapper{Name: "w", Cfg: cfg, Ptr: &cfg},
		"slice":   []Config{cfg},
		"map":     map[string]Config{"k": cfg},
		"any":     any(cfg),
	}
	// Only these verbs are asserted; others (such as %d) are not covered.
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x"}
	for name, v := range values {
		for _, verb := range verbs {
			t.Run(name+"/"+verb, func(t *testing.T) {
				got := fmt.Sprintf(verb, v)
				if strings.Contains(got, tokenCanary) {
					t.Errorf("%s leaks the token: %s", verb, got)
				}
				// %x of a string would hex-encode the token; catch that too.
				if strings.Contains(strings.ToLower(got), fmt.Sprintf("%x", tokenCanary)) {
					t.Errorf("%s leaks the hex-encoded token: %s", verb, got)
				}
			})
		}
	}
	for _, got := range []string{
		fmt.Sprint(cfg), fmt.Sprintln(cfg), cfg.String(), cfg.GoString(),
		fmt.Errorf("wrapped: %v", cfg).Error(),
		fmt.Errorf("wrapped: %w", fmt.Errorf("%+v", cfg)).Error(),
		errors.Join(fmt.Errorf("%#v", cfg)).Error(),
	} {
		if strings.Contains(got, tokenCanary) {
			t.Errorf("leaks the token: %s", got)
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, cfg); !strings.Contains(got, cfg.OrgURL) {
			t.Errorf("%s should still show the org URL, got %s", verb, got)
		}
	}
}

func TestConfigFormattersMarkMissingAndPresentTokens(t *testing.T) {
	present := Config{OrgURL: "https://dev-123.okta.com", Token: tokenCanary}
	missing := Config{OrgURL: "https://dev-123.okta.com"}
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, present); !strings.Contains(got, "<redacted>") {
			t.Errorf("%s of a set token should say <redacted>: %s", verb, got)
		}
		if got := fmt.Sprintf(verb, missing); !strings.Contains(got, "<missing>") {
			t.Errorf("%s of an empty token should say <missing>: %s", verb, got)
		}
	}
}

// A Config that came out of Load (the normal path) is covered as well, so a
// future change to Load cannot reintroduce the token into the value's text.
func TestLoadedConfigFormattersNeverPrintToken(t *testing.T) {
	cfg, err := Load(envMap(map[string]string{
		EnvOrgURL:   "https://dev-123.okta.com/",
		EnvAPIToken: "  " + tokenCanary + "  ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != tokenCanary {
		t.Fatalf("Load did not keep the token for use: %q", cfg.Token)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, cfg); strings.Contains(got, tokenCanary) {
			t.Errorf("%s leaks the token: %s", verb, got)
		}
	}
}
