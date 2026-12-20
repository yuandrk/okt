package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func appGetReader() *fakeReader {
	r := appMembersReader()
	r.appCfg = map[string]okta.AppConfig{
		slackID: {
			ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE", SignOnMode: "OPENID_CONNECT",
			Created: "2025-01-02T03:04:05Z", ClientID: "cid1", GrantTypes: []string{"authorization_code", "refresh_token"},
			RedirectURIs: []string{"https://a.example.com/cb"}, AccessPolicyID: "rst1abcd2EFGH3ij4k56",
		},
	}
	return r
}

func runAppGet(t *testing.T, r *fakeReader, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"app", "get"}, args...)...)
	return code, out
}

func TestAppGetJSONAndText(t *testing.T) {
	code, out := runAppGet(t, appGetReader(), "Slack", "-o", "json")
	var env struct {
		OK     bool         `json:"ok"`
		Result appGetResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || !env.OK {
		t.Fatalf("%d %v %s", code, err, out)
	}
	a := env.Result.App
	if a.ID != slackID || a.ClientID != "cid1" || len(a.GrantTypes) != 2 || a.AccessPolicyID != "rst1abcd2EFGH3ij4k56" {
		t.Errorf("app: %+v", a)
	}
	if strings.Contains(out, "sso_acs_url") || strings.Contains(out, "last_updated") {
		t.Errorf("unreported fields must be omitted: %s", out)
	}
	code, out = runAppGet(t, appGetReader(), slackID)
	if code != exitOK || !strings.Contains(out, "App: Slack ("+slackID+")") || !strings.Contains(out, "Client ID:") ||
		!strings.Contains(out, "okt app members "+slackID) || strings.Contains(out, "SSO ACS URL") {
		t.Errorf("%d %s", code, out)
	}
}

func TestAppGetErrors(t *testing.T) {
	r := appGetReader()
	r.apps = append(r.apps, okta.App{ID: "0oa1slack20000000002", Label: "slack", Name: "slack2", Status: "ACTIVE"})
	code, out := runAppGet(t, r, "SLACK", "-o", "json")
	if code != exitError || errCode(t, out) != "AMBIGUOUS" {
		t.Errorf("ambiguous: %d %s", code, out)
	}
	code, out = runAppGet(t, appGetReader(), "Nope", "-o", "json")
	if code != exitError || errCode(t, out) != "NOT_FOUND" {
		t.Errorf("not found: %d %s", code, out)
	}
	r = appGetReader()
	code, out = runAppGet(t, r, "  ", "-o", "json")
	if code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("blank: %d %s", code, out)
	}
}

func TestAppGetOutputHasNoSecretsAndTextSanitized(t *testing.T) {
	r := appGetReader()
	r.appCfg[slackID] = okta.AppConfig{ID: slackID, Label: "Slack", Name: "slack", Status: "ACTIVE", ClientID: "cid1"}
	for _, args := range [][]string{{"Slack"}, {"Slack", "-o", "json"}} {
		_, out := runAppGet(t, r, args...)
		for _, s := range []string{"client_secret", "PRIVATE KEY", "password"} {
			if strings.Contains(out, s) {
				t.Errorf("%q in output: %s", s, out)
			}
		}
	}
}

func TestAppShortcut(t *testing.T) {
	for _, ref := range []string{"Slack", slackID} {
		code, out, _ := runCLI(t, depsWith(validEnv, appGetReader()), "app", ref, "-o", "json")
		env := decodeEnvelope(t, out)
		if code != exitOK || env.Command != "app get" {
			t.Errorf("%s: %d %s", ref, code, out)
		}
	}
	// flags before or after the reference
	code, out, _ := runCLI(t, depsWith(validEnv, appGetReader()), "app", "-o", "json", "Slack")
	if code != exitOK || decodeEnvelope(t, out).Command != "app get" {
		t.Errorf("flag first: %d %s", code, out)
	}
	// errors are reported as `app get`
	code, out, _ = runCLI(t, depsWith(validEnv, appGetReader()), "app", "Nope", "-o", "json")
	if code != exitError || decodeEnvelope(t, out).Command != "app get" || errCode(t, out) != "NOT_FOUND" {
		t.Errorf("not found: %d %s", code, out)
	}
	// subcommands win; no args shows help; 2+ args stay USAGE
	code, out, _ = runCLI(t, depsWith(validEnv, appGetReader()), "app", "members", "Slack", "-o", "json")
	if code != exitOK || decodeEnvelope(t, out).Command != "app members" {
		t.Errorf("members: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, appGetReader()), "app")
	if code != exitOK || !strings.Contains(out, "Available Commands") {
		t.Errorf("help: %d %s", code, out)
	}
	code, out, _ = runCLI(t, depsWith(validEnv, appGetReader()), "app", "Slack", "extra", "-o", "json")
	if code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("two args: %d %s", code, out)
	}
}

func TestAppGetDirectIDWrongIDs(t *testing.T) {
	code, out := runAppGet(t, appGetReader(), "0oa1abcd2EFGH3ij4k5L", "-o", "json")
	if code != exitError || errCode(t, out) != "NOT_FOUND" || !strings.Contains(out, "okt apps --search") {
		t.Errorf("unknown: %d %s", code, out)
	}
	r := appGetReader()
	r.appCfg[slackID] = okta.AppConfig{ID: "0oa1other000000000003", Label: "Slack"}
	if code, out := runAppGet(t, r, slackID, "-o", "json"); code != exitError || !strings.Contains(out, "mismatch") {
		t.Errorf("mismatch: %d %s", code, out)
	}
}
