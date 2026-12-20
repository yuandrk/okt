package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

const slackLink = "https://dev-123.oktapreview.com/home/slack/" + slackID + "/aln1"

func appLinkReader(l okta.AppLinks) *fakeReader {
	r := appMembersReader()
	l.ID = slackID
	r.appLinks = map[string]okta.AppLinks{slackID: l}
	return r
}

func runAppLink(t *testing.T, r *fakeReader, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"app", "link"}, args...)...)
	return code, out
}

func TestAppLinkJSONAndText(t *testing.T) {
	r := appLinkReader(okta.AppLinks{Links: []okta.AppLink{{Name: "Slack", Href: slackLink, OrgHost: true}}, LinksDropped: 1})
	code, out := runAppLink(t, r, "Slack", "-o", "json")
	var env struct {
		OK     bool          `json:"ok"`
		Result appLinkResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || !env.OK {
		t.Fatalf("%d %v %s", code, err, out)
	}
	res := env.Result
	if res.App.ID != slackID || len(res.Links) != 1 || res.Links[0].Href != slackLink || res.LinksDropped != 1 || res.Note != "" {
		t.Errorf("result: %+v", res)
	}
	code, out = runAppLink(t, r, slackID)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != exitOK || len(lines) < 3 || !strings.HasPrefix(lines[0], "Org: ") || lines[1] != slackLink || !strings.Contains(lines[2], "1 link(s) dropped") {
		t.Errorf("single link text: %d %q", code, out)
	}
	r = appLinkReader(okta.AppLinks{Links: []okta.AppLink{{Name: "A", Href: slackLink, OrgHost: true}, {Name: "B", Href: "https://login.corp.com/x"}}})
	_, out = runAppLink(t, r, "Slack")
	if !strings.Contains(out, "A  "+slackLink+"\n") || !strings.Contains(out, "B  https://login.corp.com/x  (host differs from the org URL") {
		t.Errorf("multi text: %q", out)
	}
}

func TestAppLinkEmpty(t *testing.T) {
	r := appLinkReader(okta.AppLinks{})
	code, out := runAppLink(t, r, "Slack", "-o", "json")
	if code != exitOK || !strings.Contains(out, `"links": []`) || !strings.Contains(out, "no end-user launch links") {
		t.Errorf("%d %s", code, out)
	}
	code, out = runAppLink(t, r, "Slack")
	if code != exitOK || !strings.Contains(out, "no end-user launch links") {
		t.Errorf("%d %s", code, out)
	}
}

func TestAppLinkErrorsAndAppGetUnchanged(t *testing.T) {
	r := appLinkReader(okta.AppLinks{})
	r.apps = append(r.apps, okta.App{ID: "0oa1slack20000000002", Label: "slack", Name: "slack2", Status: "ACTIVE"})
	if code, out := runAppLink(t, r, "SLACK", "-o", "json"); code != exitError || errCode(t, out) != "AMBIGUOUS" {
		t.Errorf("ambiguous: %d %s", code, out)
	}
	if code, out := runAppLink(t, appLinkReader(okta.AppLinks{}), "Nope", "-o", "json"); code != exitError || errCode(t, out) != "NOT_FOUND" {
		t.Errorf("not found: %d %s", code, out)
	}
	if code, out := runAppLink(t, appLinkReader(okta.AppLinks{}), " ", "-o", "json"); code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("blank: %d %s", code, out)
	}
	if code, out := runAppLink(t, appLinkReader(okta.AppLinks{}), "-o", "json"); code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("no arg: %d %s", code, out)
	}
	_, out := runAppGet(t, appGetReader(), "Slack", "-o", "json")
	if strings.Contains(out, "links") {
		t.Errorf("app get must not gain link fields: %s", out)
	}
}

func TestAppLinkCustomDomainSingleNoteOnStderr(t *testing.T) {
	r := appLinkReader(okta.AppLinks{Links: []okta.AppLink{{Name: "Slack", Href: "https://login.corp.com/x"}}})
	code, out, errOut := runCLI(t, depsWith(validEnv, r), "app", "link", "Slack")
	if code != exitOK || !strings.Contains(out, "\nhttps://login.corp.com/x\n") || strings.Contains(out, "differs") || !strings.Contains(errOut, "host differs from the org URL") {
		t.Errorf("%d out=%q err=%q", code, out, errOut)
	}
	_, out = runAppLink(t, r, "Slack", "-o", "json")
	if !strings.Contains(out, `"org_host": false`) {
		t.Errorf("org_host missing: %s", out)
	}
}

func TestAppLinkAllDroppedNote(t *testing.T) {
	r := appLinkReader(okta.AppLinks{LinksDropped: 2})
	code, out := runAppLink(t, r, "Slack", "-o", "json")
	if code != exitOK || !strings.Contains(out, "2 link(s) were dropped as malformed (not https or invalid URL)") || strings.Contains(out, "no end-user launch links") {
		t.Errorf("%d %s", code, out)
	}
	_, out = runAppLink(t, r, "Slack")
	if !strings.Contains(out, "2 link(s) were dropped as malformed") || strings.Contains(out, "no end-user launch links") {
		t.Errorf("text: %s", out)
	}
}

func TestAppLinkDirectIDMatchesLabelAndRejectsWrongIDs(t *testing.T) {
	r := appLinkReader(okta.AppLinks{Links: []okta.AppLink{{Name: "Slack", Href: slackLink, OrgHost: true}}})
	_, byLabel := runAppLink(t, r, "Slack", "-o", "json")
	_, byID := runAppLink(t, r, slackID, "-o", "json")
	if !reflect.DeepEqual(decodeEnvelope(t, byLabel).Result, decodeEnvelope(t, byID).Result) {
		t.Errorf("label vs id differ:\n%s\n%s", byLabel, byID)
	}
	var env struct{ Result appLinkResult }
	if err := json.Unmarshal([]byte(byID), &env); err != nil || env.Result.App.Label != "Slack" || env.Result.App.Status != "ACTIVE" {
		t.Errorf("metadata missing: %s", byID)
	}
	// unknown ID: not found with the app hint; returned ID differs: mismatch.
	code, out := runAppLink(t, r, "0oa1abcd2EFGH3ij4k5L", "-o", "json")
	if code != exitError || errCode(t, out) != "NOT_FOUND" || !strings.Contains(out, "okt apps --search") {
		t.Errorf("unknown: %d %s", code, out)
	}
	r.appLinks[slackID] = okta.AppLinks{ID: "0oa1other000000000003"}
	if code, out := runAppLink(t, r, slackID, "-o", "json"); code != exitError || !strings.Contains(out, "mismatch") {
		t.Errorf("mismatch: %d %s", code, out)
	}
	if code, out := runAppLink(t, r, "0oa1abcd2EFGH3ij4k5/", "-o", "json"); code != exitError || errCode(t, out) != "USAGE" {
		t.Errorf("invalid: %d %s", code, out)
	}
}
