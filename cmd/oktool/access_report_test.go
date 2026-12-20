package main

import (
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

const orgLine = "Org: https://dev-123.oktapreview.com (OKTA_ORG_URL)\n"

func plainAccess(t *testing.T, r *fakeReader, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"access", "check"}, append(args, "--plain")...)...)
	return code, out
}

func TestAccessReportGolden(t *testing.T) {
	warnMFA := aliceReader()
	warnMFA.factors = nil
	expired := aliceReader()
	expired.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "PASSWORD_EXPIRED"}
	unresolved := groupEvidenceReader(okta.ScopeGroup, []okta.Group{{ID: "00gX"}})
	unresolved.factors["00u2"] = []okta.Factor{{ID: "f1", Status: "ACTIVE"}}
	unknown := aliceReader() // carol: unknown user status, direct assignment
	cases := []struct {
		name string
		r    *fakeReader
		args []string
		code int
		want string
	}{
		{"pass via group", aliceReader(), []string{"bob@example.com", "Slack"}, 0,
			`USER         bob@example.com
APPLICATION  Slack
RESULT       NO_BLOCKERS_FOUND

CHECK               STATUS  DETAILS
User status         PASS    ACTIVE
Application status  PASS    ACTIVE
Assignment          PASS    via group Engineering
MFA factors         PASS    1 active
Policy simulation   SKIP    Not requested

Note: sign-on policies, network zones and device rules are not checked.
`},
		{"blocked and mfa warning", warnMFA, []string{"alice@example.com", "Slack"}, 1,
			`USER         alice@example.com
APPLICATION  Slack
RESULT       BLOCKED

CHECK               STATUS  DETAILS
User status         FAIL    LOCKED_OUT
Application status  PASS    ACTIVE
Assignment          PASS    via group Engineering
MFA factors         WARN    0 active
Policy simulation   SKIP    Not requested

BLOCKERS
  USER_LOCKED_OUT

WARNINGS
  NO_MFA_FACTOR
`},
		{"password expired warns", expired, []string{"bob@example.com", "Slack"}, 0,
			`USER         bob@example.com
APPLICATION  Slack
RESULT       NO_BLOCKERS_FOUND

CHECK               STATUS  DETAILS
User status         WARN    PASSWORD_EXPIRED
Application status  PASS    ACTIVE
Assignment          PASS    via group Engineering
MFA factors         PASS    1 active
Policy simulation   SKIP    Not requested

Note: sign-on policies, network zones and device rules are not checked.

WARNINGS
  USER_PASSWORD_EXPIRED
`},
		{"unknown status inconclusive, direct", unknown, []string{"carol@example.com", "Slack"}, 1,
			`USER         carol@example.com
APPLICATION  Slack
RESULT       INCONCLUSIVE

CHECK               STATUS   DETAILS
User status         UNKNOWN  SOME_FUTURE_STATUS
Application status  PASS     ACTIVE
Assignment          PASS     direct
MFA factors         PASS     1 active
Policy simulation   SKIP     Not requested

INCONCLUSIVE
  USER_STATUS_UNKNOWN
`},
		{"group attribution unresolved", unresolved, []string{"bob@example.com", "Slack"}, 0,
			`USER         bob@example.com
APPLICATION  Slack
RESULT       NO_BLOCKERS_FOUND

CHECK               STATUS  DETAILS
User status         PASS    ACTIVE
Application status  PASS    ACTIVE
Assignment          WARN    via a group (confirmed by Okta; source group not identified)
MFA factors         PASS    1 active
Policy simulation   SKIP    Not requested

Note: sign-on policies, network zones and device rules are not checked.

WARNINGS
  GROUP_ATTRIBUTION_UNRESOLVED
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out := plainAccess(t, c.r, c.args...)
			if code != c.code || out != orgLine+c.want {
				t.Errorf("code %d\n%s\nwant\n%s", code, out, orgLine+c.want)
			}
			if strings.Contains(out, "fix:") || strings.Contains(out, "Findings") {
				t.Errorf("long prose leaked:\n%s", out)
			}
			_, legacy, _ := runCLI(t, depsWith(validEnv, c.r), append([]string{"why"}, append(c.args, "--plain")...)...)
			if legacy != out {
				t.Errorf("why differs from access check:\n%s", legacy)
			}
		})
	}
}

func TestAccessReportSeparatesUnknownAndBlocked(t *testing.T) {
	r := aliceReader()
	r.apps[0].Status = "INACTIVE"
	code, out := plainAccess(t, r, "carol@example.com", "Slack")
	if code != 1 || !strings.Contains(out, "RESULT       BLOCKED\n") ||
		!strings.Contains(out, "Application status  FAIL     INACTIVE\n") ||
		!strings.Contains(out, "BLOCKERS\n  APP_INACTIVE\n\nINCONCLUSIVE\n  USER_STATUS_UNKNOWN\n") {
		t.Fatalf("code %d\n%s", code, out)
	}
	r.apps[0].Status = ""
	code, out = plainAccess(t, r, "bob@example.com", "Slack")
	if code != 1 || !strings.Contains(out, "Application status  UNKNOWN  (not reported)\n") ||
		!strings.Contains(out, "INCONCLUSIVE\n  APP_STATUS_UNKNOWN\n") || strings.Contains(out, "BLOCKERS") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

func TestAccessReportBuiltInIsSkipNotWarning(t *testing.T) {
	r := aliceReader()
	r.apps = append(r.apps, okta.App{ID: "0oaDASH0000000000001", Name: "okta_enduser", Label: "Okta Dashboard", Status: "ACTIVE"})
	code, out := plainAccess(t, r, "bob@example.com", "Okta Dashboard")
	if code != 0 || !strings.Contains(out, "Assignment          SKIP    none (built-in app, no assignment needed)") ||
		strings.Contains(out, "WARNINGS") || strings.Contains(out, "\nBLOCKERS\n") || strings.Contains(out, "BUILT_IN_APP") {
		t.Errorf("code %d\n%s", code, out)
	}
}

func TestAccessReportNotAssignedFails(t *testing.T) {
	r := groupEvidenceReader("", nil)
	code, out := plainAccess(t, r, "bob@example.com", "Slack")
	if code != 1 || !strings.Contains(out, "Assignment          FAIL    none") || !strings.Contains(out, "BLOCKERS\n  NOT_ASSIGNED\n") {
		t.Errorf("code %d\n%s", code, out)
	}
}

func TestAccessReportPoliciesAreNeutralEvidence(t *testing.T) {
	code, out := plainAccess(t, policyReader(), "bob@example.com", "Slack", "--policies")
	if code != 0 || !strings.Contains(out, "Policy simulation   INFO    1 evaluation returned (evidence only, see below)") ||
		!strings.Contains(out, "Policy simulation (evidence only, not an access decision):") ||
		!strings.Contains(out, "Note: not a sign-in guarantee.") {
		t.Errorf("code %d\n%s", code, out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Policy simulation  ") && (strings.Contains(l, " PASS ") || strings.Contains(l, " FAIL ")) {
			t.Errorf("policy row must be neutral: %q", l)
		}
	}
}

func TestAccessReportSanitizesAndStaysAlignedUnderColor(t *testing.T) {
	r := aliceReader()
	r.users["bob@example.com"] = okta.User{ID: "00u2", Login: "bob@example.com", Status: "EVIL\x1b[31m\nSTATUS"}
	code, out := plainAccess(t, r, "bob@example.com", "Slack")
	if code != 1 || strings.Contains(out, "\x1b") || !strings.Contains(out, `"EVIL\x1b[31m\nSTATUS"`) {
		t.Errorf("code %d\n%q", code, out)
	}
	_, styled, _ := runCLI(t, styledDeps(aliceReader(), nil), "access", "check", "alice@example.com", "Slack")
	if got := stripSGR(styled); !strings.Contains(got, "User status         FAIL    LOCKED_OUT\n") || !strings.Contains(styled, "\x1b[31mFAIL\x1b[0m") {
		t.Errorf("styled:\n%q", styled)
	}
	_, plain, _ := runCLI(t, styledDeps(aliceReader(), nil), "access", "check", "alice@example.com", "Slack", "--plain")
	if strings.Contains(plain, "\x1b") {
		t.Errorf("--plain emitted SGR: %q", plain)
	}
}
