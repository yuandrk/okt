package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func adminsReader() *fakeReader {
	return &fakeReader{adminList: []okta.Admin{
		{ID: "00u2", Login: "bob@example.com", Status: "ACTIVE", Roles: nil},
		{ID: "00u1", Login: "alice@example.com", Status: "ACTIVE", Roles: []okta.AdminRole{
			{Type: "SUPER_ADMIN", Label: "Super Administrator", AssignmentType: okta.ScopeUser},
			{Type: "CUSTOM", Label: "Auditors", AssignmentType: okta.ScopeGroup, RoleID: "cr0abc"},
		}},
	}}
}

type adminsEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		Admins    []okta.Admin `json:"admins"`
		Truncated bool         `json:"truncated"`
	} `json:"result"`
}

func runAdmins(t *testing.T, r *fakeReader, args ...string) (int, adminsEnv, string) {
	t.Helper()
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"admins"}, args...)...)
	var env adminsEnv
	if code == exitOK {
		if err := json.Unmarshal([]byte(stdout), &env); err != nil {
			t.Fatalf("decode: %v\n%s", err, stdout)
		}
	}
	return code, env, stdout
}

func TestAdminsJSON(t *testing.T) {
	r := adminsReader()
	code, env, out := runAdmins(t, r, "-o", "json")
	if code != exitOK || !env.OK || len(env.Result.Admins) != 2 || env.Result.Truncated {
		t.Fatalf("code=%d %s", code, out)
	}
	if len(r.adminMax) != 1 || r.adminMax[0] != defaultAdminsLimit {
		t.Errorf("limit: %v", r.adminMax)
	}
	// Roles are never null, even for a user without listed roles.
	if !strings.Contains(compactJSON(out), `"roles":[]`) || strings.Contains(compactJSON(out), `"roles":null`) {
		t.Errorf("roles must be []: %s", out)
	}
	if !strings.Contains(compactJSON(out), `"role_id":"cr0abc"`) {
		t.Errorf("custom role id missing: %s", out)
	}
}

func TestAdminsTruncationAndLimit(t *testing.T) {
	r := adminsReader()
	_, env, _ := runAdmins(t, r, "--limit", "1", "-o", "json")
	if !env.Result.Truncated || len(env.Result.Admins) != 1 || r.adminMax[0] != 1 {
		t.Errorf("%+v %v", env.Result, r.adminMax)
	}
	if code, _, _ := runAdmins(t, adminsReader(), "--limit", "200", "-o", "json"); code != exitOK {
		t.Error("limit 200 must be accepted")
	}
	for _, l := range []string{"0", "-1", "201"} {
		r := adminsReader()
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "admins", "--limit", l, "-o", "json")
		if code != exitError || errCode(t, stdout) != codeUsage || len(r.adminMax) != 0 {
			t.Errorf("limit %s: code=%d %s", l, code, stdout)
		}
	}
	code, stdout, _ := runCLI(t, depsWith(validEnv, adminsReader()), "admins", "extra", "-o", "json")
	if code != exitError || errCode(t, stdout) != codeUsage {
		t.Errorf("positional: code=%d %s", code, stdout)
	}
}

func TestAdminsErrorsHaveNoResult(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{fmt.Errorf("list admins: %w", okta.ErrForbidden), codeForbidden},
		{fmt.Errorf("list admins: %w", okta.ErrAPI), codeOktaAPI},
	} {
		r := adminsReader()
		r.adminErr = tc.err
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), "admins", "-o", "json")
		if code != exitError || errCode(t, stdout) != tc.code || !strings.Contains(compactJSON(stdout), `"result":null`) {
			t.Errorf("%v: code=%d %s", tc.err, code, stdout)
		}
	}
}

func TestAdminsText(t *testing.T) {
	r := adminsReader()
	r.adminList = r.adminList[1:]
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "admins", "--limit", "1", "-o", "text")
	if code != exitOK || !strings.Contains(stdout, "alice@example.com") || !strings.Contains(stdout, "SUPER_ADMIN/USER") ||
		!strings.Contains(stdout, "CUSTOM(Auditors)/GROUP") || strings.Contains(stdout, "Truncated") {
		t.Errorf("code=%d\n%s", code, stdout)
	}
	r2 := adminsReader()
	_, stdout, _ = runCLI(t, depsWith(validEnv, r2), "admins", "--limit", "1", "-o", "text")
	if !strings.Contains(stdout, "Truncated") {
		t.Errorf("truncation note missing:\n%s", stdout)
	}
}

func TestAdminsCaveatInHelpDescribeAndText(t *testing.T) {
	cmd := newAdminsCmd(&rootOptions{deps: depsWith(emptyEnv, nil)})
	for _, want := range []string{"may be incomplete", "via a group", "service", "not\nproof"} {
		if !strings.Contains(cmd.Long, want) {
			t.Errorf("Long lacks %q", want)
		}
	}
	if !strings.Contains(cmd.Short, "may be incomplete") {
		t.Errorf("Short (describe summary) lacks the caveat: %q", cmd.Short)
	}
	_, stdout, _ := runCLI(t, depsWith(validEnv, adminsReader()), "admins", "-o", "text")
	if !strings.Contains(stdout, "may be incomplete") {
		t.Errorf("text lacks the caveat:\n%s", stdout)
	}
}

func TestAdminsTextCustomRoleWithEmptyLabel(t *testing.T) {
	r := &fakeReader{adminList: []okta.Admin{{ID: "00u1", Login: "a@example.com", Status: "ACTIVE",
		Roles: []okta.AdminRole{{Type: "CUSTOM", AssignmentType: okta.ScopeGroup, RoleID: "cr0abc"}}}}}
	_, stdout, _ := runCLI(t, depsWith(validEnv, r), "admins", "-o", "text")
	if !strings.Contains(stdout, "CUSTOM/GROUP") || strings.Contains(stdout, "()") {
		t.Errorf("empty custom label:\n%s", stdout)
	}
}
