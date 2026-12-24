package main

import (
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/okta"
)

func deviceAccessWorld() *fakeReader {
	return &fakeReader{
		users: map[string]okta.User{"alice@example.com": {ID: changesUserID, Login: "alice@example.com", Status: "ACTIVE"}},
		deviceEvents: okta.DeviceAccessEvents{Truncated: true, Events: []okta.DeviceAccessEvent{
			{EventID: "ev-1", Published: "2026-05-02T10:00:00Z", EventType: "device.platform_sso.authentication", Area: "PLATFORM_SSO",
				Action: "AUTHENTICATE", Outcome: "FAILURE", Reason: "INVALID_CREDENTIALS", Device: &okta.DeviceRef{ID: "guo1", Name: "Alice MacBook"}},
		}},
	}
}

func TestLogsDeviceAccessJSON(t *testing.T) {
	withFixedClock(t)
	r := deviceAccessWorld()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "logs", "device-access", "--user", "alice@example.com", "-o", "json")
	if code != exitOK || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	q := r.deviceQuery
	if q == nil || q.UserID != changesUserID || q.Outcome != "problem" || q.Limit != 20 || q.Until.Sub(q.Since) != 24*time.Hour {
		t.Fatalf("query = %+v", q)
	}
	for _, want := range []string{`"user_id":"` + changesUserID + `"`, `"outcome":"problem"`, `"area":"PLATFORM_SSO"`, `"device":{"id":"guo1"`, `"truncated":true`} {
		if !strings.Contains(compact(stdout), want) {
			t.Errorf("lacks %s: %s", want, stdout)
		}
	}
}

func TestLogsDeviceAccessEmptyAndText(t *testing.T) {
	withFixedClock(t)
	_, stdout, _ := runCLI(t, depsWith(validEnv, deviceAccessWorld()), "logs", "device-access", "--user", "alice@example.com")
	for _, want := range []string{"PLATFORM_SSO", "INVALID_CREDENTIALS", "Alice MacBook", "ev-1", "More matching events exist"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("text lacks %q:\n%s", want, stdout)
		}
	}
	r := deviceAccessWorld()
	r.deviceEvents = okta.DeviceAccessEvents{}
	code, stdout, _ := runCLI(t, depsWith(validEnv, r), "logs", "device-access", "--user", "alice@example.com", "--outcome", "all", "-o", "json")
	if code != exitOK || !strings.Contains(compact(stdout), `"events":[]`) || r.deviceQuery.Outcome != "all" {
		t.Errorf("code=%d q=%+v out=%s", code, r.deviceQuery, stdout)
	}
}

func TestLogsDeviceAccessErrors(t *testing.T) {
	withFixedClock(t)
	for _, tt := range []struct {
		args []string
		want string
	}{
		{nil, codeUsage},
		{[]string{"--user", "alice@example.com", "--outcome", "deny"}, codeUsage},
		{[]string{"--user", "alice@example.com", "--since", "8d"}, codeUsage},
		{[]string{"--user", "alice@example.com", "--limit", "101"}, codeUsage},
		{[]string{"--user", "nobody@example.com"}, codeNotFound},
	} {
		r := deviceAccessWorld()
		args := append([]string{"logs", "device-access", "-o", "json"}, tt.args...)
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), args...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != tt.want || r.deviceQuery != nil {
			t.Errorf("%v: code=%d env=%+v", tt.args, code, env)
		}
	}
}
