package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

func fdReader() *fakeReader {
	r := &fakeReader{users: map[string]okta.User{"alice@example.com": {ID: "00u1abcd2EFGH3ij4k5L", Login: "alice@example.com", Status: "ACTIVE"}}}
	r.users["00u1abcd2EFGH3ij4k5L"] = r.users["alice@example.com"]
	tr := true
	r.factorDet = map[string]okta.FactorDetails{"00u1abcd2EFGH3ij4k5L": {Factors: []okta.FactorDetail{
		{ID: "ufs2", Type: "signed_nonce", Provider: "OKTA", Status: "ACTIVE", FastPass: true},
		{ID: "ufs1", Type: "push", Provider: "OKTA", Status: "ACTIVE", DeviceName: "Alice iPhone", Platform: "IOS"},
	}}}
	f := false
	r.devices = map[string]okta.UserDevices{"00u1abcd2EFGH3ij4k5L": {Devices: []okta.UserDevice{
		{ID: "guo1", DisplayName: "Mac", Managed: &tr, Registered: true},
		{ID: "guo2", DisplayName: "Phone", Managed: &f},
		{ID: "guo3", DisplayName: "Tablet"},
	}, Truncated: true}}
	return r
}

func runFD(t *testing.T, r *fakeReader, args ...string) (int, string) {
	t.Helper()
	code, out, _ := runCLI(t, depsWith(validEnv, r), append([]string{"user"}, args...)...)
	return code, out
}

func TestUserFactorsJSONAndText(t *testing.T) {
	code, out := runFD(t, fdReader(), "factors", "alice@example.com", "-o", "json")
	var env struct {
		Result userFactorsResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK {
		t.Fatalf("%d %v %s", code, err, out)
	}
	if env.Result.UserID != "00u1abcd2EFGH3ij4k5L" || len(env.Result.Factors) != 2 || !strings.Contains(compact(out), `"fastpass":true`) {
		t.Errorf("%s", out)
	}
	if strings.Count(compact(out), `"fastpass"`) != 1 {
		t.Errorf("fastpass only on signed_nonce: %s", out)
	}
	code, out = runFD(t, fdReader(), "factors", "alice@example.com")
	if code != exitOK || !strings.Contains(out, "FASTPASS") || !strings.Contains(out, "signed_nonce") || !strings.Contains(out, "Alice iPhone") {
		t.Errorf("%d %s", code, out)
	}
	r := fdReader()
	r.factorDet = nil
	code, out = runFD(t, r, "factors", "alice@example.com", "-o", "json")
	if code != exitOK || !strings.Contains(compact(out), `"factors":[]`) {
		t.Errorf("empty must be []: %s", out)
	}
}

func TestUserDevicesManagedAndTruncated(t *testing.T) {
	code, out := runFD(t, fdReader(), "devices", "alice@example.com", "-o", "json")
	var env struct {
		Result userDevicesResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil || code != exitOK || !env.Result.Truncated || len(env.Result.Devices) != 3 {
		t.Fatalf("%d %v %s", code, err, out)
	}
	d := env.Result.Devices
	if d[0].Managed == nil || !*d[0].Managed || d[1].Managed == nil || *d[1].Managed || d[2].Managed != nil {
		t.Errorf("managed: %+v", d)
	}
	if strings.Count(compact(out), `"managed"`) != 2 || !strings.Contains(compact(out), `"managed":false`) {
		t.Errorf("absent managed must stay absent: %s", out)
	}
	code, out = runFD(t, fdReader(), "devices", "alice@example.com")
	if code != exitOK || !strings.Contains(out, "MANAGED") || !strings.Contains(out, "unknown") || !strings.Contains(out, "yes") || !strings.Contains(out, "no") || !strings.Contains(out, "Truncated") {
		t.Errorf("%d %s", code, out)
	}
}

func TestUserFactorsDevicesErrors(t *testing.T) {
	for _, sub := range []string{"factors", "devices"} {
		for _, bad := range []string{" ", "a/b"} {
			code, out := runFD(t, fdReader(), sub, bad, "-o", "json")
			if code != exitError || errCode(t, out) != "USAGE" {
				t.Errorf("%s %q: %d %s", sub, bad, code, out)
			}
		}
		code, out := runFD(t, fdReader(), sub, "nobody@example.com", "-o", "json")
		if code != exitError || errCode(t, out) != "NOT_FOUND" {
			t.Errorf("%s not found: %d %s", sub, code, out)
		}
	}
	r := fdReader()
	r.devicesErr = errors.New("boom: " + okta.ErrAPI.Error())
	r.devicesErr = errors.Join(okta.ErrAPI, errors.New("list user devices (endpoint unavailable for this org or edition)"))
	code, out := runFD(t, r, "devices", "alice@example.com", "-o", "json")
	if code != exitError || errCode(t, out) != "OKTA_API_ERROR" || !strings.Contains(out, "endpoint unavailable") {
		t.Errorf("%d %s", code, out)
	}
}

func TestFastPassWordingHedged(t *testing.T) {
	root := newRootCmd(&rootOptions{deps: depsWith(emptyEnv, nil)})
	c, _, err := root.Find([]string{"user", "factors"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reference lists as Okta FastPass", "absence does not prove FastPass is not enrolled"} {
		if !strings.Contains(c.Long, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	md, err := os.ReadFile("../../skills/oktool/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FastPass hint", "FastPass is the `signed_nonce` factor", "does not prove FastPass is not enrolled"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("SKILL.md lacks %q", want)
		}
	}
	_, out := runFD(t, fdReader(), "factors", "alice@example.com")
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "push") && strings.Contains(l, "-  ") && strings.Contains(l, "ACTIVE  -") {
			t.Errorf("FASTPASS cell must be empty for non-FastPass: %q", l)
		}
	}
}
