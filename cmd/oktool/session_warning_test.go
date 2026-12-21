package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/auth"
	"github.com/yuandrk/okt/internal/okta"
)

// warnEnv builds a synthetic browser session expiring `left` after the
// injected clock, optionally under a named profile.
func warnEnv(t *testing.T, cmd string, left time.Duration, profile string) (*sessionEnv, []string) {
	t.Helper()
	var r okta.Reader = &meFake{user: aliceMe}
	if cmd == "doctor" {
		r = &probeFake{}
	}
	e := newSessionEnv(t, r, auth.Scopes)
	now, _ := time.Parse(time.RFC3339, synthNow)
	p, err := auth.NewProfile("https://dev-1.okta.com", synthClient)
	if err != nil {
		t.Fatal(err)
	}
	var args []string
	if profile != "" {
		dir := filepath.Join(t.TempDir(), "oktool")
		store := auth.FileProfileStore{Path: auth.ProfilePath(dir, profile)}
		if err := store.Save(p); err != nil {
			t.Fatal(err)
		}
		p.Name = profile
		e.d.configDir = dir
		e.d.profiles = store
		args = []string{"--profile", profile}
	}
	e.secrets.m = map[string]string{}
	if err := auth.SaveSession(context.Background(), e.secrets, p, auth.Session{AccessToken: synthAccess, Expiry: now.Add(left), Scopes: auth.Scopes}); err != nil {
		t.Fatal(err)
	}
	e.secrets.gets, e.secrets.sets = 0, 0
	return e, args
}

// sswsFake answers both the doctor probes and /users/me.
type sswsFake struct {
	probeFake
}

func (f *sswsFake) GetUser(context.Context, string) (okta.User, error) { return aliceMe, nil }

func TestSessionExpiryWarning(t *testing.T) {
	const login = "run `okt login` to renew it."
	cases := []struct {
		name    string
		left    time.Duration
		profile string
		want    string // "" = no warning
	}{
		{"9m59s warns", 10*time.Minute - time.Second, "", "warning: browser session expires in 9m; " + login + "\n"},
		{"1m warns", time.Minute, "", "warning: browser session expires in 1m; " + login + "\n"},
		{"exactly 10m silent", 10 * time.Minute, "", ""},
		{"1h silent", time.Hour, "", ""},
		{"within skew is expired, no warning", 20 * time.Second, "", ""},
		{"exactly skew is expired, no warning", auth.ExpirySkew, "", ""},
		{"31s warns", auth.ExpirySkew + time.Second, "", "warning: browser session expires in <1m; " + login + "\n"},
		{"named profile", 5 * time.Minute, "alpha", "warning: browser session expires in 5m; run `okt login --profile alpha` to renew it.\n"},
	}
	for _, c := range cases {
		for _, cmd := range []string{"doctor", "whoami"} {
			for _, format := range []string{"text", "json"} {
				t.Run(c.name+"/"+cmd+"/"+format, func(t *testing.T) {
					e, prof := warnEnv(t, cmd, c.left, c.profile)
					args := append([]string{cmd, "-o", format}, prof...)
					_, stdout, stderr := runCLI(t, e.d, args...)
					if stderr != c.want {
						t.Errorf("stderr = %q, want %q", stderr, c.want)
					}
					if strings.Contains(stdout, "warning:") {
						t.Errorf("stdout carries the warning: %s", stdout)
					}
					if strings.Contains(stderr, synthAccess) {
						t.Error("token leaked")
					}
					if e.secrets.sets != 0 {
						t.Errorf("session writes: %d", e.secrets.sets)
					}
				})
			}
		}
	}
}

func TestSessionExpiryWarningBeforeStats(t *testing.T) {
	for _, cmd := range []string{"doctor", "whoami"} {
		e, _ := warnEnv(t, cmd, 5*time.Minute, "")
		code, stdout, stderr := runCLI(t, e.d, cmd, "-o", "json", "--debug", "--api-stats")
		if code != exitOK || !json.Valid([]byte(stdout)) || strings.Count(stderr, "warning: browser session") != 1 ||
			!strings.HasPrefix(lastLine(stderr), `{"api_stats":`) {
			t.Errorf("%s: exit %d, stdout=%q stderr=%q", cmd, code, stdout, stderr)
		}
	}
}

func TestSessionExpiryWarningNotForSSWS(t *testing.T) {
	for _, cmd := range []string{"doctor", "whoami"} {
		_, _, stderr := runCLI(t, depsWith(validEnv, &sswsFake{}), cmd)
		if stderr != "" {
			t.Errorf("%s: %q", cmd, stderr)
		}
	}
}

func TestSessionExpiryWarningJSONKeepsExpiresAt(t *testing.T) {
	e, _ := warnEnv(t, "whoami", 5*time.Minute, "")
	_, out, stderr := runWhoamiAllowStderr(t, e.d)
	if out.Result.ExpiresAt != "2030-01-02T03:09:05Z" || stderr == "" {
		t.Errorf("%+v %q", out.Result, stderr)
	}
}

func runWhoamiAllowStderr(t *testing.T, d deps) (int, whoamiOut, string) {
	t.Helper()
	code, stdout, stderr := runCLI(t, d, "whoami", "-o", "json")
	var out whoamiOut
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	return code, out, stderr
}
