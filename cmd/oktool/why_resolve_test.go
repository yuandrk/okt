package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/yuandrk/okt/internal/okta"
)

// appPathReader records which app lookup path was used and can inject errors.
type appPathReader struct {
	*fakeReader
	getCalls, listCalls int
	getErr, listErr     error
}

func (f *appPathReader) GetApp(ctx context.Context, id string) (okta.App, error) {
	f.getCalls++
	if f.getErr != nil {
		return okta.App{}, f.getErr
	}
	return f.fakeReader.GetApp(ctx, id)
}

func (f *appPathReader) ListApps(ctx context.Context, q string) ([]okta.App, error) {
	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.fakeReader.ListApps(ctx, q)
}

const jiraDupID = "0oa1jiradup000000004"

type resolveEnv struct {
	OK     bool `json:"ok"`
	Result struct {
		App okta.App `json:"app"`
	} `json:"result"`
	Error *struct {
		Code    string `json:"code"`
		Details struct {
			Candidates []okta.App `json:"candidates"`
		} `json:"details"`
	} `json:"error"`
}

func whyApp(t *testing.T, r okta.Reader, ref string) (int, resolveEnv) {
	t.Helper()
	code, stdout, stderr := runCLI(t, depsWith(validEnv, r), "why", "bob@example.com", ref, "-o", "json")
	var env resolveEnv
	if err := json.Unmarshal([]byte(stdout), &env); err != nil {
		t.Fatalf("bad JSON: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	return code, env
}

func TestWhyAppResolution(t *testing.T) {
	newReader := func() *appPathReader {
		f := aliceReader()
		f.apps = append(f.apps, okta.App{ID: jiraDupID, Label: "jira", Status: "ACTIVE"})
		return &appPathReader{fakeReader: f}
	}

	t.Run("fixture IDs look like app IDs", func(t *testing.T) {
		for _, id := range []string{slackID, jiraID, jiraSMID, jiraDupID} {
			if !looksLikeAppID(id) {
				t.Errorf("%q is not recognized as an app ID", id)
			}
		}
	})
	t.Run("ID goes through GetApp, not ListApps", func(t *testing.T) {
		r := newReader()
		code, env := whyApp(t, r, slackID)
		if code == exitError || env.Result.App.ID != slackID || r.getCalls != 1 || r.listCalls != 0 {
			t.Errorf("code=%d app=%+v get=%d list=%d", code, env.Result.App, r.getCalls, r.listCalls)
		}
	})
	t.Run("unknown ID is NOT_FOUND via GetApp only", func(t *testing.T) {
		r := newReader()
		code, env := whyApp(t, r, "0oa1missing000000009")
		if code != exitError || env.Error == nil || env.Error.Code != codeNotFound || r.getCalls != 1 || r.listCalls != 0 {
			t.Errorf("code=%d env=%+v get=%d list=%d", code, env.Error, r.getCalls, r.listCalls)
		}
	})
	t.Run("case-insensitive exact label", func(t *testing.T) {
		r := newReader()
		code, env := whyApp(t, r, "sLaCk")
		if code == exitError || env.Result.App.ID != slackID || r.listCalls != 1 || r.getCalls != 0 {
			t.Errorf("code=%d app=%+v get=%d list=%d", code, env.Result.App, r.getCalls, r.listCalls)
		}
	})
	t.Run("exact label wins over longer prefix matches", func(t *testing.T) {
		f := aliceReader() // "Jira" and "Jira Service Management" both match prefix "Jira"
		code, env := whyApp(t, f, "Jira")
		if code == exitError || env.Result.App.ID != jiraID {
			t.Errorf("code=%d app=%+v err=%+v", code, env.Result.App, env.Error)
		}
	})
	t.Run("several exact labels are AMBIGUOUS with candidates", func(t *testing.T) {
		code, env := whyApp(t, newReader(), "JIRA")
		if code != exitError || env.Error == nil || env.Error.Code != codeAmbiguous {
			t.Fatalf("code=%d env=%+v", code, env.Error)
		}
		c := env.Error.Details.Candidates
		if len(c) != 2 || c[0].ID == c[1].ID {
			t.Errorf("candidates = %+v", c)
		}
		for _, a := range c {
			if a.ID != jiraID && a.ID != jiraDupID {
				t.Errorf("unexpected candidate %+v", a)
			}
		}
	})
	t.Run("a single prefix-only match is still AMBIGUOUS", func(t *testing.T) {
		code, env := whyApp(t, aliceReader(), "Jira Serv")
		if code != exitError || env.Error == nil || env.Error.Code != codeAmbiguous {
			t.Fatalf("code=%d env=%+v", code, env.Error)
		}
		if c := env.Error.Details.Candidates; len(c) != 1 || c[0].ID != jiraSMID {
			t.Errorf("candidates = %+v", c)
		}
		// Retrying with the suggested ID works.
		code, env = whyApp(t, aliceReader(), jiraSMID)
		if code == exitError || env.Result.App.ID != jiraSMID {
			t.Errorf("by ID: code=%d app=%+v", code, env.Result.App)
		}
	})
	t.Run("unknown label is NOT_FOUND", func(t *testing.T) {
		code, env := whyApp(t, aliceReader(), "NoSuchApp")
		if code != exitError || env.Error == nil || env.Error.Code != codeNotFound {
			t.Errorf("code=%d env=%+v", code, env.Error)
		}
	})
	t.Run("upstream errors keep their codes", func(t *testing.T) {
		for name, tc := range map[string]struct {
			ref  string
			set  func(*appPathReader)
			want string
		}{
			"list rate limited": {"Slack", func(r *appPathReader) { r.listErr = fmt.Errorf("list apps: %w", okta.ErrRateLimited) }, codeRateLimited},
			"list forbidden":    {"Slack", func(r *appPathReader) { r.listErr = fmt.Errorf("list apps: %w", okta.ErrForbidden) }, codeForbidden},
			"get rate limited":  {slackID, func(r *appPathReader) { r.getErr = fmt.Errorf("get app: %w", okta.ErrRateLimited) }, codeRateLimited},
			"get unauthorized":  {slackID, func(r *appPathReader) { r.getErr = fmt.Errorf("get app: %w", okta.ErrUnauthorized) }, codeUnauthorized},
			"get other error":   {slackID, func(r *appPathReader) { r.getErr = errors.New("boom") }, codeInternal},
		} {
			t.Run(name, func(t *testing.T) {
				r := newReader()
				tc.set(r)
				code, env := whyApp(t, r, tc.ref)
				if code != exitError || env.Error == nil || env.Error.Code != tc.want {
					t.Errorf("code=%d env=%+v want %s", code, env.Error, tc.want)
				}
			})
		}
	})
}

// countingReader counts every reader call.
type countingReader struct {
	*fakeReader
	calls int
}

func (c *countingReader) GetUser(ctx context.Context, id string) (okta.User, error) {
	c.calls++
	return c.fakeReader.GetUser(ctx, id)
}

func (c *countingReader) GetApp(ctx context.Context, id string) (okta.App, error) {
	c.calls++
	return c.fakeReader.GetApp(ctx, id)
}

func (c *countingReader) ListApps(ctx context.Context, q string) ([]okta.App, error) {
	c.calls++
	return c.fakeReader.ListApps(ctx, q)
}

func TestWhyBlankRefsAreUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"bob@example.com", "  "}, {"bob@example.com", ""}, {"  ", "Slack"}, {"", "Slack"}, {"\t", "\n"}} {
		r := &countingReader{fakeReader: aliceReader()}
		code, stdout, _ := runCLI(t, depsWith(validEnv, r), append([]string{"why"}, append(args, "-o", "json")...)...)
		env := decodeEnvelope(t, stdout)
		if code != exitError || env.Error == nil || env.Error.Code != codeUsage || r.calls != 0 {
			t.Errorf("%q: code=%d calls=%d\n%s", args, code, r.calls, stdout)
		}
	}
}

func TestWhyDoesNotTrimNonEmptyRefs(t *testing.T) {
	code, env := whyApp(t, aliceReader(), " Slack")
	if code != exitError || env.Error == nil || env.Error.Code != codeNotFound {
		t.Errorf("code=%d env=%+v", code, env.Error)
	}
}
