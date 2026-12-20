package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
)

type failingRT struct{ err error }

func (f failingRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.err == nil { // behave like the real transport: report the request context's error
		return nil, r.Context().Err()
	}
	return nil, f.err
}

type stubRT struct{ body string }

func (s stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: 404, Status: "404 Not Found", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:  http.Header{"Content-Type": {"application/json"}},
		Body:    io.NopCloser(strings.NewReader(s.body)),
		Request: r,
	}, nil
}

func realAdapterDeps(rt http.RoundTripper) deps {
	d := depsWith(validEnv, nil)
	d.newReader = func(c config.Config) (okta.Reader, error) {
		return okta.NewSDKReader(c.OrgURL, c.Token, okta.Options{NoRetries: true, HTTPClient: &http.Client{Transport: rt}})
	}
	return d
}

type malformedResetRT struct{ calls int }

func (rt *malformedResetRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.calls++
	h := make(http.Header)
	h.Set("Date", "Mon, 02 Jan 2006 15:04:05 GMT")
	h.Set("X-Rate-Limit-Reset", "CANARY-invalid")
	h.Set("Content-Type", "application/json")
	return &http.Response{
		Request: req, StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests",
		Header: h, Body: io.NopCloser(strings.NewReader(`{"errorSummary":"CANARY"}`)),
	}, nil
}

func TestMalformedResetStillReportsRateLimited(t *testing.T) {
	rt := &malformedResetRT{}
	d := depsWith(validEnv, nil)
	d.newReader = func(c config.Config) (okta.Reader, error) {
		return okta.NewSDKReader(c.OrgURL, c.Token, okta.Options{HTTPClient: &http.Client{Transport: rt}})
	}
	var out, stderr bytes.Buffer
	code := run(context.Background(), []string{"user", "get", "tenant-user", "-o", "json"}, d, &out, &stderr)
	if code != exitError || rt.calls != 1 {
		t.Fatalf("exit=%d calls=%d, want 2 and 1", code, rt.calls)
	}
	var env struct{ Error struct{ Code string } }
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Error.Code != codeRateLimited {
		t.Fatalf("expected RATE_LIMITED JSON, got %q (%v)", out.String(), err)
	}
	if strings.Contains(out.String()+stderr.String(), "CANARY") {
		t.Error("CLI leaked untrusted 429 data")
	}
}

func TestRealAdapterErrorsAreSafeOnNonGroupCommand(t *testing.T) {
	const canary = "https://canary.invalid/x?filter=CANARY"
	bad := "\x1b[31m\u202eCANARYCODE"
	canceled := func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx, func() {}
	}
	expired := func() (context.Context, context.CancelFunc) {
		return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	}
	live := func() (context.Context, context.CancelFunc) { return context.Background(), func() {} }
	cases := []struct {
		name     string
		rt       http.RoundTripper
		ctx      func() (context.Context, context.CancelFunc)
		wantCode string
		wantSub  string
	}{
		{"transport", failingRT{err: fmt.Errorf("dial %s \x1b\u202e", canary)}, live, codeOktaAPI, ""},
		{"canceled context", failingRT{}, canceled, codeCancelled, ""},
		{"expired context", failingRT{}, expired, codeCancelled, ""},
		{"cancel in url error", failingRT{err: &url.Error{Op: "Get", URL: canary + "\x1b\u202e", Err: context.Canceled}}, live, codeCancelled, ""},
		{"deadline in url error", failingRT{err: &url.Error{Op: "Get", URL: canary + "\x1b\u202e", Err: context.DeadlineExceeded}}, live, codeCancelled, ""},
		{"untrusted code", stubRT{fmt.Sprintf(`{"errorCode":%q,"errorSummary":"x"}`, bad)}, live, codeNotFound, ""},
		{"valid code", stubRT{`{"errorCode":"E0000007","errorSummary":"x"}`}, live, codeNotFound, "E0000007"},
	}
	for _, tc := range cases {
		for _, format := range []string{"text", "json"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				ctx, cancel := tc.ctx()
				defer cancel()
				var out, errb bytes.Buffer
				code := run(ctx, []string{"user", "get", "tenant-user", "-o", format}, realAdapterDeps(tc.rt), &out, &errb)
				if code != exitError {
					t.Fatalf("exit = %d, want %d", code, exitError)
				}
				all := out.String() + errb.String()
				for _, b := range []string{"canary", "CANARY", "\x1b", "\u202e", "dial", "\\u202e", "\\u001b", "tenant-user"} {
					if strings.Contains(all, b) {
						t.Errorf("output contains %q: %q", b, all)
					}
				}
				if tc.wantSub != "" && !strings.Contains(all, tc.wantSub) {
					t.Errorf("output lacks %q: %q", tc.wantSub, all)
				}
				if format == "json" {
					var env struct {
						Error struct{ Code, Message string } `json:"error"`
					}
					if err := json.Unmarshal(out.Bytes(), &env); err != nil {
						t.Fatalf("decode: %v: %q", err, out.String())
					}
					if env.Error.Code != tc.wantCode {
						t.Errorf("code = %q, want %q", env.Error.Code, tc.wantCode)
					}
				} else if !strings.Contains(errb.String(), "Error ["+tc.wantCode+"]") {
					t.Errorf("stderr lacks code %s: %q", tc.wantCode, errb.String())
				}
			})
		}
	}
}
