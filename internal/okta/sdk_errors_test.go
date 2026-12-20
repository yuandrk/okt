package okta

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	canaryURL = "https://canary.invalid/secret?filter=CANARY"
	canaryBad = "\x1b[31mE0000007\u202e"
)

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func readerWithTransport(t *testing.T, err error) *SDKReader {
	t.Helper()
	r, e := NewSDKReader(testOrgURL, fakeToken, Options{NoRetries: true, HTTPClient: &http.Client{Transport: failingTransport{err}}})
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func assertSafe(t *testing.T, err error) {
	t.Helper()
	msg := err.Error()
	for _, bad := range []string{"canary", "CANARY", "\x1b", "\u202e", "dial", "tenant-user"} {
		if strings.Contains(msg, bad) {
			t.Errorf("error %q contains %q", msg, bad)
		}
	}
}

func TestNoResponseErrorHasNoTransportText(t *testing.T) {
	r := readerWithTransport(t, fmt.Errorf("dial %s \x1b[31m\u202e", canaryURL))
	_, err := r.GetUser(context.Background(), "tenant-user")
	if !errors.Is(err, ErrAPI) {
		t.Fatalf("err = %v, want ErrAPI", err)
	}
	assertSafe(t, err)
	if err.Error() != "get user: okta API error: request failed" {
		t.Errorf("err = %q", err)
	}
}

func TestContextErrorsInURLWrappersAreSafeSentinels(t *testing.T) {
	for _, target := range []error{context.Canceled, context.DeadlineExceeded} {
		in := &url.Error{Op: "Get", URL: canaryURL + "\x1b\u202e", Err: target}
		err := wrapErr("get user", nil, fmt.Errorf("call: %w", in))
		if !errors.Is(err, target) {
			t.Fatalf("err = %v, want Is %v", err, target)
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			t.Errorf("raw *url.Error leaked through %v", err)
		}
		assertSafe(t, err)
		if want := "get user: " + target.Error(); err.Error() != want {
			t.Errorf("err = %q, want %q", err, want)
		}
	}
}

func TestCancelledContextThroughAdapter(t *testing.T) {
	r := readerWithTransport(t, fmt.Errorf("dial %s", canaryURL))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.GetUser(ctx, "tenant-user")
	if err == nil {
		t.Fatal("want error")
	}
	assertSafe(t, err)
}

func TestTooManyRequestsExactOnly(t *testing.T) {
	if err := wrapErr("list users", nil, errors.New("too many requests")); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
	flat := errors.New(`Get "https://canary.invalid/x?q=too many requests": boom`)
	err := wrapErr("list users", nil, flat)
	if !errors.Is(err, ErrAPI) || errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrAPI only", err)
	}
	assertSafe(t, err)
}

type canaryTimeoutErr struct{}

func (canaryTimeoutErr) Error() string   { return "canary timeout " + canaryURL + "\x1b" }
func (canaryTimeoutErr) Timeout() bool   { return true }
func (canaryTimeoutErr) Temporary() bool { return false }

func TestNoResponseClassification(t *testing.T) {
	q := `Get "` + canaryURL + `\x1b\u202e": `
	tests := []struct {
		name    string
		err     error
		want    error
		notWant error
	}{
		{"net timeout", canaryTimeoutErr{}, context.DeadlineExceeded, nil},
		{"flat deadline", errors.New(q + "context deadline exceeded"), context.DeadlineExceeded, nil},
		{"flat client timeout", errors.New(q + "context deadline exceeded (Client.Timeout exceeded while awaiting headers)"), context.DeadlineExceeded, nil},
		{"flat tls timeout", errors.New(q + "net/http: TLS handshake timeout"), context.DeadlineExceeded, nil},
		{"flat canceled", errors.New(q + "context canceled"), context.Canceled, nil},
		{"substring not suffix", errors.New(q + "context canceled by canary"), ErrAPI, context.Canceled},
		{"plain failure", errors.New(q + "connection refused"), ErrAPI, context.Canceled},
	}
	for _, tt := range tests {
		err := wrapErr("get user", nil, tt.err)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: err = %v, want Is %v", tt.name, err, tt.want)
		}
		if tt.notWant != nil && errors.Is(err, tt.notWant) {
			t.Errorf("%s: err = %v, must not be %v", tt.name, err, tt.notWant)
		}
		assertSafe(t, err)
	}
}

func TestTimeoutThroughAdapter(t *testing.T) {
	r := readerWithTransport(t, fmt.Errorf("dial %s: i/o timeout", canaryURL))
	_, err := r.GetUser(context.Background(), "tenant-user")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	assertSafe(t, err)
}

func TestOktaCodeAllowPattern(t *testing.T) {
	tests := []struct{ code, want string }{
		{"E0000007", "E0000007"},
		{"E0000006", "E0000006"},
		{canaryBad, ""},
		{"E0000007\n", ""},
		{"E00000070", ""},
		{"e0000007", ""},
		{"E000000٧", ""},
		{"https://canary.invalid", ""},
	}
	for _, tt := range tests {
		r := newTestReader(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			b := fmt.Sprintf(`{"errorCode":%q,"errorSummary":"x"}`, tt.code)
			writeJSON(w, 404, b)
		}), Options{NoRetries: true})
		_, err := r.GetUser(context.Background(), "tenant-user")
		var ae *APIError
		if !errors.As(err, &ae) {
			t.Fatalf("%q: err %T %v", tt.code, err, err)
		}
		if ae.OktaCode != tt.want {
			t.Errorf("code %q: OktaCode = %q, want %q", tt.code, ae.OktaCode, tt.want)
		}
		assertSafe(t, err)
	}
}

func TestCallSiteLabelsAreFixed(t *testing.T) {
	const id = "tenant-user\x1b\u202e"
	ctx := context.Background()
	r := readerWithTransport(t, errors.New("dial "+canaryURL))
	tests := []struct {
		want string
		call func() error
	}{
		{"get user", func() error { _, err := r.GetUser(ctx, "tenant-user"); return err }},
		{"get app", func() error { _, err := r.GetApp(ctx, "0oatenantapp"); return err }},
		{"get app", func() error { _, err := r.GetAppConfig(ctx, "0oatenantapp"); return err }},
		{"get app", func() error { _, err := r.GetAppLinks(ctx, "0oatenantapp"); return err }},
		{"get app assignment", func() error { _, err := r.GetAppAssignment(ctx, "0oatenantapp", "tenant-user"); return err }},
		{"list roles", func() error { _, err := r.userAdminRoles(ctx, "tenant-user"); return err }},
		{"probe", func() error { return r.ProbeRead(ctx, id) }},
		{"probe users", func() error { return r.ProbeRead(ctx, AreaUsers) }},
	}
	for _, tt := range tests {
		err := tt.call()
		if err == nil {
			t.Fatalf("%s: want error", tt.want)
		}
		if got, want := err.Error(), tt.want+": "; !strings.HasPrefix(got, want) {
			t.Errorf("err = %q, want prefix %q", got, want)
		}
		for _, bad := range []string{"tenant", "0oatenantapp"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s: %q contains %q", tt.want, err, bad)
			}
		}
		assertSafe(t, err)
	}
}
