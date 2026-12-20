package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type call struct {
	name  string
	args  []string
	stdin string
}

// fakeTool emulates `security` / `secret-tool` in memory. It records every
// invocation so tests can assert that secrets never reach argv.
type fakeTool struct {
	mu     sync.Mutex
	goos   string
	items  map[string]string
	calls  []call
	block  string // verb that blocks until ctx ends ("get", "set", "delete")
	exit   int    // forced exit code when non-zero
	stderr string
	out    string // forced stdout when set
	err    error  // forced start failure
	wrote  int    // mutations performed
}

func newFakeTool(goos string) *fakeTool { return &fakeTool{goos: goos, items: map[string]string{}} }

func (f *fakeTool) Run(ctx context.Context, name string, args []string, stdin []byte) (ExecResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call{name, args, string(stdin)})
	f.mu.Unlock()
	verb := ""
	switch {
	case len(args) > 0 && (args[0] == "find-generic-password" || args[0] == "lookup"):
		verb = "get"
	case len(args) > 0 && (args[0] == "delete-generic-password" || args[0] == "clear"):
		verb = "delete"
	default:
		verb = "set"
	}
	if f.block == verb {
		<-ctx.Done() // a hung keyring; the runner contract: killed, then ctx error
		return ExecResult{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return ExecResult{}, err
	}
	if f.err != nil {
		return ExecResult{}, f.err
	}
	if f.exit != 0 {
		return ExecResult{ExitCode: f.exit, Stderr: []byte(f.stderr)}, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	acct := ""
	for i, a := range args {
		if a == "-a" || a == "account" {
			acct = args[i+1]
		}
	}
	switch verb {
	case "set":
		val := strings.TrimSpace(stdin2value(f.goos, string(stdin)))
		f.items[acct2(f.goos, args, string(stdin))] = val
		f.wrote++
		return ExecResult{}, nil
	case "get":
		v, ok := f.items[acct]
		if !ok {
			if f.goos == "darwin" {
				return ExecResult{ExitCode: 44, Stderr: []byte("could not be found")}, nil
			}
			return ExecResult{ExitCode: 1}, nil
		}
		if f.out != "" {
			v = f.out
		}
		return ExecResult{Stdout: []byte(v + "\n")}, nil
	default:
		if _, ok := f.items[acct]; !ok {
			if f.goos == "darwin" {
				return ExecResult{ExitCode: 44}, nil
			}
			return ExecResult{ExitCode: 1}, nil
		}
		delete(f.items, acct)
		f.wrote++
		return ExecResult{}, nil
	}
}

// stdin2value / acct2 parse what each backend receives on set.
func stdin2value(goos, stdin string) string {
	if goos == "linux" {
		return stdin
	}
	f := strings.Fields(stdin) // add-generic-password -U -s "oktool" -a "<acct>" -w "<value>"
	return strings.Trim(f[len(f)-1], `"`)
}

func acct2(goos string, args []string, stdin string) string {
	if goos == "linux" {
		return args[len(args)-1]
	}
	f := strings.Fields(stdin)
	for i, a := range f {
		if a == "-a" {
			return strings.Trim(f[i+1], `"`)
		}
	}
	return ""
}

func TestOSStoreRoundTripBothPlatforms(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			f := newFakeTool(goos)
			st := newOSStore(goos, f, time.Second)
			p, _ := NewProfile("https://dev-1.okta.com", synthID)
			if _, err := LoadSession(ctx, st, p, testNow); !errors.Is(err, ErrNoSession) {
				t.Fatalf("not found: %v", err)
			}
			if err := SaveSession(ctx, st, p, Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: Scopes}); err != nil {
				t.Fatal(err)
			}
			s, err := LoadSession(ctx, st, p, testNow)
			if err != nil || s.AccessToken != synthToken || !s.Expiry.Equal(testNow.Add(time.Hour)) {
				t.Fatalf("%v %v", s, err)
			}
			if ok, err := DeleteSession(ctx, st, p); !ok || err != nil {
				t.Fatalf("delete: %v %v", ok, err)
			}
			if ok, err := DeleteSession(ctx, st, p); ok || err != nil {
				t.Fatalf("second delete must be an idempotent no-op: %v %v", ok, err)
			}
			for _, c := range f.calls {
				if strings.Contains(strings.Join(c.args, " "), synthToken) || strings.Contains(strings.Join(c.args, " "), "okta.com") {
					t.Errorf("secret or org text in argv: %v", c.args)
				}
				if goos == "darwin" && c.stdin != "" && len(c.stdin) > maxMacCommand {
					t.Error("line too long")
				}
				if len(c.args) > 0 && strings.HasPrefix(c.name, "/usr/bin/") == false {
					t.Errorf("tool must be an absolute system path: %s", c.name)
				}
			}
		})
	}
}

func TestOSStoreUnavailableAndPayloadBounds(t *testing.T) {
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	for name, mod := range map[string]func(f *fakeTool){
		"tool missing":     func(f *fakeTool) { f.err = errors.New("exec: no such file SECRET") },
		"locked exit":      func(f *fakeTool) { f.exit = 36; f.stderr = "User interaction is not allowed SECRET" },
		"oversized output": func(f *fakeTool) { f.items[account(p.SecretKey())] = "x"; f.out = strings.Repeat("a", maxStoredLen+10) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTool("darwin")
			mod(f)
			st := newOSStore("darwin", f, time.Second)
			_, err := st.Get(ctx, p.SecretKey())
			if !errors.Is(err, ErrSecureStore) || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("get: %v", err)
			}
		})
	}
	if _, err := newOSStore("windows", newFakeTool("windows"), time.Second).Get(ctx, "k"); !errors.Is(err, ErrSecureStore) {
		t.Errorf("unsupported platform: %v", err)
	}
	// Unsafe values are refused before any process starts.
	f := newFakeTool("darwin")
	st := newOSStore("darwin", f, time.Second)
	for _, v := range []string{"", "a b", `a"b`, "a\nb", `a\b`, strings.Repeat("a", maxStoredLen+1)} {
		if err := st.Set(ctx, "k", v); !errors.Is(err, ErrSecureStore) {
			t.Errorf("value %q accepted", v)
		}
	}
	if len(f.calls) != 0 {
		t.Error("process started for an unsafe value")
	}
}

func TestOSStoreBoundedAndCancellable(t *testing.T) {
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	for _, verb := range []string{"get", "set", "delete"} {
		t.Run("timeout "+verb, func(t *testing.T) {
			f := newFakeTool("linux")
			f.block = verb
			st := newOSStore("linux", f, 50*time.Millisecond)
			var err error
			start := time.Now()
			switch verb {
			case "get":
				_, err = st.Get(ctx, p.SecretKey())
			case "set":
				err = st.Set(ctx, p.SecretKey(), "v1.1.abc")
			default:
				err = st.Delete(ctx, p.SecretKey())
			}
			if !errors.Is(err, ErrSecureStore) || time.Since(start) > 2*time.Second {
				t.Errorf("err=%v after %v", err, time.Since(start))
			}
			if f.wrote != 0 {
				t.Error("a timed-out call must not have written or deleted")
			}
		})
		t.Run("cancel "+verb, func(t *testing.T) {
			f := newFakeTool("darwin")
			f.block = verb
			st := newOSStore("darwin", f, time.Minute)
			c, cancel := context.WithCancel(context.Background())
			time.AfterFunc(30*time.Millisecond, cancel)
			var err error
			switch verb {
			case "get":
				_, err = st.Get(c, p.SecretKey())
			case "set":
				err = st.Set(c, p.SecretKey(), "v1.1.abc")
			default:
				err = st.Delete(c, p.SecretKey())
			}
			if !errors.Is(err, context.Canceled) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// A failed save never leaves the session half-written: a blocked write is
// reported, nothing is stored, and the previous entry survives.
func TestSaveSessionNoWriteAfterError(t *testing.T) {
	p, _ := NewProfile("https://dev-1.okta.com", synthID)
	f := newFakeTool("linux")
	st := newOSStore("linux", f, 50*time.Millisecond)
	if err := SaveSession(ctx, st, p, Session{AccessToken: synthToken, Expiry: testNow.Add(time.Hour), Scopes: Scopes}); err != nil {
		t.Fatal(err)
	}
	before := f.items[account(p.SecretKey())]
	f.block = "set"
	err := SaveSession(ctx, st, p, Session{AccessToken: "other-token-123", Expiry: testNow.Add(2 * time.Hour), Scopes: Scopes})
	if !errors.Is(err, ErrSecureStore) {
		t.Fatalf("err = %v", err)
	}
	f.block = ""
	wrote := f.wrote
	time.Sleep(100 * time.Millisecond)
	if f.wrote != wrote || f.items[account(p.SecretKey())] != before {
		t.Error("store changed after the failure was reported")
	}
}

func TestTokenAlphabet(t *testing.T) {
	for _, ok := range []string{"abc", "a.b-c_d~e+f/g==", "eyJhbGciOi.payload.sig"} {
		if validToken(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "=abc", "a=b", "a b", `a"b`, "a\\b", "tok\n", "ünï", strings.Repeat("a", maxTokenLen+1)} {
		if validToken(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// The largest accepted token still fits `security -i`'s line limit.
	v := encodeSession(Session{AccessToken: strings.Repeat("a", maxTokenLen), Expiry: testNow, Scopes: Scopes})
	f := newFakeTool("darwin")
	if err := newOSStore("darwin", f, time.Second).Set(ctx, "k", v); err != nil {
		t.Errorf("max token refused: %v", err)
	}
}

// execRunner against harmless system tools (never the keyring): stdin
// delivery, exit codes, bounded output, and kill-and-wait on timeout.
func TestExecRunnerKillsAndWaits(t *testing.T) {
	r := execRunner{}
	res, err := r.Run(ctx, "/bin/cat", nil, []byte("hello"))
	if err != nil || string(res.Stdout) != "hello" || res.ExitCode != 0 {
		t.Fatalf("cat: %+v %v", res, err)
	}
	res, err = r.Run(ctx, "/bin/sh", []string{"-c", "exit 7"}, nil)
	if err != nil || res.ExitCode != 7 {
		t.Fatalf("exit: %+v %v", res, err)
	}
	res, err = r.Run(ctx, "/bin/sh", []string{"-c", "head -c 100000 /dev/zero"}, nil)
	if err != nil || !res.Truncated || len(res.Stdout) > maxToolOutput {
		t.Fatalf("bounded output: len=%d trunc=%v err=%v", len(res.Stdout), res.Truncated, err)
	}
	c, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.Run(c, "/bin/sleep", []string{"30"}, nil); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("sleep: %v after %v", err, time.Since(start))
	}
	if _, err := r.Run(ctx, "/nonexistent/tool", nil, nil); err == nil {
		t.Error("missing tool must fail")
	}
}

// The CLI is called okt, but saved sessions live under the original service
// name; changing it would sign everyone out.
func TestServiceNameIsPinned(t *testing.T) {
	if serviceName != "oktool" {
		t.Errorf("serviceName = %q: renaming it orphans saved sessions", serviceName)
	}
}
