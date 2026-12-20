package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// The OS store talks to the platform's own tool directly, with a bounded,
// cancellable child process (no cgo, no in-process library that could block
// without a deadline):
//
//	macOS: /usr/bin/security          (always present)
//	Linux: /usr/bin/secret-tool       (package libsecret-tools / libsecret)
//
// Secrets travel on the child's stdin only: never in argv or in an added
// environment variable. Raw stdout/stderr of the tool is never surfaced.
const (
	serviceName      = "oktool"
	macSecurityPath  = "/usr/bin/security"
	linuxSecretTool  = "/usr/bin/secret-tool"
	securityNotFound = 44 // `security` exit status for "item could not be found"
	// DefaultStoreTimeout bounds each store call (an unlock prompt may need a
	// moment of human time, but never forever).
	DefaultStoreTimeout = 30 * time.Second
	maxToolOutput       = 8 << 10
	maxMacCommand       = 4000 // `security -i` rejects lines over 4095 bytes
)

// ExecResult is the outcome of one tool run.
type ExecResult struct {
	Stdout, Stderr []byte
	ExitCode       int
	Truncated      bool // output exceeded the bound and was discarded
}

// Runner starts one program and returns only after it has exited. If ctx ends
// first the program is killed and waited for, and ctx's error is returned. A
// non-zero exit is not an error here: it is reported in ExecResult.
type Runner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) (ExecResult, error)
}

// OSStore implements SecretStore over a Runner.
type OSStore struct {
	goos    string
	run     Runner
	timeout time.Duration
}

// NewOSStore returns the production store for this platform.
func NewOSStore() *OSStore { return newOSStore(runtime.GOOS, execRunner{}, DefaultStoreTimeout) }

func newOSStore(goos string, r Runner, timeout time.Duration) *OSStore {
	return &OSStore{goos: goos, run: r, timeout: timeout}
}

// account is a fixed-length identifier derived from the canonical key tuple,
// so the entry name is short, printable and free of org/client text.
func account(key string) string {
	h := sha256.Sum256([]byte(key))
	return hex.EncodeToString(h[:])
}

var errUnsupported = fmt.Errorf("%w: unsupported platform", ErrSecureStore)

func (s *OSStore) Get(ctx context.Context, key string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	acct := account(key)
	var res ExecResult
	var err error
	switch s.goos {
	case "darwin":
		res, err = s.run.Run(ctx, macSecurityPath, []string{"find-generic-password", "-s", serviceName, "-a", acct, "-w"}, nil)
	case "linux":
		res, err = s.run.Run(ctx, linuxSecretTool, []string{"lookup", "service", serviceName, "account", acct}, nil)
	default:
		return "", errUnsupported
	}
	if err != nil {
		return "", s.fail(ctx, err)
	}
	switch {
	case s.notFound(res):
		return "", ErrSecretNotFound
	case res.ExitCode != 0 || res.Truncated || len(res.Stdout) > maxStoredLen+2:
		return "", ErrSecureStore
	}
	out := string(res.Stdout)
	out = strings.TrimSuffix(out, "\n")
	if out == "" {
		return "", ErrSecretNotFound
	}
	return out, nil
}

func (s *OSStore) Set(ctx context.Context, key, value string) error {
	if !safeValue(value) {
		return ErrSecureStore
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	acct := account(key)
	var res ExecResult
	var err error
	switch s.goos {
	case "darwin":
		cmd := fmt.Sprintf("add-generic-password -U -s %q -a %q -w %q\n", serviceName, acct, value)
		if len(cmd) > maxMacCommand {
			return ErrSecureStore
		}
		res, err = s.run.Run(ctx, macSecurityPath, []string{"-i"}, []byte(cmd))
	case "linux":
		res, err = s.run.Run(ctx, linuxSecretTool, []string{"store", "--label=oktool browser session", "service", serviceName, "account", acct}, []byte(value))
	default:
		return errUnsupported
	}
	if err != nil {
		return s.fail(ctx, err)
	}
	if res.ExitCode != 0 {
		return ErrSecureStore
	}
	return nil
}

func (s *OSStore) Delete(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	acct := account(key)
	var res ExecResult
	var err error
	switch s.goos {
	case "darwin":
		res, err = s.run.Run(ctx, macSecurityPath, []string{"delete-generic-password", "-s", serviceName, "-a", acct}, nil)
	case "linux":
		res, err = s.run.Run(ctx, linuxSecretTool, []string{"clear", "service", serviceName, "account", acct}, nil)
	default:
		return errUnsupported
	}
	if err != nil {
		return s.fail(ctx, err)
	}
	switch {
	case s.notFound(res):
		return ErrSecretNotFound
	case res.ExitCode != 0:
		return ErrSecureStore
	}
	return nil
}

// notFound recognises "no such item" without trusting free text on Linux:
// secret-tool lookup exits 1 with no output and no error text for a miss.
func (s *OSStore) notFound(res ExecResult) bool {
	switch s.goos {
	case "darwin":
		return res.ExitCode == securityNotFound
	case "linux":
		return res.ExitCode == 1 && len(bytes.TrimSpace(res.Stdout)) == 0 && len(bytes.TrimSpace(res.Stderr)) == 0
	}
	return false
}

// fail maps a Run error: cancellation stays matchable, everything else
// (missing tool, timeout, start failure) is "unavailable". No detail is kept.
func (s *OSStore) fail(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: timed out", ErrSecureStore)
	}
	return ErrSecureStore
}

// safeValue allows only characters that need no quoting in any backend
// command: the bearer alphabet plus the '.'-framing and digits.
func safeValue(v string) bool {
	if v == "" || len(v) > maxStoredLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0) {
			return false
		}
	}
	return true
}

// execRunner runs the real program. The child is killed when ctx ends and
// always waited for, so nothing outlives the call; WaitDelay bounds the wait
// even if a grandchild keeps the pipes open.
type execRunner struct{}

type boundedBuf struct {
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuf) Write(p []byte) (int, error) {
	if room := maxToolOutput - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else {
		b.truncated = true
	}
	return len(p), nil // keep draining so the child never blocks on a full pipe
}

func (execRunner) Run(ctx context.Context, name string, args []string, stdin []byte) (ExecResult, error) {
	if err := ctx.Err(); err != nil {
		return ExecResult{}, err
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb boundedBuf
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if cerr := ctx.Err(); cerr != nil {
		return ExecResult{}, cerr
	}
	res := ExecResult{Stdout: out.buf.Bytes(), Stderr: errb.buf.Bytes(), Truncated: out.truncated}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	if err != nil {
		return ExecResult{}, err
	}
	return res, nil
}
