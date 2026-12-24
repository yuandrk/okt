// Command oktool explains and audits Okta access from the command line.
// It is read-only: no command can change anything in Okta.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

// Exit codes are part of the CLI's contract with scripts, CI and agents.
const (
	exitOK      = 0 // everything checked out
	exitProblem = 1 // the tool worked and found a problem (e.g. user can't access app)
	exitError   = 2 // the tool itself failed: bad config, API error, bad flags
)

// errProblemFound is returned by commands that ran correctly but found an
// issue. Wrap it (fmt.Errorf("%w: ...", errProblemFound)) to add detail.
var errProblemFound = errors.New("problem found")

// version is set at build time: go build -ldflags "-X main.version=v0.1.0"
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], deps{getenv: os.Getenv, lookupEnv: os.LookupEnv, newReader: newSDKReader, authDeps: realAuthDeps(), stdoutTTY: realTTY(os.Stdout), stderrTTY: realTTY(os.Stderr), updateExec: realUpdateExec, environ: os.Environ, mac: realMacDeps(os.Getenv)}, os.Stdout, os.Stderr)
	stop() // os.Exit skips defers, so clean up explicitly first
	os.Exit(code)
}

// deps are the outside-world dependencies, injected so tests can fake them.
type deps struct {
	getenv func(string) string
	// lookupEnv reports whether a variable is set at all (even to ""). Nil
	// (tests with only a getenv fake) falls back to "non-empty".
	lookupEnv func(string) (string, bool)
	newReader func(config.Config) (okta.Reader, error)
	// stdoutTTY / stderrTTY report whether the stream is a terminal; nil means
	// no. Styling needs the stream it decorates to be a terminal.
	stdoutTTY func() bool
	stderrTTY func() bool
	// updateExec runs the GitHub CLI for `update`; nil means the check fails
	// without running anything. environ is the process environment gh may
	// draw from; production injects os.Environ.
	updateExec updateExec
	environ    func() []string
	mac        macDeps // the local Mac, for `mac status`
	authDeps
}

func newSDKReader(cfg config.Config) (okta.Reader, error) {
	return okta.NewSDKReader(cfg.OrgURL, cfg.Token, okta.Options{UserAgent: "oktool/" + version})
}

// run is main without the side effects: everything it touches comes in as
// an argument, so tests can call it directly and inspect the exit code.
func run(ctx context.Context, args []string, d deps, stdout, stderr io.Writer) (code int) {
	started := time.Now()
	stats := &apiStatsCollector{}
	opts := &rootOptions{deps: stats.wrapDeps(d), debugSink: okta.NewDebugSink(stderr)}
	// The debug summary goes out once: before the CSV metadata object when a
	// CSV writer asks (that JSON stays the last stderr line), else at the end.
	var summaryOnce sync.Once
	summarize := func(exit int) {
		if opts.debug {
			summaryOnce.Do(func() {
				// App lines end here: the result line closes them, so none
				// follows the totals, CSV metadata or --api-stats JSON.
				opts.app.result(opts.debugCommand, opts.runCategory, exit)
				opts.debugSink.Summary(time.Since(started), exit)
			})
		}
	}
	defer func() {
		summarize(code)
		if opts.apiStats {
			stats.emit(stderr)
		}
	}()
	root := newRootCmd(opts)
	markFlagErrors(root)
	args = rewriteShortcut(args, d)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(&metaWriter{Writer: stderr, enabled: func() bool { return opts.apiStats }, c: stats, beforeMeta: func() { summarize(-1) }})

	executed, err := root.ExecuteContextC(ctx)
	// Safety net: if the budget refused an attempt, the run read incomplete
	// data, whatever a command did with the error. A success or a finding
	// computed from it is replaced by the stop. Caller cancellation still wins.
	if opts.budget.Exceeded() || opts.wait.Exceeded() {
		switch {
		case ctx.Err() != nil:
			err = ctx.Err()
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			// Keep a more specific cancellation from the command.
		case opts.budget.Exceeded():
			err = fmt.Errorf("--max-requests %d reached: %w", opts.budget.Limit(), okta.ErrRequestBudgetExceeded)
		default:
			err = fmt.Errorf("--max-wait %s: %w", opts.wait.Limit(), okta.ErrWaitBudgetExceeded)
		}
	}
	if err == nil {
		opts.runCategory = "OK"
		return exitOK
	}
	if errors.Is(err, errProblemFound) {
		// The command already printed its findings; nothing more to say.
		opts.runCategory = "FINDING"
		return exitProblem
	}

	e := classify(err)
	opts.runCategory = e.Code
	if e.Code == codeUsage && !errors.As(err, new(hintedError)) {
		e.Hint = usageHint(executed)
	}
	if errors.As(err, new(noNamedProfileError)) {
		e.Hint = noNamedProfileHint
		e.Message = strings.Replace(e.Message, "no saved profile;", "no saved profile "+opts.profile+";", 1)
		if opts.profileFromFile {
			e.Message = "profile " + opts.profile + " (from " + defaultsFileName + ") has no saved sign-in; run `okt init --profile " + opts.profile + "`"
		}
	}
	e.Message, e.Hint = opts.withProfile(e.Message), opts.withProfile(e.Hint)
	var parseErr flagParseError
	parseFailed := errors.As(err, &parseErr)
	// `group members --snapshot`: stdout is the snapshot or nothing, so every
	// error (even with -o json, even a usage error) goes to stderr as text.
	snapshotMode := false
	if executed != nil && commandName(executed) == "group members" {
		snapshotMode, _ = executed.Flags().GetBool("snapshot")
	}
	format := opts.output
	if parseFailed && executed != nil {
		var wantSnapshot bool
		format, wantSnapshot = requestedRouting(executed.Flags(), args, format)
		// Parse errors can precede --snapshot. Never override an already parsed true.
		snapshotMode = snapshotMode || wantSnapshot
	}
	if snapshotMode {
		fmt.Fprintf(stderr, "Error [%s]: %s\n", e.Code, e.Message)
		return exitError
	}
	if format == outputJSON {
		_ = output.WriteJSON(stdout, output.Failure(commandName(executed), e))
	} else {
		es := opts.styleErr()
		fmt.Fprintf(stderr, "%s %s\n", es.red("Error ["+e.Code+"]:"), e.Message)
		if e.Hint != "" {
			fmt.Fprintf(stderr, "%s %s\n", es.dim("Hint:"), e.Hint)
		}
	}
	return exitError
}

type flagParseError struct{ error }

func (e flagParseError) Unwrap() error { return e.error }

// Preserve each command's existing error policy (including redaction). Wrap
// children first so inherited handlers aren't wrapped more than once.
func markFlagErrors(cmd *cobra.Command) {
	for _, child := range cmd.Commands() {
		markFlagErrors(child)
	}
	handle := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		return flagParseError{handle(c, err)}
	})
}

// Recover both routing decisions with the same flag boundaries. A required
// value consumes its argument even when it looks like --snapshot or -o.
func requestedRouting(flags *pflag.FlagSet, args []string, format string) (string, bool) {
	var snapshot, invalidSnapshot bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		var f *pflag.Flag
		var value string
		var attached bool
		switch {
		case a == "--":
			return format, snapshot || invalidSnapshot
		case strings.HasPrefix(a, "--"):
			var name string
			name, value, attached = strings.Cut(a[2:], "=")
			f = flags.Lookup(name)
		case strings.HasPrefix(a, "-"):
			for j := 1; j < len(a); j++ {
				f = flags.ShorthandLookup(a[j : j+1])
				if f == nil || f.NoOptDefVal == "" || strings.HasPrefix(a[j+1:], "=") {
					value, attached = strings.TrimPrefix(a[j+1:], "="), j+1 < len(a)
					break
				}
			}
		}
		if f == nil {
			continue
		}
		if f.NoOptDefVal != "" {
			if f.Name == "snapshot" {
				if !attached {
					value = f.NoOptDefVal
				}
				v, err := strconv.ParseBool(value)
				snapshot = v
				invalidSnapshot = invalidSnapshot || err != nil
			}
			continue
		}
		if !attached {
			if i+1 == len(args) {
				break
			}
			i++
			value = args[i]
		}
		if f.Name == "output" {
			format = value
		}
	}
	return format, snapshot || invalidSnapshot
}

// commandName turns "okt user get" into "user get".
func commandName(c interface{ CommandPath() string }) string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(c.CommandPath(), "okt"))
}
