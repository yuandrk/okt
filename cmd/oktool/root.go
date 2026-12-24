package main

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/okta"
	"github.com/yuandrk/okt/internal/output"
)

const (
	outputText = "text"
	outputJSON = "json"
	outputCSV  = "csv"
	// outputMermaid prints a Mermaid flowchart (user get, why only).
	outputMermaid = "mermaid"
	// outputTree prints a human-readable tree (user get, why only).
	outputTree = "tree"
)

// annotationReadOnly marks a command as safe: it never writes to Okta.
// A test enforces that every runnable command has it.
const annotationReadOnly = "oktool/read-only"

// "Read-only" means: no Okta Management API mutation. It does not mean "no side
// effects": init/login/logout also carry annotationLocalState (they write the
// local profile and the OS secure store; init/login also open a browser).
var readOnly = map[string]string{annotationReadOnly: "true"}

// annotationCSV marks a command that supports --output csv. Only the
// app members and group members leaf commands carry it.
const annotationCSV = "oktool/csv-output"

// readOnlyCSV is readOnly plus annotationCSV. It is a separate map: readOnly is
// shared by every command and must never gain CSV support.
var readOnlyCSV = map[string]string{annotationReadOnly: "true", annotationCSV: "true"}

// annotationMermaid marks a command that supports --output mermaid.
const annotationMermaid = "oktool/mermaid-output"

// annotationTree marks a command that supports --output tree.
const annotationTree = "oktool/tree-output"

// readOnlyViews is readOnly plus annotationMermaid and annotationTree (separate
// map, like readOnlyCSV).
var readOnlyViews = map[string]string{annotationReadOnly: "true", annotationMermaid: "true", annotationTree: "true"}

// rootOptions holds flags shared by every subcommand plus the injected
// dependencies. Commands receive a pointer to it instead of using globals.
type rootOptions struct {
	deps
	output string
	// plain (--plain) turns terminal styling off.
	plain bool
	// apiStats (--api-stats) emits one JSON metadata line on stderr at the end.
	apiStats bool
	// debug (--debug) writes [DEBUG] lines about every HTTP attempt to stderr;
	// debugSink is the per-invocation sink run() builds for it.
	debug     bool
	debugSink *okta.DebugSink
	// app reports the application stages of a --debug run (nil: off).
	// profileSource says how the profile was chosen, never which one.
	// runCategory is how the run ended (OK, FINDING or an error code).
	app           *appDebug
	profileSource string
	runCategory   string
	debugCommand  string
	// maxRequests (--max-requests) caps Management API attempts for the whole
	// run; budget is built from it in PersistentPreRunE (nil: unlimited).
	maxRequests requestLimitValue
	budget      *okta.RequestBudget
	// maxWait (--max-wait) caps the cumulative retry delays the SDK schedules
	// for the whole run; wait is built from it the same way.
	maxWait waitLimitValue
	wait    *okta.WaitBudget
	// profileFlag is the raw --profile value. profile is the resolved name
	// ("default" when none was selected); profileExplicit is true when the
	// flag or OKTOOL_PROFILE chose it.
	profileFlag     string
	profile         string
	profileExplicit bool
	// orgURL is the org the last commandReader resolved (set by printOrg).
	orgURL string

	// defaults come from config.yaml (see defaults.go); defaultsErr is the
	// problem with it, if any. describe never loads the file.
	defaults        defaults
	defaultsPresent bool
	defaultsErr     error
	// profileFromFile: the profile came from config.yaml, not a flag or env.
	profileFromFile bool
}

// reader loads config from the environment (OKTA_ORG_URL and OKTA_API_TOKEN)
// and builds an Okta client. Only commandReader calls it, for the SSWS path;
// the browser-session path builds its reader there via newSessionReader.
func (o *rootOptions) reader() (okta.Reader, error) {
	cfg, err := config.Load(o.getenv)
	if err != nil {
		return nil, err
	}
	return o.newReader(cfg)
}

// print renders a successful result: JSON envelope, or text via textFn.
func (o *rootOptions) print(cmd *cobra.Command, result any, textFn func(io.Writer) error) error {
	if o.output == outputJSON {
		return output.WriteJSON(cmd.OutOrStdout(), output.Success(commandName(cmd), result))
	}
	return textFn(cmd.OutOrStdout())
}

func newRootCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "okt",
		Short: "Explain and audit Okta access (read-only)",
		Long: `okt explains and audits Okta access. It never changes anything in Okta.

For scripts and AI agents: use --output json. Every command then prints exactly
one JSON document to stdout: {"schema_version","command","ok","result","error"}.
Run "okt describe -o json" for the full machine-readable contract.`,
		Version: version,
		// We print errors and choose exit codes ourselves in run().
		SilenceUsage:  true,
		SilenceErrors: true,
		// `oktool nope` must be a USAGE error, not silently show help.
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// One budget per invocation, carried by the context so every reader
			// (SSWS or Bearer) built by the command draws from it.
			// --max-wait does not apply to --follow, whose polling waits are a
			// separate mechanism: refuse the combination before any request.
			follow, _ := cmd.Flags().GetBool("follow")
			if opts.maxWait.set && follow {
				return usageError{errors.New("--max-wait caps SDK retry delays and does not apply to --follow (its polling waits are bounded by --for)")}
			}
			if opts.debug && opts.debugSink != nil {
				opts.app = newAppDebug(opts.debugSink)
				opts.debugCommand = commandName(cmd)
				cmd.SetContext(withAppDebug(okta.WithDebug(cmd.Context(), opts.debugSink), opts.app))
				opts.profileSource = profileSrcNone
				// The run line is written whatever the rest of this hook decides.
				defer func() { opts.app.run(opts.debugCommand, opts.output, opts.profileSource) }()
			}
			opts.budget = opts.maxRequests.budget()
			opts.wait = opts.maxWait.budget()
			if opts.budget != nil || opts.wait != nil {
				ctx := okta.WithRequestBudget(cmd.Context(), opts.budget)
				cmd.SetContext(okta.WithWaitBudget(ctx, opts.wait))
				// Follow is a live stream and prints its own explicit stop notice.
				if !follow {
					cmd.SetOut(budgetOutput{cmd.OutOrStdout(), opts.budget, opts.wait})
				}
			}
			opts.loadDefaultsForRun(commandName(cmd))
			if opts.defaultsErr != nil && !tolerantOfBadDefaults(cmd) {
				return opts.defaultsErr
			}
			// These never touch Okta: a bad profile must not block them.
			if name := commandName(cmd); name != "update" && name != "mac status" {
				if err := opts.resolveProfile(cmd); err != nil {
					return err
				}
			}
			opts.applyDefaults(cmd)
			switch opts.output {
			case outputText, outputJSON:
			case outputCSV:
				if cmd.Annotations[annotationCSV] != "true" {
					return usageError{fmt.Errorf("--output csv is only supported by app members, app orphaned, app unused, group apps, group empty, group members, user access, user search, users, users no-mfa, users stale and apps")}
				}
			case outputMermaid:
				if cmd.Annotations[annotationMermaid] != "true" {
					return usageError{fmt.Errorf("--output mermaid is only supported by user get and access check")}
				}
			case outputTree:
				if cmd.Annotations[annotationTree] != "true" {
					return usageError{fmt.Errorf("--output tree is only supported by user get and access check")}
				}
			default:
				return usageError{fmt.Errorf("invalid --output %q: want text, json, csv (app members, app orphaned, app unused, group apps, group empty, group members, user access, user search, users, users no-mfa, users stale and apps only), mermaid or tree (user get and access check only)", opts.output)}
			}
			return nil
		},
	}
	// Shell completion is a local convenience, not part of the agent contract.
	cmd.CompletionOptions.HiddenDefaultCmd = true
	cmd.PersistentFlags().StringVarP(&opts.output, "output", "o", outputText, "text or json; mermaid (diagram source) or tree (terminal tree) for user get and access check\ncsv: apps, users, users stale, users no-mfa, user access, user search,\napp members, app orphaned, app unused, group apps, group empty, group members\n(one page or report; not with --user or --snapshot)")
	cmd.PersistentFlags().BoolVar(&opts.plain, "plain", false, "no color or bold (also off when not a terminal, NO_COLOR set or TERM=dumb)")
	cmd.PersistentFlags().BoolVar(&opts.apiStats, "api-stats", false, "API attempts, 429s, transport failures and limits as JSON on stderr\n(merged into CSV metadata)")
	cmd.PersistentFlags().BoolVar(&opts.debug, "debug", false, "[DEBUG] app lines: OAuth scopes, stages, reason codes; HTTP traces on stderr.\nstdout, exit codes and JSON are unchanged. Metadata may include IDs or cursors;\nreview the whole stderr file before sharing")
	cmd.PersistentFlags().Var(&opts.maxRequests, "max-requests", "cap Management API attempts, including retries and pages (default unlimited)\n0 allows none; over the cap: REQUEST_BUDGET_EXCEEDED, exit 2")
	cmd.PersistentFlags().Var(&opts.maxWait, "max-wait", "cap scheduled retry delays after 429s or dropped connections (default unlimited)\n0 allows none; over the cap: WAIT_BUDGET_EXCEEDED, exit 2\nuse a Go duration, e.g. 10s; not with logs failures --follow")
	cmd.PersistentFlags().StringVar(&opts.profileFlag, "profile", "", "org profile (a-z, 0-9, _, -; default \"default\"); overrides OKTOOL_PROFILE\nnot with OKTA_ORG_URL/OKTA_API_TOKEN")
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return usageError{err} })

	cmd.AddCommand(
		newInitCmd(opts),
		newLoginCmd(opts),
		newLogoutCmd(opts),
		newConfigCmd(opts),
		newDoctorCmd(opts),
		newWhoamiCmd(opts),
		newUserCmd(opts),
		newUsersCmd(opts),
		newAppsCmd(opts),
		newAppCmd(opts),
		newAdminsCmd(opts),
		newAuditCmd(opts),
		newGroupCmd(opts),
		newAccessCmd(opts),
		newWhyCmd(opts),
		newOpenCmd(opts),
		newLogsCmd(opts),
		newEventCmd(opts),
		newMacCmd(opts),
		newDescribeCmd(opts),
		newUpdateCmd(opts),
	)
	return cmd
}

// tolerantOfBadDefaults: config and doctor report a broken defaults file
// themselves; describe never reads it.
func tolerantOfBadDefaults(cmd *cobra.Command) bool {
	switch commandName(cmd) {
	case "config", "doctor", "describe", "mac status", "update", "help":
		return true
	}
	return strings.HasPrefix(commandName(cmd), "completion")
}

// applyDefaults applies the file's output and since defaults. A flag the user
// passed always wins; the flags' own defaults (shown by --help) are untouched.
// Interactive commands (init, login) keep text output.
func (o *rootOptions) applyDefaults(cmd *cobra.Command) {
	if o.defaultsErr != nil {
		return
	}
	if f := cmd.Flags().Lookup("output"); o.defaults.Output != "" && (f == nil || !f.Changed) && cmd.Annotations[annotationInteractive] != "true" {
		o.output = o.defaults.Output
	}
	if f := cmd.Flags().Lookup("since"); o.defaults.Since != "" && f != nil && !f.Changed {
		_ = f.Value.Set(o.defaults.Since) // validated at load; Changed stays false
	}
}

// usageArgs wraps a cobra args validator so its errors are classified USAGE.
func usageArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := v(cmd, args); err != nil {
			return usageError{err}
		}
		return nil
	}
}

// shortcutArgs is the validator of a parent that has a `get` shortcut. The
// shortcut itself is resolved before cobra runs (see rewriteShortcut), so the
// parent only ever sees no arguments here.
func shortcutArgs(parent string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) > 0 {
			return usageError{fmt.Errorf("unknown command %q for %q (see `okt %s --help`)", args[0], cmd.CommandPath(), parent)}
		}
		return nil
	}
}

// rewriteShortcut turns `okt user <ref> ...` / `okt app <ref> ...` into
// `okt user get <ref> ...` (a subcommand name always wins) so cobra runs the
// real leaf command with all its hooks, profile and scope checks included.
func rewriteShortcut(args []string, d deps) []string {
	probe := newRootCmd(&rootOptions{deps: d})
	for i := range args {
		// rest may hold flags given before the command name (okt -o json user x).
		c, rest, err := probe.Find(args[:i+1])
		if err != nil || (c.CommandPath() != "okt user" && c.CommandPath() != "okt app") || hasPositional(c, rest) {
			continue
		}
		c2, a, err := probe.Find(args)
		if err != nil || c2 != c || !hasPositional(c, a) {
			return args
		}
		out := append([]string(nil), args[:i+1]...)
		out = append(out, "get")
		return append(out, args[i+1:]...)
	}
	return args
}

// hasPositional reports whether args (after the command name) contain a
// non-flag token, skipping the values of flags that take one.
func hasPositional(c *cobra.Command, args []string) bool {
	c.InheritedFlags() // merges persistent flags into c.Flags()
	fs := c.Flags()
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return i+1 < len(args)
		case strings.HasPrefix(a, "--"):
			if f := fs.Lookup(a[2:]); !strings.Contains(a, "=") && f != nil && f.NoOptDefVal == "" {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if f := fs.ShorthandLookup(a[1:2]); len(a) == 2 && f != nil && f.NoOptDefVal == "" {
				i++
			}
		default:
			return true
		}
	}
	return false
}
