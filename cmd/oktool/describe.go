package main

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/yuandrk/okt/internal/config"
	"github.com/yuandrk/okt/internal/output"
	"github.com/yuandrk/okt/internal/why"
)

// The describe output is generated from the live cobra command tree, so it
// can never drift from what the binary actually accepts.

type describeResult struct {
	Tool          string         `json:"tool"`
	Version       string         `json:"version"`
	SchemaVersion string         `json:"schema_version"`
	ReadOnly      bool           `json:"read_only"`
	ReadOnlyMeans string         `json:"read_only_means"`
	AuthModes     []authModeSpec `json:"auth_modes"`
	Usage         string         `json:"usage"`
	Env           []envSpec      `json:"env"`
	ExitCodes     []exitCodeSpec `json:"exit_codes"`
	ErrorCodes    []errorSpec    `json:"error_codes"`
	ReasonCodes   []why.CodeSpec `json:"reason_codes"` // findings of `why`
	GlobalFlags   []flagSpec     `json:"global_flags"`
	Commands      []commandSpec  `json:"commands"`
}

type authModeSpec struct {
	Mode        string   `json:"mode"`
	Selected    string   `json:"selected_when"`
	Commands    []string `json:"commands"`
	Credential  string   `json:"credential"`
	Interactive bool     `json:"interactive"`
}

type envSpec struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	UsedFor  string `json:"used_for,omitempty"`
	Secret   bool   `json:"secret"`
	Example  string `json:"example,omitempty"`
}

type exitCodeSpec struct {
	Code    int    `json:"code"`
	Meaning string `json:"meaning"`
}

type flagSpec struct {
	Name      string `json:"name"`
	Shorthand string `json:"shorthand,omitempty"`
	Type      string `json:"type"`
	Default   string `json:"default"`
	Usage     string `json:"usage"`
}

type commandSpec struct {
	Command  string `json:"command"` // e.g. "user get"
	Usage    string `json:"usage"`   // e.g. "okt user get <id|login>"
	Summary  string `json:"summary"`
	ReadOnly bool   `json:"read_only"`
	// Additive, omitted when false: side effects other than Okta mutations.
	WritesLocalState bool       `json:"writes_local_state,omitempty"`
	Interactive      bool       `json:"interactive,omitempty"`
	Flags            []flagSpec `json:"flags"`
	Examples         []string   `json:"examples,omitempty"`
	// Additive: OAuth scopes a browser session must have been granted.
	RequiredScopes []string `json:"required_scopes,omitempty"`
	// Additive: scopes needed only while a flag is set (why --policies).
	ConditionalScopes []conditionalScope `json:"conditional_scopes,omitempty"`
}

func newDescribeCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "describe [command]",
		Short: "Print the machine-readable contract (commands, flags, codes)",
		Long: "Print everything a script or AI agent needs to drive okt. Best used with -o json.\n" +
			"Name one command to get only its syntax, flags, examples and scopes.",
		Example:     "  okt describe -o json\n  okt describe access check -o json",
		Args:        usageArgs(cobra.ArbitraryArgs),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			res := buildDescribe(cmd.Root())
			if len(args) > 0 {
				one, err := describeOne(res, args)
				if err != nil {
					return err
				}
				return opts.print(cmd, one, func(w io.Writer) error { return printDescribeOneText(w, one) })
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printDescribeText(w, res) })
		},
	}
}

func buildDescribe(root *cobra.Command) describeResult {
	res := describeResult{
		Tool:          root.Name(),
		Version:       version,
		SchemaVersion: output.SchemaVersion,
		ReadOnly:      true,
		ReadOnlyMeans: "No Okta Management API mutations. It does not mean no side effects: commands with writes_local_state write the local profile and the OS secure store, and interactive commands open a browser.",
		AuthModes: []authModeSpec{
			{"ssws_env", "OKTA_ORG_URL or OKTA_API_TOKEN is set, even empty (both must then be valid); always wins, never mixed with a saved session", []string{"access check", "admins", "app get", "app link", "app members", "app orphaned", "app unused", "apps", "audit", "doctor", "event", "group apps", "group diff", "group empty", "group members", "group source", "logs changes", "logs device-access", "logs failures", "logs spray", "open app", "open group", "open user", "user access", "user devices", "user diff", "user factors", "user fastpass", "user get", "user peers", "user psso", "user search", "user timeline", "user troubleshoot", "users", "users no-mfa", "users stale", "whoami", "why"}, "SSWS API token from the environment", false},
			{"browser_session", "neither variable is set and `okt init` saved a profile", withDoctor(browserCommands()), "OAuth access token, read-only scopes (okta.logs.read okta.users.read okta.groups.read okta.apps.read okta.roles.read), short-lived, kept in the OS secure store; each command needs only its required_scopes, plus conditional_scopes while that flag is set (the optional okta.policies.read and okta.devices.read are never requested unless `okt init|login --add-scope <scope>` opts in; error INSUFFICIENT_SCOPE otherwise, before any Okta request); renew with `okt login` (error LOGIN_REQUIRED)", true},
		},
		Usage: "Pass --output json for one JSON envelope on stdout: {schema_version, command, ok, result, error}. Branch on exit code and error.code, never on message text. Only app members, app orphaned, app unused, group apps, group empty, group members, user access, user search, users, users no-mfa, users stale and apps support --output csv (not --snapshot or --user). Paginated listings (app members, group apps, group empty, group members, user access, user search, users, users no-mfa, users stale, apps) write one bounded page on stdout and JSON page metadata (cursor) on stderr on success; app unused writes a non-paginated report for the scanned window as rows on stdout and JSON report metadata (window, effective_since, scan_complete, counts) on stderr. Only user get and access check (and legacy why) support --output mermaid: a Mermaid flowchart on stdout (text-mode errors on stderr, same exit codes); never use it for parsing, use json. Only user get and access check (and legacy why) also support --output tree: a human-readable tree for terminals (Org line and errors as in text mode); also not for parsing.",
		Env: []envSpec{
			{Name: config.EnvOrgURL, Required: false, UsedFor: "ssws_env (required there, together with " + config.EnvAPIToken + ")", Example: "https://dev-123.okta.com"},
			{Name: config.EnvAPIToken, Required: false, UsedFor: "ssws_env (required there, together with " + config.EnvOrgURL + ")", Secret: true},
			{Name: envProfile, Required: false, UsedFor: "browser_session: selects a named org profile, like --profile (the flag wins); cannot be combined with " + config.EnvOrgURL + "/" + config.EnvAPIToken, Example: "prod"},
		},
		ExitCodes: []exitCodeSpec{
			{exitOK, "OK"},
			{exitProblem, "Ran fine and found a problem; for access check (legacy why): verdict BLOCKED or INCONCLUSIVE"},
			{exitError, "Tool error; see error.code"},
		},
		ErrorCodes:  errorSpecs,
		ReasonCodes: why.Codes(),
		GlobalFlags: flagSpecs(root.PersistentFlags()),
	}
	walk(root, func(c *cobra.Command) {
		// Exclude help-only parents like "user", but keep "users --status".
		if c == root || !c.Runnable() || (c.HasSubCommands() && !describeParents[commandName(c)]) || isMeta(c) {
			return
		}
		res.Commands = append(res.Commands, commandSpec{
			Command:  commandName(c),
			Usage:    c.UseLine(),
			Summary:  c.Short,
			ReadOnly: c.Annotations[annotationReadOnly] == "true",

			WritesLocalState:  c.Annotations[annotationLocalState] == "true",
			Interactive:       c.Annotations[annotationInteractive] == "true",
			Flags:             flagSpecs(c.LocalNonPersistentFlags()),
			Examples:          splitExamples(c.Example),
			RequiredScopes:    commandScopes[commandName(c)],
			ConditionalScopes: conditionalScopes[commandName(c)],
		})
	})
	sort.Slice(res.Commands, func(i, j int) bool { return res.Commands[i].Command < res.Commands[j].Command })
	return res
}

// describeParents are runnable parents that stay in the inventory next to their
// subcommands (`users --status` and `users stale`).
var describeParents = map[string]bool{"users": true}

// isMeta reports cobra's built-in help/completion commands (and their children).
func isMeta(c *cobra.Command) bool {
	for ; c != nil; c = c.Parent() {
		if c.Name() == "help" || c.Name() == "completion" {
			return true
		}
	}
	return false
}

func walk(c *cobra.Command, fn func(*cobra.Command)) {
	fn(c)
	for _, sub := range c.Commands() {
		walk(sub, fn)
	}
}

func flagSpecs(fs *pflag.FlagSet) []flagSpec {
	out := []flagSpec{}
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden || f.Name == "help" || f.Name == "version" {
			return
		}
		out = append(out, flagSpec{f.Name, f.Shorthand, f.Value.Type(), f.DefValue, f.Usage})
	})
	return out
}

func splitExamples(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func printDescribeText(w io.Writer, r describeResult) error {
	fmt.Fprintf(w, "%s %s (schema %s), read-only: %t (no Okta mutations; see read_only_means)\n\nCommands:\n", r.Tool, r.Version, r.SchemaVersion, r.ReadOnly)
	for _, c := range r.Commands {
		fmt.Fprintf(w, "  %-40s %s\n", c.Usage, c.Summary)
	}
	fmt.Fprintln(w, "\nExit codes:")
	for _, e := range r.ExitCodes {
		fmt.Fprintf(w, "  %d  %s\n", e.Code, e.Meaning)
	}
	fmt.Fprintln(w, "\nReason codes (access check):")
	for _, c := range r.ReasonCodes {
		kind := "warning"
		switch {
		case c.Blocking:
			kind = "blocking"
		case c.Inconclusive:
			kind = "inconclusive"
		}
		fmt.Fprintf(w, "  %-22s %-12s %s\n", c.Code, kind, c.Meaning)
	}
	fmt.Fprintln(w, "\nError codes:")
	for _, e := range r.ErrorCodes {
		fmt.Fprintf(w, "  %-16s %s\n", e.Code, e.Meaning)
	}
	_, err := fmt.Fprintln(w, "\nFor the full contract: okt describe -o json")
	return err
}

// withDoctor adds `doctor` and `whoami`: it works in both modes and has no fixed required
// scope (it reports which scopes are missing), so it is not in commandScopes.
func withDoctor(cmds []string) []string {
	out := append(append([]string(nil), cmds...), "doctor", "whoami")
	sort.Strings(out)
	return out
}

// describeOneResult is the compact answer of `okt describe <command>`. Shared
// fields keep the name and shape they have in describeResult; the global flags
// are listed by name only, because their full text is most of the contract.
type describeOneResult struct {
	Tool            string         `json:"tool"`
	Version         string         `json:"version"`
	Commands        []commandSpec  `json:"commands"` // always exactly one
	ExitCodes       []exitCodeSpec `json:"exit_codes"`
	GlobalFlagNames []string       `json:"global_flag_names"`
}

// describeOne selects one command from the full contract. The name may come as
// separate words or as one quoted argument.
func describeOne(full describeResult, args []string) (describeOneResult, error) {
	name := strings.Join(strings.Fields(strings.Join(args, " ")), " ")
	var group []string
	for _, c := range full.Commands {
		if c.Command == name {
			res := describeOneResult{Tool: full.Tool, Version: full.Version, Commands: []commandSpec{c}, ExitCodes: full.ExitCodes}
			for _, f := range full.GlobalFlags {
				res.GlobalFlagNames = append(res.GlobalFlagNames, f.Name)
			}
			return res, nil
		}
		if name != "" && strings.HasPrefix(c.Command, name+" ") {
			group = append(group, c.Command)
		}
	}
	if len(group) > 0 {
		return describeOneResult{}, hintedError{
			usageError{fmt.Errorf("%q is a command group, not a command", name)},
			"Describe one of its commands: " + strings.Join(group, ", "),
		}
	}
	return describeOneResult{}, hintedError{
		usageError{fmt.Errorf("unknown command %q", name)},
		"Run `okt describe` to list the commands; Example: okt describe access check -o json",
	}
}

func printDescribeOneText(w io.Writer, r describeOneResult) error {
	c := r.Commands[0]
	fmt.Fprintf(w, "%s\n\nUsage:\n  %s\n", c.Summary, c.Usage)
	if len(c.Flags) > 0 {
		fmt.Fprintln(w, "\nFlags:")
		for _, f := range c.Flags {
			fmt.Fprintf(w, "  --%-14s %s\n", f.Name, f.Usage)
		}
	}
	if len(c.Examples) > 0 {
		fmt.Fprintln(w, "\nExamples:")
		for _, e := range c.Examples {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
	if len(c.RequiredScopes) > 0 {
		fmt.Fprintf(w, "\nRequired scopes: %s\n", strings.Join(c.RequiredScopes, " "))
	}
	for _, s := range c.ConditionalScopes {
		fmt.Fprintf(w, "With --%s also: %s\n", s.Flag, strings.Join(s.Scopes, " "))
	}
	_, err := fmt.Fprintf(w, "\nGlobal flags: --%s\n", strings.Join(r.GlobalFlagNames, ", --"))
	return err
}
