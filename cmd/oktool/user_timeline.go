package main

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

const (
	defaultTimelineLimit = 50
	sourceChange         = "change"
	sourceFailure        = "failure"
)

// timelineEntry is one row of `user timeline`. Part of the contract: it only
// re-labels fields of the existing change and failure events.
type timelineEntry struct {
	Time   string             `json:"time"`
	Source string             `json:"source"` // "change" or "failure"
	Kind   string             `json:"kind"`   // change code, or "<event_type> <outcome>" for failures
	Actor  *okta.ChangeActor  `json:"actor,omitempty"`
	Object *okta.ChangeObject `json:"object,omitempty"`
	Reason string             `json:"reason,omitempty"`
	Hint   string             `json:"hint,omitempty"`
	at     time.Time          // parsed Time, for ordering only
}

// userTimelineResult is the JSON `result` of `user timeline`. entries is never null.
type userTimelineResult struct {
	UserID            string          `json:"user_id"`
	Login             string          `json:"login"`
	Since             string          `json:"since"`
	Until             string          `json:"until"`
	Entries           []timelineEntry `json:"entries"`
	Truncated         bool            `json:"truncated"`
	ChangesTruncated  bool            `json:"changes_truncated"`
	FailuresTruncated bool            `json:"failures_truncated"`
}

func newUserTimelineCmd(opts *rootOptions) *cobra.Command {
	var since string
	var limit int
	cmd := &cobra.Command{
		Use:   "timeline <user> [--since 24h] [--limit 50]",
		Short: "One newest-first list of administrative changes and failed sign-ins of one user",
		Long: `Merge what "logs changes --user" and "logs failures --user" return into one
list, newest first, so you do not have to interleave two outputs.

<user> is an Okta user ID or login and must exist (an unknown user is
NOT_FOUND, before any log is read). Both queries use the same fixed window
[now-since, now] and the resolved user ID: changes that targeted the user
(source "change", kind = the change code such as GROUP_ADDED; actor and object
as in logs changes) and failed sign-ins plus sign-on policy denials whose recorded actor is the
user's ID or current login (events under an older login are not included;
source "failure", kind = "<event_type> <outcome>", e.g. "user.session.start
FAILURE"; reason and hint as in logs failures).

Each source is asked for up to --limit events, the two lists are merged by time
(ties: change before failure, then each source's own order) and cut to --limit.
"truncated" is true when either source reported more events or the merge cut
entries; "changes_truncated" and "failures_truncated" say which source is
partial. Any error from either source exits 2 with no partial result.

Covered only: the allowlisted change types of logs changes (SUCCESS) and the
failure kinds of logs failures (user.session.start FAILURE,
policy.evaluate_sign_on DENY). An empty list does not prove that nothing
happened.

--since is whole days (e.g. 7d) or a Go duration (e.g. 90m, 24h), positive, at most 7d (168h).
--limit is 1..100 (default 50). A completed run exits 0, also with entries.`,
		Example: `  okt user timeline alice@example.com -o json
  okt user timeline 00u1abcd2EFGH3ij4k5L --since 7d --limit 100 -o json`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			user := args[0]
			base, err := buildSessionFailuresQuery(user, since, limit, logsNow())
			if err != nil {
				return err
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			u, err := r.GetUser(cmd.Context(), user)
			if err != nil {
				return err
			}
			if !okta.IsOktaUserID(u.ID) {
				return fmt.Errorf("get user: %w: unexpected user ID in response", okta.ErrAPI)
			}
			ch, err := r.ListUserChanges(cmd.Context(), okta.UserChangesQuery{UserID: u.ID, Since: base.Since, Until: base.Until, Limit: limit})
			if err != nil {
				return err
			}
			fq := base
			fq.Actor = u.ID
			fq.Outcome = okta.OutcomeAll
			// Also match events recorded with the current login (e.g. actor.id
			// "unknown"); events under an older login are not included.
			if okta.ValidateActor(u.Login) == nil {
				fq.ActorLogin = u.Login
			}
			fl, err := r.ListSessionStartFailures(cmd.Context(), fq)
			if err != nil {
				return err
			}
			out := mergeTimeline(ch, fl, limit)
			out.UserID = u.ID
			out.Login = u.Login
			out.Since = okta.FormatLogTime(base.Since)
			out.Until = okta.FormatLogTime(base.Until)
			return opts.print(cmd, out, func(w io.Writer) error { return printUserTimelineText(w, out) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt user timeline --help`")}
	})
	cmd.Flags().StringVar(&since, "since", "24h", fmt.Sprintf("look-back window: days (7d) or Go duration (24h), max %dh (7d)", int(okta.MaxLogWindow/time.Hour)))
	cmd.Flags().IntVar(&limit, "limit", defaultTimelineLimit, fmt.Sprintf("maximum entries to return (and to request from each source), 1..%d", okta.MaxLogLimit))
	return cmd
}

// mergeTimeline is pure: newest first; ties by source ("change" before
// "failure"), then the source's own order (the sort is stable).
func mergeTimeline(ch okta.UserChanges, fl okta.SessionFailures, limit int) userTimelineResult {
	entries := make([]timelineEntry, 0, len(ch.Events)+len(fl.Events))
	for _, e := range ch.Events {
		actor := e.Actor
		entries = append(entries, timelineEntry{Time: e.Published, Source: sourceChange, Kind: e.Change, Actor: &actor, Object: e.Object, at: parseLogTime(e.Published)})
	}
	for _, e := range fl.Events {
		entries = append(entries, timelineEntry{Time: e.Published, Source: sourceFailure, Kind: e.EventType + " " + e.Outcome, Reason: e.Reason, Hint: e.Hint, at: parseLogTime(e.Published)})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if !a.at.Equal(b.at) {
			return a.at.After(b.at)
		}
		return a.Source < b.Source
	})
	cut := len(entries) > limit
	if cut {
		entries = entries[:limit]
	}
	return userTimelineResult{
		Entries:           entries,
		ChangesTruncated:  ch.Truncated,
		FailuresTruncated: fl.Truncated,
		Truncated:         ch.Truncated || fl.Truncated || cut,
	}
}

func parseLogTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

func printUserTimelineText(w io.Writer, r userTimelineResult) error {
	fmt.Fprintf(w, "Timeline of %s (%s), %s to %s, newest first\n", groupText(r.Login), groupText(r.UserID), groupText(r.Since), groupText(r.Until))
	if len(r.Entries) == 0 {
		_, err := fmt.Fprintln(w, "None recorded in this window (this covers only the allowlisted change event types, user.session.start FAILURE and policy.evaluate_sign_on DENY events).")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, e := range r.Entries {
		var detail string
		switch e.Source {
		case sourceChange:
			actor := "-"
			if a := e.Actor; a != nil {
				actor = groupText(a.Login)
				if actor == "" {
					actor = groupText(a.ID)
				}
				if actor == "" {
					actor = "-"
				}
				if a.Type != "" {
					actor += " (" + groupText(a.Type) + ")"
				}
			}
			detail = "by " + strings.ReplaceAll(actor, "\t", " ")
			if o := e.Object; o != nil {
				name := groupText(o.Name)
				if name == "" {
					name = groupText(o.ID)
				}
				detail += " " + groupText(o.Type) + " " + name
			}
		default:
			detail = groupText(e.Reason)
			if detail == "" {
				detail = "-"
			}
			if e.Hint != "" {
				detail += " (" + groupText(e.Hint) + ")"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", groupText(e.Time), groupText(e.Source), groupText(e.Kind), detail)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if r.Truncated {
		var which []string
		if r.ChangesTruncated {
			which = append(which, "changes")
		}
		if r.FailuresTruncated {
			which = append(which, "failures")
		}
		msg := "More matching events exist or entries were cut; raise --limit or narrow --since."
		if len(which) > 0 {
			msg = "Partial: " + strings.Join(which, " and ") + " truncated. " + msg
		}
		_, err := fmt.Fprintln(w, msg)
		return err
	}
	return nil
}
