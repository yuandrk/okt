package main

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// Follow mode of `logs failures`: a human tails failures during a call. Text
// only (the JSON contract is one document per command) and long-running, so
// agents must not use it.
const (
	defaultFollowFor    = "30m"
	maxFollowFor        = 2 * time.Hour
	defaultFollowSince  = 5 * time.Minute // first window when --since is not given
	followInterval      = 15 * time.Second
	maxFollowBackoff    = 2 * time.Minute
	followOverlap       = 2 * time.Minute // System Log ingestion delay
	followHeartbeat     = 2 * time.Minute
	maxFollowLookback   = 10 * time.Minute // widest window of one poll after a stall
	followDedupeEntries = 5000
)

// followSleep waits d or until ctx is done (then it returns ctx.Err()).
// Tests replace it with a fake that advances logsNow.
var followSleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type followFlags struct {
	user, app, since, outcome, forStr string
	details, withSuccess              bool
}

// checkFollowFlags rejects follow-only flags without --follow and --follow
// with a non-text output or an explicit --limit (follow reads up to
// MaxLogLimit events per poll).
func checkFollowFlags(cmd *cobra.Command, output string, follow bool) error {
	if !follow {
		if cmd.Flags().Changed("for") {
			return usageError{errors.New("--for only applies with --follow")}
		}
		if cmd.Flags().Changed("with-success") {
			return usageError{errors.New("--with-success only applies with --follow")}
		}
		return nil
	}
	if output != outputText {
		return usageError{errors.New("--follow prints a live text stream: use text output (no -o json or csv)")}
	}
	if cmd.Flags().Changed("limit") {
		return usageError{errors.New("--limit does not apply with --follow")}
	}
	return nil
}

// seenSet is a bounded set of event IDs; the oldest entry is evicted first.
type seenSet struct {
	max   int
	order *list.List
	items map[string]*list.Element
}

func newSeenSet(max int) *seenSet {
	return &seenSet{max: max, order: list.New(), items: map[string]*list.Element{}}
}

// add reports whether id was new.
func (s *seenSet) add(id string) bool {
	if _, ok := s.items[id]; ok {
		return false
	}
	s.items[id] = s.order.PushBack(id)
	if s.order.Len() > s.max {
		old := s.order.Front()
		s.order.Remove(old)
		delete(s.items, old.Value.(string))
	}
	return true
}

func runLogsFollow(cmd *cobra.Command, opts *rootOptions, f followFlags) error {
	forDur, err := time.ParseDuration(f.forStr)
	if err != nil || forDur <= 0 || forDur > maxFollowFor {
		return usageError{fmt.Errorf("invalid --for: want a positive Go duration of at most %s, such as 30m", maxFollowFor)}
	}
	sinceStr := f.since
	if !cmd.Flags().Changed("since") {
		sinceStr = defaultFollowSince.String()
	}
	start := logsNow()
	q, err := buildLogsFailuresQuery(f.user, f.app, sinceStr, okta.MaxLogLimit, start)
	if err != nil {
		return err
	}
	q.Details = f.details
	if f.withSuccess {
		if f.user == "" || f.app != "" {
			return usageError{errors.New("--with-success needs --user and cannot be combined with --app")}
		}
		if f.outcome != okta.OutcomeAll {
			return usageError{errors.New("--with-success only works with --outcome all (the default)")}
		}
		q.IncludeSuccess = true
	}
	switch f.outcome {
	case okta.OutcomeAll, okta.OutcomeFailure, okta.OutcomeDeny:
		q.Outcome = f.outcome
	default:
		return usageError{errors.New("invalid --outcome: want all, failure or deny")}
	}
	if f.app != "" && f.outcome == okta.OutcomeFailure {
		return usageError{errors.New("--outcome failure does not apply with --app: failed session starts have no app; use deny or all")}
	}
	r, err := opts.commandReader(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	w := cmd.OutOrStdout()
	if f.app != "" {
		fmt.Fprintf(w, "Following SSO denials for app %s (successful sign-ins are not shown); polling every %s for up to %s (Ctrl+C to stop). New events can take up to a minute to appear.\n", f.app, followInterval, f.forStr)
	} else if f.withSuccess {
		fmt.Fprintf(w, "Following sign-ins (successes and failures) and sign-on policy denials for %s; polling every %s for up to %s (Ctrl+C to stop). New events can take up to a minute to appear.\n", f.user, followInterval, f.forStr)
	} else {
		fmt.Fprintf(w, "Following FAILED sign-ins and sign-on policy denials for %s (successful sign-ins are not shown); polling every %s for up to %s (Ctrl+C to stop). New events can take up to a minute to appear.\n", f.user, followInterval, f.forStr)
	}

	seen := newSeenSet(followDedupeEntries)
	deadline := start.Add(forDur)
	interval := followInterval
	lastOutput := start
	lastUntil := q.Until // Until of the last poll that covered its window
	stopped := func(msg string) error {
		_, err := fmt.Fprintln(w, msg)
		return err
	}
	for poll := 0; ; poll++ {
		now := logsNow()
		if ctx.Err() != nil {
			return stopped("stopped (interrupted)")
		}
		pq := q
		if poll > 0 {
			// Resume from the last covered instant minus the overlap, so a
			// backoff or a slow poll leaves no hole; dedupe absorbs the
			// re-read. The window is capped at maxFollowLookback.
			pq.Until = now.UTC().Truncate(time.Millisecond)
			pq.Since = lastUntil.Add(-followOverlap)
			if floor := pq.Until.Add(-maxFollowLookback); pq.Since.Before(floor) {
				pq.Since = floor
				if gap := floor.Sub(lastUntil); gap > 0 {
					fmt.Fprintf(w, "! gap of %s: some events may be missed\n", gap.Round(time.Second))
					lastOutput = now
				}
			}
			if !pq.Since.Before(pq.Until) {
				pq.Since = pq.Until.Add(-time.Millisecond)
			}
		}
		res, err := r.ListSessionStartFailures(ctx, pq)
		switch {
		case err == nil:
			lastUntil = pq.Until
			interval = followInterval
			printed, perr := printFollowBatch(w, res.Events, seen, opts.style())
			if perr != nil {
				return perr
			}
			if res.Truncated {
				fmt.Fprintf(w, "! more than %d events in one poll; some may be missed\n", okta.MaxLogLimit)
				printed = true
			}
			if printed {
				lastOutput = now
			}
		case ctx.Err() != nil:
			return stopped("stopped (interrupted)")
		case errors.Is(err, okta.ErrLogPageBudget):
			fmt.Fprintln(w, "! poll hit the page limit (LOG_PAGE_LIMIT); events may be missed; continuing from now")
			lastUntil = pq.Until
			lastOutput = now
		case errors.Is(err, okta.ErrRateLimited):
			interval = min(interval*2, maxFollowBackoff)
			fmt.Fprintf(w, "! rate limited by Okta (RATE_LIMITED); this poll returned nothing, the next one re-reads the missed window; next poll in %s\n", interval)
			lastOutput = now
		default:
			code := classify(err).Code
			fmt.Fprintf(w, "! stopping after error %s\n", code)
			return err
		}
		if now.Sub(lastOutput) >= followHeartbeat {
			fmt.Fprintln(w, heartbeatText(f.withSuccess))
			lastOutput = now
		}
		now = logsNow()
		if !now.Before(deadline) {
			return stopped("stopped after " + f.forStr)
		}
		wait := min(interval, deadline.Sub(now))
		if err := followSleep(ctx, wait); err != nil {
			return stopped("stopped (interrupted)")
		}
		if !logsNow().Before(deadline) {
			return stopped("stopped after " + f.forStr)
		}
	}
}

func heartbeatText(withSuccess bool) string {
	if withSuccess {
		return "… still watching: no new sign-ins"
	}
	return "… still watching: no new failures"
}

// followReasonText marks a successful sign-in; Okta text is never shown for it.
func followReasonText(e okta.SessionFailureEvent) string {
	if e.Outcome == okta.ResultSuccess {
		return "sign-in"
	}
	return reasonText(e)
}

// printFollowBatch prints the events not seen before, oldest first (the
// reader returns newest first). IDs are used for dedupe only, never printed.
func printFollowBatch(w io.Writer, events []okta.SessionFailureEvent, seen *seenSet, st styler) (bool, error) {
	tw := st.newTable(w)
	printed := false
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.ID == "" || !seen.add(e.ID) {
			continue
		}
		printed = true
		tw.row(st.plainCell(groupText(e.Published)), st.plainCell(groupText(e.EventType)), st.statusCell(groupText(outcomeText(e))), st.plainCell(groupText(followReasonText(e))))
		if e.Details != nil {
			if err := tw.flush(); err != nil {
				return printed, err
			}
			fmt.Fprintf(w, "    %s\n", detailsLine(e.Details))
		}
	}
	return printed, tw.flush()
}
