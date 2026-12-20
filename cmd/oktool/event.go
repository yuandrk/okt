package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// eventResult is the JSON `result` of `event`. Part of the contract: only the
// allowlisted fields of okta.LogEventDetail, never the raw event.
type eventResult struct {
	Since string              `json:"since"`
	Until string              `json:"until"`
	Event okta.LogEventDetail `json:"event"`
}

// eventNotFoundHint replaces the generic NOT_FOUND hint (users, apps, logins).
const eventNotFoundHint = "No System Log event with this UUID in the window. Check the UUID; very recent events can take a minute to appear (or the clock may be skewed); retention may be shorter than the window."

func newEventCmd(opts *rootOptions) *cobra.Command {
	var since string
	var details bool
	cmd := &cobra.Command{
		Use:   "event <uuid> [--since 90d] [--details]",
		Short: "Show one System Log event by its UUID",
		Long: `Show one System Log event in readable form. <uuid> is the event's UUID
(canonical 8-4-4-4-12 hex, any case).

One System Log query asks for uuid eq "<uuid>" in the fixed window
[now-since, now]. No event is NOT_FOUND ("not found within the window"; very
recent events may not be indexed yet, and System Log retention may be shorter
than the window); more than one is OKTA_API_ERROR.

By default the actor and target identity (id, type, alternate_id, display_name)
and the display message are shown, because you already hold this event's UUID
and ask for exactly that event. Network and device data stays behind --details.

The result is an allowlist: uuid, published, event_type, display_message,
severity, outcome {result, reason}, actor and targets {id, type,
alternate_id, display_name} (at most 20 targets), transaction_id and the
authentication provider/step. The raw event is never printed: debugContext
(debugData), request headers and every other field are not read.

--details adds a "details" object with network and device personal data: client IP,
city/state/country, user agent (raw, sanitized, capped, plus browser and OS),
device and security context (AS number and organisation, ISP, proxy flag).
Request it only when needed.

--since is whole days (e.g. 30d) or a Go duration (e.g. 720h), positive, at
most 90d (2160h); default 90d.
Works with OKTA_ORG_URL and OKTA_API_TOKEN, or a browser session with
okta.logs.read.`,
		Example: `  okt event 5b8a1c2e-0d3f-4a6b-9c7d-1e2f3a4b5c6d -o json
  okt event 5B8A1C2E-0D3F-4A6B-9C7D-1E2F3A4B5C6D --since 30d --details`,
		Args:        usageArgs(cobra.ExactArgs(1)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			id, ok := okta.ParseEventUUID(args[0])
			if !ok {
				return usageError{errors.New("invalid event UUID: want 8-4-4-4-12 hex digits")}
			}
			s, u, err := eventWindow(since, logsNow())
			if err != nil {
				return err
			}
			r, err := opts.commandReader(cmd)
			if err != nil {
				return err
			}
			ev, err := r.GetLogEvent(cmd.Context(), id, s, u, details)
			if err != nil {
				if errors.Is(err, okta.ErrNotFound) {
					err = hintedError{err, eventNotFoundHint}
				}
				return err
			}
			res := eventResult{Since: okta.FormatLogTime(s), Until: okta.FormatLogTime(u), Event: ev}
			return opts.print(cmd, res, func(w io.Writer) error { return printEventText(w, res) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt event --help`")}
	})
	cmd.Flags().StringVar(&since, "since", "90d", fmt.Sprintf("look-back window: days (30d) or Go duration (720h), max %dh (90d)", int(okta.MaxEventWindow/time.Hour)))
	cmd.Flags().BoolVar(&details, "details", false, "add client IP, location, user agent, device and security context (personal data: use only when needed)")
	return cmd
}

// eventWindow fixes [since, until] from one clock reading. Errors never echo
// the supplied value.
func eventWindow(since string, now time.Time) (time.Time, time.Time, error) {
	d, err := parseSince(since)
	switch {
	case err != nil:
		return time.Time{}, time.Time{}, usageError{errors.New("invalid --since: want whole days such as 30d, or a Go duration such as 720h")}
	case d <= 0:
		return time.Time{}, time.Time{}, usageError{errors.New("invalid --since: must be positive")}
	case d > okta.MaxEventWindow:
		return time.Time{}, time.Time{}, usageError{fmt.Errorf("invalid --since: must be at most %dd (%dh)", int(okta.MaxEventWindow/(24*time.Hour)), int(okta.MaxEventWindow/time.Hour))}
	}
	until := now.UTC().Truncate(time.Millisecond)
	d = d.Truncate(time.Millisecond)
	if d <= 0 {
		return time.Time{}, time.Time{}, usageError{errors.New("invalid --since: window too short")}
	}
	return until.Add(-d), until, nil
}

func printEventText(w io.Writer, r eventResult) error {
	e := r.Event
	fmt.Fprintf(w, "Event %s\n", groupText(e.UUID))
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-14s %s\n", k+":", textValue(v))
		}
	}
	row("Time", e.Published)
	row("Type", e.EventType)
	row("Message", e.DisplayMessage)
	row("Severity", e.Severity)
	out := e.Outcome.Result
	if e.Outcome.Reason != "" {
		out += " (" + e.Outcome.Reason + ")"
	}
	row("Outcome", out)
	row("Actor", partyText(e.Actor))
	for i, t := range e.Targets {
		k := ""
		if i == 0 {
			k = "Targets"
		}
		row(k, partyText(t))
	}
	if e.TargetsTruncated {
		row("", fmt.Sprintf("(more targets omitted; first %d shown)", len(e.Targets)))
	}
	row("Transaction", e.TransactionID)
	if a := e.Auth; a != nil {
		s := a.Provider
		if a.Step != nil {
			s += fmt.Sprintf(" (step %d)", *a.Step)
		}
		row("Auth", strings.TrimSpace(s))
	}
	if p := e.Details; p != nil {
		fmt.Fprintln(w, "  Details (personal data):")
		row("Client IP", p.ClientIP)
		var loc []string
		for _, x := range []string{p.City, p.State, p.Country} {
			if x != "" {
				loc = append(loc, x)
			}
		}
		row("Location", strings.Join(loc, ", "))
		row("User agent", p.UserAgent)
		if p.Browser != "" || p.OS != "" {
			row("Client", p.Browser+"/"+p.OS)
		}
		row("Device", p.Device)
		if p.ASNumber != nil {
			row("AS number", fmt.Sprint(*p.ASNumber))
		}
		row("AS org", p.ASOrg)
		row("ISP", p.ISP)
		if p.IsProxy != nil {
			row("Proxy", fmt.Sprint(*p.IsProxy))
		}
	}
	return nil
}

// textValue keeps a value on one line and escapes controls (defense in depth: the adapter already sanitizes).
func textValue(s string) string { return groupText(strings.ReplaceAll(s, "\n", " ")) }

func partyText(p okta.EventParty) string {
	name := p.DisplayName
	if p.AlternateID != "" {
		if name != "" {
			name += " "
		}
		name += "<" + p.AlternateID + ">"
	}
	var meta []string
	if p.Type != "" {
		meta = append(meta, p.Type)
	}
	if p.ID != "" {
		meta = append(meta, p.ID)
	}
	if len(meta) > 0 {
		if name != "" {
			name += " "
		}
		name += "[" + strings.Join(meta, " ") + "]"
	}
	return name
}
