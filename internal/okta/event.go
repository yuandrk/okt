package okta

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

const (
	getLogEventOp = "get log event"

	// MaxEventWindow is the longest look-back of GetLogEvent. It is a bound of
	// its own, separate from MaxLogWindow: System Log retention is typically
	// 90 days. DefaultEventWindow is what the CLI uses without --since.
	MaxEventWindow     = 90 * 24 * time.Hour
	DefaultEventWindow = MaxEventWindow

	maxEventTargets = 20
	maxUserAgentLen = 256 // runes of the raw user agent in --details
)

// ParseEventUUID validates a System Log event UUID strictly (canonical
// 8-4-4-4-12 hex, any case) and returns it lowercased. Anything else,
// including surrounding whitespace, is rejected.
func ParseEventUUID(s string) (string, bool) {
	if len(s) != 36 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return "", false
			}
		}
	}
	return strings.ToLower(s), true
}

// LogEventDetail is the only data oktool exposes about one System Log event.
// Every string is untrusted tenant data: sanitized and length-capped. Missing
// fields are omitted, never guessed. debugContext (debugData), request headers
// and any unlisted field are never read.
type LogEventDetail struct {
	UUID           string       `json:"uuid"`
	Published      string       `json:"published"` // RFC 3339, UTC
	EventType      string       `json:"event_type"`
	DisplayMessage string       `json:"display_message,omitempty"`
	Severity       string       `json:"severity,omitempty"`
	Outcome        EventOutcome `json:"outcome"`
	Actor          EventParty   `json:"actor"`
	Targets        []EventParty `json:"targets"` // at most maxEventTargets, event order
	// TargetsTruncated is true when the event had more targets than are listed.
	TargetsTruncated bool       `json:"targets_truncated,omitempty"`
	TransactionID    string     `json:"transaction_id,omitempty"`
	Auth             *EventAuth `json:"auth,omitempty"`
	// Details is set only when requested; it carries personal data.
	Details *EventPersonal `json:"details,omitempty"`
}

// EventOutcome is the event's outcome.
type EventOutcome struct {
	Result string `json:"result,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// EventParty is the actor or one target of an event.
type EventParty struct {
	ID          string `json:"id,omitempty"`
	Type        string `json:"type,omitempty"`
	AlternateID string `json:"alternate_id,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
}

// EventAuth is the authentication context: provider and step only.
type EventAuth struct {
	Provider string `json:"provider,omitempty"`
	Step     *int32 `json:"step,omitempty"`
}

// EventPersonal is the personal-data part of an event (IP, place, device),
// returned only on request.
type EventPersonal struct {
	ClientIP  string `json:"client_ip,omitempty"`
	City      string `json:"city,omitempty"`
	State     string `json:"state,omitempty"`
	Country   string `json:"country,omitempty"`
	UserAgent string `json:"user_agent,omitempty"` // raw, sanitized, capped
	Browser   string `json:"browser,omitempty"`
	OS        string `json:"os,omitempty"`
	Device    string `json:"device,omitempty"`
	ASNumber  *int32 `json:"as_number,omitempty"`
	ASOrg     string `json:"as_org,omitempty"`
	ISP       string `json:"isp,omitempty"`
	IsProxy   *bool  `json:"is_proxy,omitempty"`
}

// GetLogEvent reads the one System Log event with the given UUID published in
// [since, until]. A missing event is ErrNotFound; more than one is an API
// error (fail closed). details adds the personal-data block. No partial
// results on error.
func (r *SDKReader) GetLogEvent(ctx context.Context, uuid string, since, until time.Time, details bool) (LogEventDetail, error) {
	id, ok := ParseEventUUID(uuid)
	switch {
	case !ok:
		return LogEventDetail{}, fmt.Errorf("%s: %w: invalid event UUID", getLogEventOp, ErrInvalidLogQuery)
	case since.IsZero() || until.IsZero() || !since.Before(until):
		return LogEventDetail{}, fmt.Errorf("%s: %w: since must be before until", getLogEventOp, ErrInvalidLogQuery)
	case until.Sub(since) > MaxEventWindow:
		return LogEventDetail{}, fmt.Errorf("%s: %w: window is longer than %s", getLogEventOp, ErrInvalidLogQuery, MaxEventWindow)
	}
	filter := `uuid eq ` + quoteSCIM(id)
	events, truncated, err := fetchLogEvents(r, ctx, getLogEventOp, filter, FormatLogTime(since), FormatLogTime(until), 1,
		func(e *sdk.LogEvent) (LogEventDetail, time.Time, error) {
			return toEventDetail(e, id, since, until, details)
		})
	if err != nil {
		return LogEventDetail{}, err
	}
	if truncated || len(events) > 1 {
		return LogEventDetail{}, fmt.Errorf("%s: %w: several events share one UUID", getLogEventOp, ErrAPI)
	}
	if len(events) == 0 {
		return LogEventDetail{}, fmt.Errorf("%s: %w within the window (very recent events may not be indexed yet; retention may be shorter)", getLogEventOp, ErrNotFound)
	}
	return events[0], nil
}

func toEventDetail(e *sdk.LogEvent, wantUUID string, since, until time.Time, details bool) (LogEventDetail, time.Time, error) {
	bad := func(msg string) (LogEventDetail, time.Time, error) {
		return LogEventDetail{}, time.Time{}, errors.New(msg)
	}
	if e.Uuid == nil || !strings.EqualFold(*e.Uuid, wantUUID) {
		return bad("unexpected event id")
	}
	if e.EventType == nil || strings.TrimSpace(*e.EventType) == "" {
		return bad("event without type")
	}
	if e.Published == nil || e.Published.IsZero() {
		return bad("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(since.UTC().Truncate(time.Millisecond)) || pub.After(until.UTC().Truncate(time.Millisecond)) {
		return bad("event outside the queried window")
	}
	ev := LogEventDetail{
		UUID:           wantUUID,
		Published:      pub.Format(time.RFC3339Nano),
		EventType:      sanitizeText(*e.EventType, maxDetailRunes),
		DisplayMessage: sanitizeOptional(e.DisplayMessage, maxReasonRunes),
		Severity:       detail(e.Severity),
		Targets:        []EventParty{},
	}
	if o := e.Outcome; o != nil {
		ev.Outcome = EventOutcome{Result: detail(o.Result), Reason: sanitizeOptional(o.Reason, maxReasonRunes)}
	}
	if a := e.Actor; a != nil {
		ev.Actor = EventParty{ID: detail(a.Id), Type: detail(a.Type), AlternateID: detail(a.AlternateId), DisplayName: detail(a.DisplayName)}
	}
	for i := range e.Target {
		if len(ev.Targets) == maxEventTargets {
			ev.TargetsTruncated = true
			break
		}
		t := &e.Target[i]
		ev.Targets = append(ev.Targets, EventParty{ID: detail(t.Id), Type: detail(t.Type), AlternateID: detail(t.AlternateId), DisplayName: detail(t.DisplayName)})
	}
	if t := e.Transaction; t != nil {
		ev.TransactionID = detail(t.Id)
	}
	if c := e.AuthenticationContext; c != nil {
		au := EventAuth{Provider: detail(c.AuthenticationProvider), Step: c.AuthenticationStep}
		if au != (EventAuth{}) {
			ev.Auth = &au
		}
	}
	if details {
		ev.Details = eventPersonal(e)
	}
	return ev, pub, nil
}

func sanitizeOptional(p *string, max int) string {
	if p == nil || strings.TrimSpace(*p) == "" {
		return ""
	}
	return sanitizeText(*p, max)
}

// eventPersonal copies the allowlisted personal fields; never nil.
func eventPersonal(e *sdk.LogEvent) *EventPersonal {
	p := &EventPersonal{}
	if c := e.Client; c != nil {
		p.ClientIP = detailIP(c.IpAddress)
		p.Device = detail(c.Device)
		if ua := c.UserAgent; ua != nil {
			p.UserAgent = sanitizeOptional(ua.RawUserAgent, maxUserAgentLen)
			p.Browser, p.OS = detail(ua.Browser), detail(ua.Os)
		}
		if g := c.GeographicalContext; g != nil {
			p.City, p.State, p.Country = detail(g.City), detail(g.State), detail(g.Country)
		}
	}
	if s := e.SecurityContext; s != nil {
		p.ASNumber = s.AsNumber.Get()
		p.ASOrg = detail(s.AsOrg.Get())
		p.ISP = detail(s.Isp.Get())
		p.IsProxy = s.IsProxy.Get()
	}
	return p
}
