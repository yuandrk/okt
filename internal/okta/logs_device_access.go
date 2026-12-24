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
	deviceAccessOp = "list device access events"

	// Values of DeviceAccessQuery.Outcome.
	DeviceOutcomeProblem = "problem" // everything whose outcome is not SUCCESS
	DeviceOutcomeAll     = "all"

	// eventTypeMFA is fired for every authenticator, not only FastPass.
	eventTypeMFA = "user.authentication.auth_via_mfa"
	// fastPassFactor is how the System Log names Okta FastPass
	// (https://support.okta.com/help/s/article/what-is-signed-nonce).
	fastPassFactor = "SIGNED_NONCE"

	// AreaFastPass marks an MFA event whose factor is Okta FastPass.
	AreaFastPass = "FASTPASS"
	areaMFA      = "MFA"
)

// deviceAccessKind describes one allowlisted event type. Every eventType is
// listed in the official Okta event-type catalog
// (https://developer.okta.com/docs/reference/api/event-types/).
type deviceAccessKind struct {
	eventType string
	area      string
	action    string
}

// deviceAccessKinds is the whole allowlist, in a stable order. The deprecated
// device.password_sync.* events are left out: device.platform_sso.* replaces
// them, and reading both could report one attempt twice.
var deviceAccessKinds = []deviceAccessKind{
	{eventTypeMFA, areaMFA, "VERIFY"}, // AreaFastPass when the factor says so
	{"device.enrollment.create", "OKTA_VERIFY", "DEVICE_ENROLL"},
	{"device.user.add", "OKTA_VERIFY", "ACCOUNT_ADD"},
	{"device.user.remove", "OKTA_VERIFY", "ACCOUNT_REMOVE"},
	{"device.platform_sso.enrollment.create", "PLATFORM_SSO", "ENROLL"},
	{"device.platform_sso.authentication", "PLATFORM_SSO", "AUTHENTICATE"},
	{"device.platform_sso.keys.register", "PLATFORM_SSO", "KEYS_REGISTER"},
	{"device.desktop_mfa.enrollment.create", "DESKTOP_MFA", "ENROLL"},
	{"device.desktop_mfa.recovery_pin.generate", "DESKTOP_MFA", "RECOVERY_PIN"},
	{"device.desktop_mfa.device_logout.started", "DESKTOP_MFA", "LOGOUT_START"},
	{"device.desktop_mfa.device_logout.completed", "DESKTOP_MFA", "LOGOUT_COMPLETE"},
	{"user.device_session.start", "DEVICE_SESSION", "START"},
	{"user.device_session.end", "DEVICE_SESSION", "END"},
}

func deviceAccessKindFor(eventType string) (deviceAccessKind, bool) {
	for _, k := range deviceAccessKinds {
		if k.eventType == eventType {
			return k, true
		}
	}
	return deviceAccessKind{}, false
}

// DeviceAccessQuery is a fully explicit, bounded question about one user,
// already resolved to an exact Okta user ID.
type DeviceAccessQuery struct {
	UserID  string // exact Okta user ID, matched against actor.id or target.id
	Outcome string // DeviceOutcomeProblem or DeviceOutcomeAll
	MFAOnly bool   // only MFA verifications, FastPass included
	Since   time.Time
	Until   time.Time
	Limit   int // 1..MaxLogLimit
}

// DeviceRef is the device target of an event.
type DeviceRef struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"` // untrusted: sanitized
}

// DeviceAccessEvent is the only per-event data this query exposes.
type DeviceAccessEvent struct {
	EventID   string `json:"event_id,omitempty"` // for `okt event`
	Published string `json:"published"`          // RFC 3339, UTC
	EventType string `json:"event_type"`
	Area      string `json:"area"`
	Action    string `json:"action"`
	Outcome   string `json:"outcome,omitempty"` // as received, sanitized
	Reason    string `json:"reason,omitempty"`  // untrusted: sanitized
	// Factor is debugContext.debugData.factor of an MFA event. Okta does not
	// guarantee debugData keys, so it is only ever a label, never a filter.
	Factor string      `json:"factor,omitempty"`
	App    *AppDetails `json:"app,omitempty"`
	Device *DeviceRef  `json:"device,omitempty"`
}

// DeviceAccessEvents is the result of a completed query, newest first.
type DeviceAccessEvents struct {
	Events    []DeviceAccessEvent
	Truncated bool
}

// Validate checks the query's bounds.
func (q DeviceAccessQuery) Validate() error {
	if q.Outcome != DeviceOutcomeProblem && q.Outcome != DeviceOutcomeAll {
		return fmt.Errorf("%w: outcome must be problem or all", ErrInvalidLogQuery)
	}
	return UserChangesQuery{UserID: q.UserID, Since: q.Since, Until: q.Until, Limit: q.Limit}.Validate()
}

// deviceAccessFilter is the whole server-side filter. The catalog does not say
// whether the user is the actor or a target of the device.* events, so both
// are accepted.
func deviceAccessFilter(q DeviceAccessQuery) string {
	var terms []string
	for _, k := range deviceAccessKinds {
		if !q.MFAOnly || k.eventType == eventTypeMFA {
			terms = append(terms, `eventType eq "`+k.eventType+`"`)
		}
	}
	id := quoteSCIM(q.UserID)
	f := "(" + strings.Join(terms, " or ") + ") and (actor.id eq " + id + " or target.id eq " + id + ")"
	if q.Outcome == DeviceOutcomeProblem {
		f += ` and outcome.result ne "` + ResultSuccess + `"`
	}
	return f
}

// ListDeviceAccessEvents returns up to q.Limit allowlisted FastPass/MFA,
// Platform SSO, Desktop MFA and device session events of one user, newest
// first. Same bounded fetch rules as ListSessionStartFailures; any error
// returns no events.
func (r *SDKReader) ListDeviceAccessEvents(ctx context.Context, q DeviceAccessQuery) (DeviceAccessEvents, error) {
	if err := q.Validate(); err != nil {
		return DeviceAccessEvents{}, fmt.Errorf("%s: %w", deviceAccessOp, err)
	}
	events, truncated, err := fetchLogEvents(r, ctx, deviceAccessOp, deviceAccessFilter(q),
		FormatLogTime(q.Since), FormatLogTime(q.Until), q.Limit,
		func(e *sdk.LogEvent) (DeviceAccessEvent, time.Time, error) { return toDeviceAccessEvent(e, q) })
	if err != nil {
		return DeviceAccessEvents{}, err
	}
	return DeviceAccessEvents{Events: events, Truncated: truncated}, nil
}

// toDeviceAccessEvent verifies one row is what the query promised and copies
// out only the exposed fields.
func toDeviceAccessEvent(e *sdk.LogEvent, q DeviceAccessQuery) (DeviceAccessEvent, time.Time, error) {
	bad := func(msg string) (DeviceAccessEvent, time.Time, error) {
		return DeviceAccessEvent{}, time.Time{}, errors.New(msg)
	}
	if e.EventType == nil {
		return bad("unexpected event type or outcome")
	}
	kind, ok := deviceAccessKindFor(*e.EventType)
	if !ok || q.MFAOnly && kind.eventType != eventTypeMFA {
		return bad("unexpected event type or outcome")
	}
	if e.Uuid == nil || *e.Uuid == "" {
		return bad("event without id")
	}
	matches := e.Actor != nil && e.Actor.Id != nil && *e.Actor.Id == q.UserID
	for i := range e.Target {
		if t := &e.Target[i]; t.Id != nil && *t.Id == q.UserID {
			matches = true
		}
	}
	if !matches {
		return bad("unexpected user")
	}
	if e.Published == nil || e.Published.IsZero() {
		return bad("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(q.Since.UTC().Truncate(time.Millisecond)) || pub.After(q.Until.UTC().Truncate(time.Millisecond)) {
		return bad("event outside the queried window")
	}
	ev := DeviceAccessEvent{
		Published: pub.Format(time.RFC3339Nano),
		EventType: kind.eventType,
		Area:      kind.area,
		Action:    kind.action,
	}
	if validLogID(*e.Uuid) {
		ev.EventID = *e.Uuid
	}
	if o := e.Outcome; o != nil {
		ev.Outcome = detail(o.Result)
		if o.Reason != nil {
			ev.Reason = sanitizeReason(*o.Reason)
		}
	}
	if q.Outcome == DeviceOutcomeProblem && ev.Outcome == ResultSuccess {
		return bad("unexpected event type or outcome")
	}
	if kind.eventType == eventTypeMFA && e.DebugContext != nil {
		if s, ok := e.DebugContext.DebugData["factor"].(string); ok {
			ev.Factor = detail(&s)
			if strings.EqualFold(s, fastPassFactor) {
				ev.Area = AreaFastPass
			}
		}
	}
	for i := range e.Target {
		t := &e.Target[i]
		if t.Type == nil || t.Id == nil || !validLogID(*t.Id) {
			continue
		}
		switch {
		case *t.Type == "AppInstance" && ev.App == nil:
			ev.App = &AppDetails{ID: *t.Id, Name: detail(t.DisplayName)}
		// The exact device target type is not documented for these events.
		case strings.Contains(strings.ToLower(*t.Type), "device") && ev.Device == nil:
			ev.Device = &DeviceRef{ID: *t.Id, Name: detail(t.DisplayName)}
		}
	}
	return ev, pub, nil
}
