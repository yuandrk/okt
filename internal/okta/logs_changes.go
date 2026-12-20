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
	userChangesOp = "list user changes"
	// ResultSuccess is the only outcome read by the user-changes query: a
	// change that actually happened.
	ResultSuccess = "SUCCESS"

	maxIDLen = 64
)

// changeKind describes one allowlisted administrative event type. Every
// eventType below is listed in the official Okta event-type catalog
// (https://developer.okta.com/docs/reference/api/event-types/).
type changeKind struct {
	eventType string
	change    string // short stable category exposed to callers
	object    string // target type of the other party (group/app), "" if none
}

// changeKinds is the whole allowlist, in a stable order. Keep it small: every
// entry is a documented, user-targeted administrative change.
var changeKinds = []changeKind{
	{"group.user_membership.add", "GROUP_ADDED", "UserGroup"},
	{"group.user_membership.remove", "GROUP_REMOVED", "UserGroup"},
	{"application.user_membership.add", "APP_ASSIGNED", "AppInstance"},
	{"application.user_membership.remove", "APP_UNASSIGNED", "AppInstance"},
	// The grant event says "a user's admin privileges changed", revoke says
	// "all admin privileges revoked". The role names are in debugContext,
	// which oktool never exposes, so these carry no object.
	{"user.account.privilege.grant", "ROLE_GRANTED", ""},
	{"user.account.privilege.revoke", "ROLE_REVOKED", ""},
	{"user.mfa.factor.reset_all", "MFA_RESET", ""},
	{"user.mfa.factor.deactivate", "MFA_DEACTIVATED", ""},
	{"user.account.reset_password", "PASSWORD_RESET", ""},
	{"user.account.expire_password", "PASSWORD_EXPIRED", ""},
	{"user.account.lock", "LOCKED", ""},
	{"user.account.unlock_by_admin", "UNLOCKED", ""},
	{"user.lifecycle.suspend", "SUSPENDED", ""},
	{"user.lifecycle.unsuspend", "UNSUSPENDED", ""},
	{"user.lifecycle.deactivate", "DEACTIVATED", ""},
	{"user.lifecycle.activate", "ACTIVATED", ""},
	{"user.lifecycle.reactivate", "REACTIVATED", ""},
}

// ChangeEventTypes returns the allowlisted event types, in order.
func ChangeEventTypes() []string {
	out := make([]string, len(changeKinds))
	for i, k := range changeKinds {
		out[i] = k.eventType
	}
	return out
}

func changeKindFor(eventType string) (changeKind, bool) {
	for _, k := range changeKinds {
		if k.eventType == eventType {
			return k, true
		}
	}
	return changeKind{}, false
}

// UserChangesQuery is a fully explicit, bounded question about one user,
// already resolved to an exact Okta user ID.
type UserChangesQuery struct {
	UserID string // exact Okta user ID (00u...), matched against target.id
	Since  time.Time
	Until  time.Time
	Limit  int // 1..MaxLogLimit
}

// ChangeActor is who made the change. It may be a system actor.
type ChangeActor struct {
	ID    string `json:"id,omitempty"`
	Login string `json:"login,omitempty"` // untrusted: sanitized
	Type  string `json:"type,omitempty"`  // e.g. User, SystemPrincipal
}

// ChangeObject is the other target of the event (group or app).
type ChangeObject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"` // untrusted: sanitized
}

// UserChange is the only per-event data the changes query exposes.
type UserChange struct {
	Published string        `json:"published"` // RFC 3339, UTC
	EventType string        `json:"event_type"`
	Change    string        `json:"change"`
	Actor     ChangeActor   `json:"actor"`
	Object    *ChangeObject `json:"object,omitempty"`
}

// UserChanges is the result of a completed query, newest first.
type UserChanges struct {
	Events    []UserChange
	Truncated bool
}

// Validate checks the query's bounds.
func (q UserChangesQuery) Validate() error {
	switch {
	case !IsOktaUserID(q.UserID):
		return fmt.Errorf("%w: user must be an Okta user ID", ErrInvalidLogQuery)
	case q.Limit < 1 || q.Limit > MaxLogLimit:
		return fmt.Errorf("%w: limit must be 1..%d", ErrInvalidLogQuery, MaxLogLimit)
	case q.Since.IsZero() || q.Until.IsZero() || !q.Since.Before(q.Until):
		return fmt.Errorf("%w: since must be before until", ErrInvalidLogQuery)
	case q.Until.Sub(q.Since) > MaxLogWindow:
		return fmt.Errorf("%w: window is longer than %s", ErrInvalidLogQuery, MaxLogWindow)
	}
	return nil
}

// userChangesFilter is the whole server-side filter: exact matches only, an
// explicit event-type allowlist, SUCCESS outcomes, one exact target ID.
func userChangesFilter(userID string) string {
	terms := make([]string, len(changeKinds))
	for i, k := range changeKinds {
		terms[i] = `eventType eq "` + k.eventType + `"`
	}
	return "(" + strings.Join(terms, " or ") + `) and outcome.result eq "` + ResultSuccess +
		`" and target.id eq ` + quoteSCIM(userID)
}

// ListUserChanges returns up to q.Limit allowlisted administrative changes
// that targeted q.UserID, newest first, SUCCESS outcomes only. Same bounded
// fetch rules as ListSessionStartFailures; any error returns no events.
func (r *SDKReader) ListUserChanges(ctx context.Context, q UserChangesQuery) (UserChanges, error) {
	if err := q.Validate(); err != nil {
		return UserChanges{}, fmt.Errorf("%s: %w", userChangesOp, err)
	}
	events, truncated, err := fetchLogEvents(r, ctx, userChangesOp, userChangesFilter(q.UserID),
		FormatLogTime(q.Since), FormatLogTime(q.Until), q.Limit,
		func(e *sdk.LogEvent) (UserChange, time.Time, error) { return toUserChange(e, q) })
	if err != nil {
		return UserChanges{}, err
	}
	return UserChanges{Events: events, Truncated: truncated}, nil
}

// validLogID accepts the shape of Okta object IDs: short, ASCII letters,
// digits, '_' and '-'. Anything else is dropped, never shown.
func validLogID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// toUserChange verifies one row really is what the query promised (allowlisted
// type, SUCCESS, the user among its targets, published inside the window) and
// copies out only the exposed fields.
func toUserChange(e *sdk.LogEvent, q UserChangesQuery) (UserChange, time.Time, error) {
	bad := func(msg string) (UserChange, time.Time, error) {
		return UserChange{}, time.Time{}, errors.New(msg)
	}
	if e.EventType == nil || e.Outcome == nil || e.Outcome.Result == nil || *e.Outcome.Result != ResultSuccess {
		return bad("unexpected event type or outcome")
	}
	kind, ok := changeKindFor(*e.EventType)
	if !ok {
		return bad("unexpected event type or outcome")
	}
	if e.Uuid == nil || *e.Uuid == "" {
		return bad("event without id")
	}
	targetsUser := false
	for i := range e.Target {
		if t := &e.Target[i]; t.Id != nil && *t.Id == q.UserID {
			targetsUser = true
		}
	}
	if !targetsUser {
		return bad("unexpected target")
	}
	if e.Published == nil || e.Published.IsZero() {
		return bad("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(q.Since.UTC().Truncate(time.Millisecond)) || pub.After(q.Until.UTC().Truncate(time.Millisecond)) {
		return bad("event outside the queried window")
	}
	ev := UserChange{
		Published: pub.Format(time.RFC3339Nano),
		EventType: kind.eventType,
		Change:    kind.change,
	}
	if a := e.Actor; a != nil {
		if a.Id != nil && validLogID(*a.Id) {
			ev.Actor.ID = *a.Id
		}
		ev.Actor.Login = detail(a.AlternateId)
		ev.Actor.Type = detail(a.Type)
	}
	if kind.object != "" {
		for i := range e.Target {
			t := &e.Target[i]
			if t.Type == nil || *t.Type != kind.object || t.Id == nil || *t.Id == q.UserID || !validLogID(*t.Id) {
				continue
			}
			ev.Object = &ChangeObject{Type: kind.object, ID: *t.Id, Name: detail(t.DisplayName)}
			break
		}
	}
	return ev, pub, nil
}
