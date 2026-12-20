package okta

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// Limits of the one System Log question oktool can ask: failed session starts
// and sign-on policy denials of one exact actor in a small, fixed, bounded
// window.
const (
	// EventTypeSessionStart and ResultFailure are the only values ever
	// requested from the System Log.
	EventTypeSessionStart = "user.session.start"
	ResultFailure         = "FAILURE"
	// EventTypePolicySignOn with ResultDeny is a sign-on blocked by a sign-on
	// policy (network zone, device, risk, ...). Per the Okta event-type
	// catalog its outcomes are ALLOW, CHALLENGE and DENY; only DENY is read.
	EventTypePolicySignOn = "policy.evaluate_sign_on"
	ResultDeny            = "DENY"

	// Values of SessionFailuresQuery.Outcome. The empty value means OutcomeAll.
	OutcomeAll     = "all"
	OutcomeFailure = "failure"
	OutcomeDeny    = "deny"

	// App-scoped denials (SessionFailuresQuery.AppID). Their outcome values are
	// not documented, so they are requested by event type only and the outcome
	// is reported as received.
	EventTypeAppSignOnDeny   = "application.policy.sign_on.deny_access"
	EventTypeAppUnauthAccess = "app.generic.unauth_app_access_attempt"

	maxPolicyTargets = 5

	MaxActorLen    = 256
	MaxLogLimit    = 100
	MaxLogWindow   = 7 * 24 * time.Hour
	maxReasonRunes = 200
	maxDetailRunes = 100 // names, IDs and places in --details
	maxLogPages    = 10  // fail closed on endless short/empty pages
	logTimeLayout  = "2006-01-02T15:04:05.000Z"
	sessionFailsOp = "list session start failures"
)

// ErrLogPageBudget means the page budget ran out before the query could
// finish (many short or empty pages that still advertise a next page). It is
// not an outage: narrowing the window usually fixes it. No partial results.
var ErrLogPageBudget = errors.New("page budget exhausted before the query finished")

// ErrInvalidLogQuery marks a SessionFailuresQuery that the reader refuses to
// send. Messages never contain the offending value.
var ErrInvalidLogQuery = errors.New("invalid log query")

// SessionFailuresQuery is a fully explicit, bounded question: no defaults are
// applied here. Since and Until are fixed instants chosen once by the caller.
type SessionFailuresQuery struct {
	Actor string // exact Okta user ID or login, matched against actor.id / actor.alternateId; may be empty only when AppID is set
	// ActorLogin is an optional second identity of the same user, valid only
	// when Actor is an Okta user ID: the actor clause then also accepts
	// actor.alternateId equal to this login (case-insensitively).
	ActorLogin string
	// AppID, when set, asks for SSO denials of that one app instead of failed
	// session starts: see appPairs. It must be an app ID, never a label.
	AppID string
	Since time.Time
	Until time.Time
	Limit int // 1..MaxLogLimit
	// Outcome selects the allowlisted (eventType, outcome) pairs: "" or
	// OutcomeAll (both), OutcomeFailure or OutcomeDeny. With AppID, OutcomeAll
	// is all three app pairs, OutcomeDeny the two policy pairs and
	// OutcomeFailure is invalid.
	Outcome string
	// Details adds SessionFailureEvent.Details, built only from the event
	// already fetched (no extra requests). It carries personal data.
	Details bool
	// IncludeSuccess adds the one pair (user.session.start, SUCCESS) to the
	// allowlist. Valid only with Actor and without AppID; used by the live
	// tail only.
	IncludeSuccess bool
}

// SessionFailureEvent is the only per-event data oktool exposes.
type SessionFailureEvent struct {
	// ID is the event UUID, for deduplication by `logs failures --follow`
	// only. It is never serialized or printed.
	ID        string `json:"-"`
	Published string `json:"published"` // RFC 3339, UTC
	EventType string `json:"event_type"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"` // untrusted: sanitized and truncated
	// Hint is oktool's own generic reading of an app-scoped event type; it is
	// never Okta text. Set only for the two app-specific event types.
	Hint string `json:"hint,omitempty"`
	// App is the target matching the app ID of an app-scoped query (name sanitized).
	App *AppDetails `json:"app,omitempty"`
	// Details is set (possibly empty) only when the query asked for details.
	Details *EventDetails `json:"details,omitempty"`
}

// EventDetails is an allowlist of fields of the same (allowlisted) event.
// Every string is untrusted tenant data: sanitized and length-capped. Missing
// fields are omitted, never guessed.
type EventDetails struct {
	TransactionID   string         `json:"transaction_id,omitempty"`
	TransactionType string         `json:"transaction_type,omitempty"`
	Authenticators  []string       `json:"authenticators,omitempty"` // AuthenticatorEnrollment display names, sorted, unique
	App             *AppDetails    `json:"app,omitempty"`            // first AppInstance target
	Client          *ClientDetails `json:"client,omitempty"`
	// Policies are the PolicyEntity/PolicyRule targets of a DENY event, in
	// event order, unique, at most maxPolicyTargets.
	Policies []PolicyDetails `json:"policies,omitempty"`
}

// PolicyDetails is one PolicyEntity or PolicyRule target of the event.
type PolicyDetails struct {
	Type string `json:"type"` // "PolicyEntity" or "PolicyRule"
	Name string `json:"name"`
}

// AppDetails is the AppInstance target of the event.
type AppDetails struct {
	Name string `json:"name,omitempty"`
	ID   string `json:"id,omitempty"`
}

// ClientDetails is the client's browser, OS, IP and coarse location. No
// coordinates, postal code or raw user agent.
type ClientDetails struct {
	Browser string `json:"browser,omitempty"`
	OS      string `json:"os,omitempty"`
	IP      string `json:"ip,omitempty"`
	City    string `json:"city,omitempty"`
	State   string `json:"state,omitempty"`
	Country string `json:"country,omitempty"`
}

// SessionFailures is the result of a completed query, newest event first.
// Truncated is true when at least one more matching event exists beyond Limit.
type SessionFailures struct {
	Events    []SessionFailureEvent
	Truncated bool
}

// ValidateActor checks that actor is safe to use as an exact filter value.
func ValidateActor(actor string) error {
	switch {
	case actor == "" || strings.TrimSpace(actor) == "":
		return fmt.Errorf("%w: actor must not be empty", ErrInvalidLogQuery)
	case len(actor) > MaxActorLen:
		return fmt.Errorf("%w: actor is longer than %d bytes", ErrInvalidLogQuery, MaxActorLen)
	case !utf8.ValidString(actor):
		return fmt.Errorf("%w: actor is not valid UTF-8", ErrInvalidLogQuery)
	case actor != strings.TrimSpace(actor):
		return fmt.Errorf("%w: actor has leading or trailing whitespace", ErrInvalidLogQuery)
	}
	for _, r := range actor {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("%w: actor contains control or non-printable characters", ErrInvalidLogQuery)
		}
	}
	return nil
}

// Validate checks the query's bounds.
func (q SessionFailuresQuery) Validate() error {
	if q.AppID == "" && q.Actor == "" {
		return fmt.Errorf("%w: actor or app is required", ErrInvalidLogQuery)
	}
	if q.AppID != "" && !ValidAppPathID(q.AppID) {
		return fmt.Errorf("%w: invalid app ID", ErrInvalidLogQuery)
	}
	if q.AppID == "" || q.Actor != "" {
		if err := ValidateActor(q.Actor); err != nil {
			return err
		}
	}
	if q.ActorLogin != "" {
		if !IsOktaUserID(q.Actor) {
			return fmt.Errorf("%w: actor login needs an Okta user ID actor", ErrInvalidLogQuery)
		}
		if err := ValidateActor(q.ActorLogin); err != nil {
			return err
		}
	}
	if q.IncludeSuccess && (q.Actor == "" || q.AppID != "") {
		return fmt.Errorf("%w: successes need a user and no app", ErrInvalidLogQuery)
	}
	if _, err := q.pairs(); err != nil {
		return err
	}
	switch {
	case q.Limit < 1 || q.Limit > MaxLogLimit:
		return fmt.Errorf("%w: limit must be 1..%d", ErrInvalidLogQuery, MaxLogLimit)
	case q.Since.IsZero() || q.Until.IsZero() || !q.Since.Before(q.Until):
		return fmt.Errorf("%w: since must be before until", ErrInvalidLogQuery)
	case q.Until.Sub(q.Since) > MaxLogWindow:
		return fmt.Errorf("%w: window is longer than %s", ErrInvalidLogQuery, MaxLogWindow)
	}
	return nil
}

// quoteSCIM renders s as a double-quoted filter literal. Only `\` and `"`
// need escaping; ValidateActor already rejected control characters.
func quoteSCIM(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// IsOktaUserID reports whether s has the shape of an Okta user ID: "00u"
// followed by 17 ASCII letters or digits (20 characters, case-sensitive).
// Such a value is matched only against actor.id, byte for byte; anything else
// is a login, matched only against actor.alternateId.
func IsOktaUserID(s string) bool {
	if len(s) != 20 || s[:3] != "00u" {
		return false
	}
	for i := 3; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// eventPair is one allowlisted (eventType, outcome.result) combination. An
// empty result means any outcome (undocumented values are reported as received).
type eventPair struct{ eventType, result string }

var (
	pairFailure   = eventPair{EventTypeSessionStart, ResultFailure}
	pairDeny      = eventPair{EventTypePolicySignOn, ResultDeny}
	pairSuccess   = eventPair{EventTypeSessionStart, ResultSuccess}
	pairAppSignOn = eventPair{EventTypeAppSignOnDeny, ""}
	pairAppUnauth = eventPair{EventTypeAppUnauthAccess, ""}
)

// pairs is allowedPairs plus the success pair when requested.
func (q SessionFailuresQuery) pairs() ([]eventPair, error) {
	p, err := allowedPairs(q.Outcome, q.AppID != "")
	if err == nil && q.IncludeSuccess {
		p = append(p, pairSuccess)
	}
	return p, err
}

// allowedPairs maps the Outcome selector to the exact pairs that may be
// requested and accepted back. Anything unknown is an invalid query.
func allowedPairs(outcome string, app bool) ([]eventPair, error) {
	if app {
		switch outcome {
		case "", OutcomeAll:
			return []eventPair{pairDeny, pairAppSignOn, pairAppUnauth}, nil
		case OutcomeDeny:
			return []eventPair{pairDeny, pairAppSignOn}, nil
		case OutcomeFailure:
			return nil, fmt.Errorf("%w: outcome failure does not apply with an app", ErrInvalidLogQuery)
		}
		return nil, fmt.Errorf("%w: outcome must be deny or all with an app", ErrInvalidLogQuery)
	}
	switch outcome {
	case "", OutcomeAll:
		return []eventPair{pairFailure, pairDeny}, nil
	case OutcomeFailure:
		return []eventPair{pairFailure}, nil
	case OutcomeDeny:
		return []eventPair{pairDeny}, nil
	}
	return nil, fmt.Errorf("%w: outcome must be failure, deny or all", ErrInvalidLogQuery)
}

// sessionFailuresFilter is the whole server-side filter: an exact AND of the
// allowlisted (event type, outcome) pairs, ORed, and one actor field. No
// substring, prefix or q= search.
func sessionFailuresFilter(actor, actorLogin, appID string, pairs []eventPair) string {
	terms := make([]string, len(pairs))
	for i, p := range pairs {
		terms[i] = `eventType eq "` + p.eventType + `"`
		if p.result != "" {
			terms[i] += ` and outcome.result eq "` + p.result + `"`
		}
	}
	sel := terms[0]
	if len(terms) > 1 {
		sel = "(" + strings.Join(terms, ") or (") + ")"
		sel = "(" + sel + ")"
	}
	if appID == "" {
		return sel + ` and ` + actorClause(actor, actorLogin)
	}
	f := `target.id eq ` + quoteSCIM(appID) + ` and ` + sel
	if actor != "" {
		f += ` and ` + actorClause(actor, actorLogin)
	}
	return f
}

func actorClause(actor, login string) string {
	if login != "" && IsOktaUserID(actor) {
		return `(actor.id eq ` + quoteSCIM(actor) + ` or actor.alternateId eq ` + quoteSCIM(login) + `)`
	}
	field := "actor.alternateId"
	if IsOktaUserID(actor) {
		field = "actor.id"
	}
	return field + ` eq ` + quoteSCIM(actor)
}

// FormatLogTime is the one timestamp format sent to Okta and echoed in results.
func FormatLogTime(t time.Time) string { return t.UTC().Format(logTimeLayout) }

// ListSessionStartFailures returns up to q.Limit allowlisted events (failed
// user.session.start, policy.evaluate_sign_on DENY) whose recorded actor ID or login equals q.Actor, newest first.
//
// It asks for at most (limit+1 - collected) events per page and stops as soon
// as the one-event lookahead exists, so it never fetches the window
// exhaustively. Any error returns no events at all.
func (r *SDKReader) ListSessionStartFailures(ctx context.Context, q SessionFailuresQuery) (SessionFailures, error) {
	if err := q.Validate(); err != nil {
		return SessionFailures{}, fmt.Errorf("%s: %w", sessionFailsOp, err)
	}
	pairs, _ := q.pairs() // validated above
	filter := sessionFailuresFilter(q.Actor, q.ActorLogin, q.AppID, pairs)
	since, until := FormatLogTime(q.Since), FormatLogTime(q.Until)
	events, truncated, err := fetchLogEvents(r, ctx, sessionFailsOp, filter, since, until, q.Limit,
		func(e *sdk.LogEvent) (SessionFailureEvent, time.Time, error) { return toSessionFailure(e, q, pairs) })
	if err != nil {
		return SessionFailures{}, err
	}
	return SessionFailures{Events: events, Truncated: truncated}, nil
}

// fetchLogEvents is the one bounded System Log reader shared by every logs
// command. It asks for at most (limit+1 - collected) events per page and stops
// as soon as the one-event lookahead exists, so it never fetches the window
// exhaustively. conv validates one row against the query and returns its
// exposed form and published time; any conv error, ordering or duplicate
// violation fails the whole query. Any error returns no events at all.
func fetchLogEvents[T any](r *SDKReader, ctx context.Context, op, filter, since, until string, limit int,
	conv func(*sdk.LogEvent) (T, time.Time, error)) ([]T, bool, error) {
	want := limit + 1 // limit plus lookahead
	events := make([]T, 0, want)
	after := ""
	seen := map[string]struct{}{}
	var prev time.Time
	havePrev := false
	ids := make(map[string]struct{}, want) // event UUIDs, internal only
	for page := 0; page < maxLogPages; page++ {
		if err := ctx.Err(); err != nil {
			return nil, false, fmt.Errorf("%s: %w", op, err)
		}
		need := want - len(events)
		// since and after are mutually exclusive in the System Log API: the
		// first page is bounded by since+until, every continuation by the
		// opaque after cursor (which carries the lower bound) plus the same
		// fixed until, filter, order and a limit that shrinks to what is
		// still missing.
		pctx, tr := traceCall(ctx)
		req := r.api.SystemLogAPI.ListLogEvents(pctx).
			Filter(filter).Until(until).
			SortOrder("DESCENDING").Limit(int32(need))
		if after == "" {
			req = req.Since(since)
		} else {
			req = req.After(after)
		}
		raw, resp, err := req.Execute()
		if err != nil {
			return nil, false, tr.logsErr(op, resp, err)
		}
		if len(raw) > need {
			return nil, false, fmt.Errorf("%s: %w: page larger than requested", op, ErrAPI)
		}
		for i := range raw {
			ev, pub, err := conv(&raw[i])
			if err == nil && havePrev && pub.After(prev) {
				err = errors.New("events not in descending order")
			}
			if err == nil {
				if _, dup := ids[*raw[i].Uuid]; dup {
					err = errors.New("duplicate event")
				}
				ids[*raw[i].Uuid] = struct{}{}
			}
			if err != nil {
				return nil, false, fmt.Errorf("%s: %w: unexpected event in response", op, ErrAPI)
			}
			prev, havePrev = pub, true
			events = append(events, ev)
		}
		if len(events) >= want {
			return events[:limit], true, nil
		}
		next, has, err := nextCursor(resp)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w: %v", op, ErrAPI, err)
		}
		if !has {
			return events, false, nil
		}
		if _, dup := seen[next]; dup || next == after {
			return nil, false, fmt.Errorf("%s: %w: repeated pagination cursor", op, ErrAPI)
		}
		seen[next] = struct{}{}
		after = next
	}
	return nil, false, fmt.Errorf("%s: %w (%d pages)", op, ErrLogPageBudget, maxLogPages)
}

// noResponseErr maps an SDK error that came without an HTTP response and
// never echoes its text. Typed errors first; the pinned SDK also flattens
// transport errors to text ("Get \"<url>\": <cause>"), so as a fallback
// only the exact trailing cause is accepted, never a substring: the URL
// (which holds the actor) is quoted and percent-encoded before it.
func noResponseErr(op string, err error) error {
	var ne net.Error
	msg := err.Error()
	switch {
	case errors.Is(err, ErrRequestBudgetExceeded):
		return fmt.Errorf("%s: %w", op, ErrRequestBudgetExceeded)
	case errors.Is(err, ErrWaitBudgetExceeded):
		return fmt.Errorf("%s: %w", op, ErrWaitBudgetExceeded)
	case msg == "too many requests":
		return &APIError{Op: op, StatusCode: http.StatusTooManyRequests, kind: ErrRateLimited}
	case errors.Is(err, context.DeadlineExceeded), hasAnySuffix(msg, flatDeadlineSuffixes),
		errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("%s: %w", op, context.DeadlineExceeded)
	case errors.Is(err, context.Canceled), hasAnySuffix(msg, flatCanceledSuffixes):
		return fmt.Errorf("%s: %w", op, context.Canceled)
	}
	return fmt.Errorf("%s: %w: request failed", op, ErrAPI)
}

var (
	flatDeadlineSuffixes = []string{
		`": context deadline exceeded`,
		`": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`,
		`": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)`,
		`": net/http: TLS handshake timeout`,
		`: i/o timeout`,
	}
	flatCanceledSuffixes = []string{`": context canceled`}
)

func hasAnySuffix(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// toSessionFailure copies the four fields we expose out of one SDK event and
// verifies the event really is what the query promised: type, outcome, actor
// (see actorMatches) and a published time inside [Since, Until]. Anything
// else is a malformed response and fails the whole query; the error carries
// no event data.
func toSessionFailure(e *sdk.LogEvent, q SessionFailuresQuery, pairs []eventPair) (SessionFailureEvent, time.Time, error) {
	bad := func(msg string) (SessionFailureEvent, time.Time, error) {
		return SessionFailureEvent{}, time.Time{}, errors.New(msg)
	}
	if e.EventType == nil {
		return bad("unexpected event type or outcome")
	}
	got := eventPair{eventType: *e.EventType}
	if e.Outcome != nil && e.Outcome.Result != nil {
		got.result = *e.Outcome.Result
	}
	allowed := false
	for _, p := range pairs {
		if p == got || (p.result == "" && p.eventType == got.eventType) {
			allowed = true
		}
	}
	if !allowed {
		return bad("unexpected event type or outcome")
	}
	if e.Uuid == nil || *e.Uuid == "" {
		return bad("event without id")
	}
	if q.Actor != "" && !actorMatches(e.Actor, q.Actor) && !(q.ActorLogin != "" && actorMatchesLogin(e.Actor, q.ActorLogin)) {
		return bad("unexpected actor")
	}
	var app *AppDetails
	if q.AppID != "" {
		app = appTarget(e, q.AppID)
		if app == nil {
			return bad("unexpected app")
		}
	}
	if e.Published == nil || e.Published.IsZero() {
		return bad("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(q.Since.UTC().Truncate(time.Millisecond)) || pub.After(q.Until.UTC().Truncate(time.Millisecond)) {
		return bad("event outside the queried window")
	}
	ev := SessionFailureEvent{
		ID:        *e.Uuid,
		Published: pub.Format(time.RFC3339Nano),
		EventType: got.eventType,
		Outcome:   got.result,
	}
	if e.Outcome != nil && e.Outcome.Reason != nil {
		ev.Reason = sanitizeReason(*e.Outcome.Reason)
	}
	ev.App = app
	// The hint is only a reading of the event type, and only when the outcome
	// does not contradict it (undocumented values are never interpreted).
	if got.result == "" || got.result == ResultDeny || got.result == ResultFailure {
		switch got.eventType {
		case EventTypeAppUnauthAccess:
			ev.Hint = "event type indicates access to an app the user is not assigned to (or whose assignment is not effective)"
		case EventTypeAppSignOnDeny:
			ev.Hint = "event type indicates a denial by the app's sign-on/authentication policy"
		}
	}
	if q.Details {
		ev.Details = buildDetails(e)
		if got == pairDeny {
			ev.Details.Policies = policyTargets(e)
		}
	}
	return ev, pub, nil
}

// appTarget returns the target whose ID is exactly appID, with a sanitized
// display name, or nil when the event has none. The target type is not
// checked: the server filter is target.id and the target shape of the
// app-specific event types is not documented.
func appTarget(e *sdk.LogEvent, appID string) *AppDetails {
	for i := range e.Target {
		t := &e.Target[i]
		if t.Id != nil && *t.Id == appID {
			return &AppDetails{ID: appID, Name: detail(t.DisplayName)}
		}
	}
	return nil
}

// actorMatches applies the same rule as the filter: an Okta user ID must equal
// actor.id byte for byte (IDs are opaque and case-sensitive); a login is
// compared with actor.alternateId case-insensitively.
func actorMatches(a *sdk.LogActor, want string) bool {
	if a == nil {
		return false
	}
	if IsOktaUserID(want) {
		return a.Id != nil && *a.Id == want
	}
	return a.AlternateId != nil && strings.EqualFold(*a.AlternateId, want)
}

// actorMatchesLogin is the login half of actorMatches (alternateId, any case).
func actorMatchesLogin(a *sdk.LogActor, login string) bool {
	return a != nil && a.AlternateId != nil && strings.EqualFold(*a.AlternateId, login)
}

// sanitizeReason makes untrusted text safe for terminals and logs: invalid
// UTF-8, control characters (incl. ESC and C1), format characters such as
// bidi overrides, and any other non-printable rune become "?"; the result is
// capped at maxReasonRunes runes.
func sanitizeReason(s string) string { return sanitizeText(s, maxReasonRunes) }

// sanitizeText is sanitizeReason with an explicit rune cap.
func sanitizeText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			b.WriteString("?")
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

// detail sanitizes one optional string; empty or blank input stays empty.
func detail(p *string) string {
	if p == nil || strings.TrimSpace(*p) == "" {
		return ""
	}
	return sanitizeText(*p, maxDetailRunes)
}

// detailIP keeps only a well-formed IP address (no zone), re-rendered in its
// canonical form; anything else is dropped.
func detailIP(p *string) string {
	if p == nil || len(*p) > 64 {
		return ""
	}
	a, err := netip.ParseAddr(*p)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.String()
}

// policyTargets copies the names of PolicyEntity and PolicyRule targets of
// the same event: unique, in event order, capped. Nothing else is read.
func policyTargets(e *sdk.LogEvent) []PolicyDetails {
	var out []PolicyDetails
	seen := map[PolicyDetails]struct{}{}
	for i := range e.Target {
		t := &e.Target[i]
		if t.Type == nil || (*t.Type != "PolicyEntity" && *t.Type != "PolicyRule") {
			continue
		}
		p := PolicyDetails{Type: *t.Type, Name: detail(t.DisplayName)}
		if p.Name == "" {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) == maxPolicyTargets {
			break
		}
	}
	return out
}

// buildDetails copies the allowlisted fields out of one event. It never
// returns nil: an event without any of them yields an empty EventDetails.
func buildDetails(e *sdk.LogEvent) *EventDetails {
	d := &EventDetails{}
	if t := e.Transaction; t != nil {
		d.TransactionID = detail(t.Id)
		d.TransactionType = detail(t.Type)
	}
	seen := map[string]struct{}{}
	for i := range e.Target {
		t := &e.Target[i]
		if t.Type == nil {
			continue
		}
		switch *t.Type {
		case "AuthenticatorEnrollment":
			if n := detail(t.DisplayName); n != "" {
				if _, dup := seen[n]; !dup {
					seen[n] = struct{}{}
					d.Authenticators = append(d.Authenticators, n)
				}
			}
		case "AppInstance":
			if d.App == nil {
				if a := (AppDetails{Name: detail(t.DisplayName), ID: detail(t.Id)}); a != (AppDetails{}) {
					d.App = &a
				}
			}
		}
	}
	sort.Strings(d.Authenticators)
	if c := e.Client; c != nil {
		cd := ClientDetails{IP: detailIP(c.IpAddress)}
		if ua := c.UserAgent; ua != nil {
			cd.Browser, cd.OS = detail(ua.Browser), detail(ua.Os)
		}
		if g := c.GeographicalContext; g != nil {
			cd.City, cd.State, cd.Country = detail(g.City), detail(g.State), detail(g.Country)
		}
		if cd != (ClientDetails{}) {
			d.Client = &cd
		}
	}
	return d
}
