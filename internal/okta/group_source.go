package okta

import (
	"context"
	"fmt"
	"time"

	sdk "github.com/okta/okta-sdk-golang/v9/okta"
)

// System Log event types read by the group-source query. Both are in the
// official Okta event-type catalog ("Add user to group membership" / "Remove
// user from group membership"). The catalog does not document their target
// layout beyond the target types below, so nothing else is assumed.
const (
	EventGroupMembershipAdd    = "group.user_membership.add"
	EventGroupMembershipRemove = "group.user_membership.remove"

	// MaxGroupSourceWindow is the longest look-back of the group-source query;
	// System Log retention is at most 90 days.
	MaxGroupSourceWindow = 90 * 24 * time.Hour

	groupSourceOp       = "list group membership events"
	groupRuleOp         = "get group rule"
	groupSourcePageSize = 100
	// groupSourceMaxEvents bounds the user-wide events scanned while looking
	// for the exact group.
	groupSourceMaxEvents = groupSourcePageSize * maxLogPages

	targetTypeUser      = "User"
	targetTypeUserGroup = "UserGroup"
	targetTypeGroupRule = "GroupRule"

	maxRuleTextRunes = 1000
)

// GroupMembershipQuery asks for the newest successful add/remove event of one
// exact user-group pair. Both IDs are exact Okta IDs.
type GroupMembershipQuery struct {
	UserID  string
	GroupID string
	Since   time.Time
	Until   time.Time
}

// GroupMembershipEvent is the only per-event data the query exposes.
type GroupMembershipEvent struct {
	Published string      // RFC 3339, UTC
	EventType string      // EventGroupMembershipAdd or EventGroupMembershipRemove
	Actor     ChangeActor // untrusted login: sanitized
	// RuleID is the ID of the one GroupRule target of the event, "" if the
	// event has none. Set only when Ambiguous is false.
	RuleID string
	// Ambiguous is true when the evidence for this pair is contradictory:
	// several events share the newest timestamp, or the event carries other
	// users, other groups or several/invalid rules among its targets.
	Ambiguous bool
}

// GroupMembershipEvents is the result of a completed query.
type GroupMembershipEvents struct {
	// Latest is the newest matching event, nil when none was seen.
	Latest *GroupMembershipEvent
	// Scanned counts the user's membership events read (all groups).
	Scanned int
	// Exhausted is true when the whole window was read and no (further) page
	// remained. When Latest is nil and Exhausted is false the scan hit its
	// bounds and says nothing about the rest of the window.
	Exhausted bool
}

// Validate checks the query's bounds.
func (q GroupMembershipQuery) Validate() error {
	switch {
	case !IsOktaUserID(q.UserID):
		return fmt.Errorf("%w: user must be an Okta user ID", ErrInvalidLogQuery)
	case !validLogID(q.GroupID):
		return fmt.Errorf("%w: invalid group ID", ErrInvalidLogQuery)
	case q.Since.IsZero() || q.Until.IsZero() || !q.Since.Before(q.Until):
		return fmt.Errorf("%w: since must be before until", ErrInvalidLogQuery)
	case q.Until.Sub(q.Since) > MaxGroupSourceWindow:
		return fmt.Errorf("%w: window is longer than %s", ErrInvalidLogQuery, MaxGroupSourceWindow)
	}
	return nil
}

// groupMembershipFilter is the whole server-side filter: two exact event
// types, SUCCESS, one exact target ID (the user). The group is checked on the
// returned rows: a second target.id term is not documented to combine.
func groupMembershipFilter(userID string) string {
	return `(eventType eq "` + EventGroupMembershipAdd + `" or eventType eq "` + EventGroupMembershipRemove +
		`") and outcome.result eq "` + ResultSuccess + `" and target.id eq ` + quoteSCIM(userID)
}

type groupEventRow struct {
	ev      GroupMembershipEvent
	pub     time.Time
	uuid    string
	matched bool
}

// ListGroupMembershipEvents finds the newest successful add/remove event whose
// typed targets are exactly this user (User) and this group (UserGroup). Rows
// for other groups are skipped; rows violating the request are errors. Any
// error returns no result.
func (r *SDKReader) ListGroupMembershipEvents(ctx context.Context, q GroupMembershipQuery) (GroupMembershipEvents, error) {
	if err := q.Validate(); err != nil {
		return GroupMembershipEvents{}, fmt.Errorf("%s: %w", groupSourceOp, err)
	}
	bad := func(why string) error {
		return fmt.Errorf("%s: %w: unexpected event in response (%s)", groupSourceOp, ErrAPI, why)
	}
	since, until := FormatLogTime(q.Since), FormatLogTime(q.Until)
	filter := groupMembershipFilter(q.UserID)
	var out GroupMembershipEvents
	var matches []groupEventRow
	var prev time.Time
	havePrev := false
	after := ""
	seenCursor := map[string]struct{}{}
	seenID := map[string]struct{}{}
	for page := 0; page < maxLogPages; page++ {
		if err := ctx.Err(); err != nil {
			return GroupMembershipEvents{}, fmt.Errorf("%s: %w", groupSourceOp, err)
		}
		ctx, tr := traceCall(ctx)
		req := r.api.SystemLogAPI.ListLogEvents(ctx).Filter(filter).Until(until).
			SortOrder("DESCENDING").Limit(int32(groupSourcePageSize))
		if after == "" {
			req = req.Since(since)
		} else {
			req = req.After(after)
		}
		raw, resp, err := req.Execute()
		if err != nil {
			return GroupMembershipEvents{}, tr.logsErr(groupSourceOp, resp, err)
		}
		if len(raw) > groupSourcePageSize {
			return GroupMembershipEvents{}, fmt.Errorf("%s: %w: page larger than requested", groupSourceOp, ErrAPI)
		}
		for i := range raw {
			row, err := toGroupEventRow(&raw[i], q)
			if err != nil {
				return GroupMembershipEvents{}, bad(err.Error())
			}
			if havePrev && row.pub.After(prev) {
				return GroupMembershipEvents{}, bad("events not in descending order")
			}
			if _, dup := seenID[row.uuid]; dup {
				return GroupMembershipEvents{}, bad("duplicate event")
			}
			seenID[row.uuid] = struct{}{}
			prev, havePrev = row.pub, true
			out.Scanned++
			if len(matches) > 0 && row.pub.Before(matches[0].pub) {
				// Past the newest candidate timestamp: nothing older matters.
				// Settled, but the window was NOT fully read (Exhausted false).
				return finishGroupEvents(out, matches, true, false), nil
			}
			if row.matched {
				matches = append(matches, row)
			}
		}
		next, has, err := nextCursor(resp)
		if err != nil {
			return GroupMembershipEvents{}, fmt.Errorf("%s: %w: %v", groupSourceOp, ErrAPI, err)
		}
		if !has {
			return finishGroupEvents(out, matches, true, true), nil
		}
		if _, dup := seenCursor[next]; dup || next == after {
			return GroupMembershipEvents{}, fmt.Errorf("%s: %w: repeated pagination cursor", groupSourceOp, ErrAPI)
		}
		seenCursor[next] = struct{}{}
		after = next
		if out.Scanned >= groupSourceMaxEvents {
			break
		}
	}
	// Bounds hit: never claim exhaustion; a tie at the newest timestamp can no
	// longer be excluded.
	return finishGroupEvents(out, matches, false, false), nil
}

// finishGroupEvents turns the newest-timestamp matches into the result.
// settled is true when the scan passed the newest candidate timestamp or read
// the whole window; otherwise a tie at the scan edge cannot be excluded.
// exhausted is true only when the whole window was traversed.
func finishGroupEvents(out GroupMembershipEvents, matches []groupEventRow, settled, exhausted bool) GroupMembershipEvents {
	out.Exhausted = exhausted
	if len(matches) == 0 {
		return out
	}
	ev := matches[0].ev
	if len(matches) > 1 || ev.Ambiguous || !settled {
		ev.Ambiguous = true
		ev.RuleID = ""
	}
	out.Latest = &ev
	return out
}

// toGroupEventRow verifies one row is what the query promised (event type,
// SUCCESS, the user as typed User target, published inside the window) and
// copies out only the exposed fields. matched is true for the exact group.
func toGroupEventRow(e *sdk.LogEvent, q GroupMembershipQuery) (groupEventRow, error) {
	var zero groupEventRow
	if e.EventType == nil || e.Outcome == nil || e.Outcome.Result == nil || *e.Outcome.Result != ResultSuccess {
		return zero, errString("unexpected event type or outcome")
	}
	et := *e.EventType
	if et != EventGroupMembershipAdd && et != EventGroupMembershipRemove {
		return zero, errString("unexpected event type or outcome")
	}
	if e.Uuid == nil || *e.Uuid == "" {
		return zero, errString("event without id")
	}
	if e.Published == nil || e.Published.IsZero() {
		return zero, errString("event without published time")
	}
	pub := e.Published.UTC()
	if pub.Before(q.Since.UTC().Truncate(time.Millisecond)) || pub.After(q.Until.UTC().Truncate(time.Millisecond)) {
		return zero, errString("event outside the queried window")
	}
	userTarget, otherUser, groupTarget, otherGroup := false, false, false, false
	rules := map[string]bool{}
	// malformed: a target that could refer to the query but cannot be read
	// (missing type or ID, invalid group or rule ID). Such an event is never
	// skipped as "another group": it is a candidate with ambiguous evidence.
	malformed := false
	for i := range e.Target {
		t := &e.Target[i]
		if t.Type == nil || *t.Type == "" {
			malformed = true
			continue
		}
		switch *t.Type {
		case targetTypeUser, targetTypeUserGroup, targetTypeGroupRule:
			if t.Id == nil || !validLogID(*t.Id) {
				malformed = true
				continue
			}
		default:
			if t.Id != nil && *t.Id == q.GroupID {
				malformed = true // the group's ID under another type
			}
			continue
		}
		switch *t.Type {
		case targetTypeUser:
			if *t.Id == q.UserID {
				userTarget = true
			} else {
				otherUser = true
			}
		case targetTypeUserGroup:
			if *t.Id == q.GroupID {
				groupTarget = true
			} else {
				otherGroup = true
			}
		case targetTypeGroupRule:
			rules[*t.Id] = true
		}
	}
	// The user must be a typed User target; the same ID under another type
	// is a contradiction.
	for i := range e.Target {
		if t := &e.Target[i]; t.Id != nil && *t.Id == q.UserID && (t.Type == nil || *t.Type != targetTypeUser) {
			return zero, errString("unexpected target")
		}
	}
	if !userTarget {
		return zero, errString("unexpected target")
	}
	// Skippable only when the event names at least one valid other group and
	// nothing malformed; no group target at all could be our group, unread.
	candidate := groupTarget || malformed || !otherGroup
	row := groupEventRow{pub: pub, uuid: *e.Uuid, matched: candidate}
	if !candidate {
		return row, nil
	}
	ev := GroupMembershipEvent{
		Published: pub.Format(time.RFC3339Nano),
		EventType: et,
		Ambiguous: !groupTarget || malformed || otherUser || otherGroup || len(rules) > 1,
	}
	if len(rules) == 1 && !ev.Ambiguous {
		for id := range rules {
			ev.RuleID = id
		}
	}
	if a := e.Actor; a != nil {
		if a.Id != nil && validLogID(*a.Id) {
			ev.Actor.ID = *a.Id
		}
		ev.Actor.Login = detail(a.AlternateId)
		ev.Actor.Type = detail(a.Type)
	}
	row.ev = ev
	return row, nil
}

type errString string

func (e errString) Error() string { return string(e) }

// GroupRule is the current definition of a group rule, as Okta reports it now
// (which may differ from the definition when an event happened).
type GroupRule struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`       // untrusted: sanitized
	Status     string `json:"status,omitempty"`     // ACTIVE, INACTIVE, INVALID
	Expression string `json:"expression,omitempty"` // untrusted: sanitized, bounded
	// TargetsGroup is true when the rule's current action assigns users to the
	// group asked about. Other target groups are never exposed.
	TargetsGroup bool `json:"targets_group"`
}

// GetGroupRule reads one group rule by exact ID. ErrNotFound when it does not
// exist (e.g. deleted since an event). A response for another ID is ErrAPI.
func (r *SDKReader) GetGroupRule(ctx context.Context, ruleID, groupID string) (GroupRule, error) {
	if !validLogID(ruleID) || !validLogID(groupID) {
		return GroupRule{}, fmt.Errorf("%s: %w: invalid ID", groupRuleOp, ErrAPI)
	}
	ctx, tr := traceCall(ctx)
	rule, resp, err := r.api.GroupRuleAPI.GetGroupRule(ctx, ruleID).Execute()
	if err != nil {
		return GroupRule{}, tr.logsErr(groupRuleOp, resp, err)
	}
	if rule == nil || rule.Id == nil || *rule.Id != ruleID {
		return GroupRule{}, fmt.Errorf("%s: %w: unexpected rule in response", groupRuleOp, ErrAPI)
	}
	out := GroupRule{ID: ruleID, Name: sanitizeText(deref(rule.Name), maxRuleTextRunes), Status: sanitizeText(deref(rule.Status), maxDetailRunes)}
	if c := rule.Conditions; c != nil && c.Expression != nil {
		out.Expression = sanitizeText(deref(c.Expression.Value), maxRuleTextRunes)
	}
	if a := rule.Actions; a != nil && a.AssignUserToGroups != nil {
		for _, id := range a.AssignUserToGroups.GroupIds {
			if id == groupID {
				out.TargetsGroup = true
			}
		}
	}
	return out, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
