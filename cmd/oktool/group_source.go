package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yuandrk/okt/internal/okta"
)

// Fixed bounds of `group source`. They are part of the contract.
const (
	groupSourceDefaultSince = "90d"
	groupSourceUserPages    = 5 // user-group pages of 200 read to confirm membership

	sourceUnknown = "unknown"

	memberYes         = "member"
	memberNo          = "not_member"
	memberUnconfirmed = "unconfirmed"

	reasonRuleUnverified = "rule_target_unverified"
	reasonNotMember      = "not_member"
	reasonUnconfirmed    = "membership_unconfirmed"
	reasonRemoval        = "latest_event_removal"
	reasonNoEvent        = "no_event_in_window"
	reasonScanBounded    = "event_scan_bounded"
	reasonAmbiguous      = "ambiguous_event"
	reasonNoRule         = "no_rule_evidence"
	ruleLookupFound      = "found"
	ruleLookupNotFound   = "not_found"
)

type groupSourceUser struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

type groupSourceMembership struct {
	State     string `json:"state"`      // member, not_member or unconfirmed
	PagesRead int    `json:"pages_read"` // user-group pages read
	Evidence  string `json:"evidence"`
}

type groupSourceEvent struct {
	Published string           `json:"published"`
	EventType string           `json:"event_type"`
	Change    string           `json:"change"` // GROUP_ADDED or GROUP_REMOVED
	Actor     okta.ChangeActor `json:"actor"`
}

type groupSourceCurrentRule struct {
	Name         string `json:"name,omitempty"`
	Status       string `json:"status,omitempty"`
	Expression   string `json:"expression,omitempty"`
	TargetsGroup bool   `json:"targets_group"`
}

// groupSourceRule is the rule an event named. id and lookup come from the
// event and the lookup; current is the rule's definition NOW, which may differ
// from the one in force when the event happened.
type groupSourceRule struct {
	ID      string                  `json:"id"`
	Lookup  string                  `json:"lookup"` // found or not_found
	Current *groupSourceCurrentRule `json:"current,omitempty"`
}

type groupSourceWindow struct {
	Since         string `json:"since"`
	Until         string `json:"until"`
	EventsScanned int    `json:"events_scanned"`
	Exhausted     bool   `json:"exhausted"` // the whole window was read
}

// groupSourceResult is the JSON `result` of `group source`. Part of the contract.
//
// source is always "unknown" today: Okta documents no causal link between a
// GroupRule target on a membership event and the membership, so the result is
// evidence only. When the newest add of this exact pair names exactly one
// rule, reason is rule_target_unverified and rule is shown as evidence.
type groupSourceResult struct {
	User       groupSourceUser       `json:"user"`
	Group      okta.GroupRef         `json:"group"`
	Membership groupSourceMembership `json:"membership"`
	Source     string                `json:"source"`
	Reason     string                `json:"reason"`
	Rule       *groupSourceRule      `json:"rule,omitempty"`
	LastEvent  *groupSourceEvent     `json:"last_event,omitempty"`
	Window     groupSourceWindow     `json:"window"`
	Caveats    []string              `json:"caveats"`
}

func newGroupSourceCmd(opts *rootOptions) *cobra.Command {
	var since string
	cmd := &cobra.Command{
		Use:   "source <user> <group>",
		Short: "Show evidence about a user's group membership origin (evidence only; the source stays unknown)",
		Long: `Show the evidence for why one user is in one group.

<user> is resolved as in "user get" (ID, login or login shortname); <group> as
in "group members" (ID, or exact case-insensitive name; several matches are
AMBIGUOUS).

Three reads, all bounded: (1) current membership evidence: up to 5 pages of 200
of the user's groups, matched by exact group ID; absence is only reported when
every page was read, otherwise membership is "unconfirmed"; (2) the newest
SUCCESS group.user_membership.add / .remove System Log event whose typed
targets are exactly this User and this UserGroup, in [now-since, now]
(--since, default 90d, max 90d; whole days or a Go duration; at most 1000
events of this user are scanned); (3) if that event names a rule, the rule's
current name, status and expression (GET /api/v1/groups/rules/{id}).

source is currently always "unknown": this command reports evidence, not a
verdict. Okta documents no proof that a GroupRule target on a membership event
caused the membership, so no rule or manual verdict is given. When the user is
a confirmed member and the newest event is an add naming exactly one
GroupRule, reason is rule_target_unverified and "rule" shows that rule's ID and
its CURRENT name, status and expression (it may have been edited since);
targets_group says only whether it assigns users to this group now. A match,
current membership, a rule that targets the group, an expression that would
match the user, a system actor or timing do not prove origin.

Other reasons: not a member, membership
unconfirmed, newest event is a removal, no event in the window (membership may
be older than the log retention), ambiguous or contradictory events, or an add
without a rule target. Even an add by a User actor stays "unknown": Okta's
System Log does not show whether it was the Admin Console, an API token or
automation, so okt never reports "manual". last_event shows the actor and
time (Okta's own record, not proof of intent). Exit 0 whatever the source; read
source, reason and caveats. Raw log fields, debugContext and unrelated targets
are never shown.`,
		Example: `  okt group source alice@example.com Engineering -o json
  okt group source 00u1abcd2EFGH3ij4k5L 00g1abcd2EFGH3ij4k56 --since 30d -o json`,
		Args:        usageArgs(cobra.ExactArgs(2)),
		Annotations: readOnly,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(args[1]) == "" {
				return usageError{fmt.Errorf("group must be nonblank")}
			}
			d, err := parseSince(since)
			switch {
			case err != nil:
				return usageError{errors.New("invalid --since: want whole days such as 30d, or a Go duration such as 720h")}
			case d <= 0:
				return usageError{errors.New("invalid --since: must be positive")}
			case d > okta.MaxGroupSourceWindow:
				return usageError{fmt.Errorf("invalid --since: must be at most %dd", int(okta.MaxGroupSourceWindow/(24*time.Hour)))}
			}
			until := logsNow().UTC().Truncate(time.Millisecond)
			r, u, err := resolveUserForRead(cmd, opts, args[0])
			if err != nil {
				return err
			}
			if !okta.IsOktaUserID(u.ID) {
				return fmt.Errorf("get user: %w: unexpected user ID in response", okta.ErrAPI)
			}
			g, err := resolveGroup(cmd.Context(), r, args[1])
			if err != nil {
				return err
			}
			res, err := collectGroupSource(cmd.Context(), r, u, g, until.Add(-d), until)
			if err != nil {
				return err
			}
			return opts.print(cmd, res, func(w io.Writer) error { return printGroupSourceText(w, res) })
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error {
		return usageError{errors.New("invalid flag or flag value: see `okt group source --help`")}
	})
	cmd.Flags().StringVar(&since, "since", groupSourceDefaultSince, "look-back window for the System Log: days (30d) or Go duration, max 90d")
	return cmd
}

// collectGroupSource does all I/O; any error aborts with no partial result.
func collectGroupSource(ctx context.Context, r okta.Reader, u okta.User, g okta.GroupRef, since, until time.Time) (groupSourceResult, error) {
	mem, err := readMembership(ctx, r, u.ID, g.ID)
	if err != nil {
		return groupSourceResult{}, err
	}
	evs, err := r.ListGroupMembershipEvents(ctx, okta.GroupMembershipQuery{UserID: u.ID, GroupID: g.ID, Since: since, Until: until})
	if err != nil {
		return groupSourceResult{}, err
	}
	res := groupSourceResult{
		User:       groupSourceUser{ID: u.ID, Login: u.Login},
		Group:      g,
		Membership: mem,
		Window: groupSourceWindow{
			Since: okta.FormatLogTime(since), Until: okta.FormatLogTime(until),
			EventsScanned: evs.Scanned, Exhausted: evs.Exhausted,
		},
	}
	res.Source, res.Reason = decideGroupSource(mem.State, evs)
	if l := evs.Latest; l != nil && !l.Ambiguous {
		change := "GROUP_ADDED"
		if l.EventType == okta.EventGroupMembershipRemove {
			change = "GROUP_REMOVED"
		}
		res.LastEvent = &groupSourceEvent{Published: l.Published, EventType: l.EventType, Change: change, Actor: l.Actor}
	}
	if res.Reason == reasonRuleUnverified {
		rule := &groupSourceRule{ID: evs.Latest.RuleID}
		cur, err := r.GetGroupRule(ctx, rule.ID, g.ID)
		switch {
		case errors.Is(err, okta.ErrNotFound):
			rule.Lookup = ruleLookupNotFound
		case err != nil:
			return groupSourceResult{}, err
		case cur.ID != rule.ID:
			return groupSourceResult{}, fmt.Errorf("get group rule: %w: unexpected rule in response", okta.ErrAPI)
		default:
			rule.Lookup = ruleLookupFound
			rule.Current = &groupSourceCurrentRule{Name: cur.Name, Status: cur.Status, Expression: cur.Expression, TargetsGroup: cur.TargetsGroup}
		}
		res.Rule = rule
	}
	res.Caveats = groupSourceCaveats(res, evs)
	return res, nil
}

// readMembership reads at most groupSourceUserPages pages of the user's
// groups. Absence is claimed only after reading every page.
func readMembership(ctx context.Context, r okta.Reader, userID, groupID string) (groupSourceMembership, error) {
	m := groupSourceMembership{State: memberUnconfirmed, Evidence: "user's groups, matched by exact group ID"}
	after := ""
	seen := map[string]bool{}
	for m.PagesRead < groupSourceUserPages {
		page, err := r.ListUserGroupsPage(ctx, userID, after, okta.MaxUserGroupsLimit)
		if err != nil {
			return groupSourceMembership{}, err
		}
		if len(page.Groups) > okta.MaxUserGroupsLimit {
			return groupSourceMembership{}, fmt.Errorf("user groups page exceeds the requested limit: %w", okta.ErrAPI)
		}
		m.PagesRead++
		for _, x := range page.Groups {
			if x.ID == groupID {
				m.State = memberYes
				return m, nil
			}
		}
		if page.NextAfter == "" {
			m.State = memberNo
			return m, nil
		}
		if seen[page.NextAfter] || page.NextAfter == after {
			return groupSourceMembership{}, fmt.Errorf("repeated user groups cursor: %w", okta.ErrAPI)
		}
		seen[page.NextAfter] = true
		after = page.NextAfter
	}
	return m, nil
}

// decideGroupSource is pure. The source is always unknown (evidence only);
// reason says why, rule_target_unverified being the strongest evidence.
func decideGroupSource(member string, evs okta.GroupMembershipEvents) (source, reason string) {
	switch member {
	case memberNo:
		return sourceUnknown, reasonNotMember
	case memberUnconfirmed:
		return sourceUnknown, reasonUnconfirmed
	}
	l := evs.Latest
	switch {
	case l == nil && !evs.Exhausted:
		return sourceUnknown, reasonScanBounded
	case l == nil:
		return sourceUnknown, reasonNoEvent
	case l.Ambiguous:
		return sourceUnknown, reasonAmbiguous
	case l.EventType == okta.EventGroupMembershipRemove:
		return sourceUnknown, reasonRemoval
	case l.EventType != okta.EventGroupMembershipAdd || l.RuleID == "":
		return sourceUnknown, reasonNoRule
	}
	return sourceUnknown, reasonRuleUnverified
}

func groupSourceCaveats(res groupSourceResult, evs okta.GroupMembershipEvents) []string {
	c := []string{"Evidence only: Okta documents no proof of how a membership originated, so no rule or manual verdict is given; a rule target, an actor, timing or current membership does not prove origin. Evidence is limited to the user's groups now and to this System Log window; an event that is absent, expired or not recorded proves nothing about how membership began."}
	switch res.Reason {
	case reasonNotMember:
		c = append(c, "The user's groups were read completely and do not include this group; any event shown is history, not current membership.")
	case reasonUnconfirmed:
		c = append(c, fmt.Sprintf("Okta indicated more user groups than the %d pages read, so membership could not be confirmed and absence is not assumed.", groupSourceUserPages))
	case reasonRemoval:
		c = append(c, "The newest event for this pair is a removal, yet the user is a member now: the log does not explain how membership holds now.")
	case reasonNoEvent:
		c = append(c, "No add or remove event for this pair in the window: membership may predate it or the log retention.")
	case reasonScanBounded:
		c = append(c, "The scan stopped at its bound (1000 events of this user, 10 pages) before the window was exhausted.")
	case reasonAmbiguous:
		c = append(c, "The newest events for this pair are contradictory (same timestamp, or extra, missing or malformed user, group or rule targets); no event is reported.")
	case reasonNoRule:
		c = append(c, "The add event names no rule. Whoever acted, the System Log does not show whether it was the Admin Console, an API token or automation, so the source is not reported as manual.")
	case reasonRuleUnverified:
		c = append(c, "The rule is the one the add event names. Name, status and expression are its current definition, not necessarily the one in force at the event time.")
		if r := res.Rule; r != nil && r.Lookup == ruleLookupNotFound {
			c = append(c, "The rule was not found now (it may have been deleted, or is not readable); only its ID is known.")
		} else if r != nil && r.Current != nil {
			if !r.Current.TargetsGroup {
				c = append(c, "The rule's current action does not assign users to this group now.")
			}
			if r.Current.Status != "" && r.Current.Status != "ACTIVE" {
				c = append(c, "The rule is not ACTIVE now.")
			}
		}
	}
	if l := evs.Latest; l != nil && !l.Ambiguous && l.Actor.Type == "User" {
		c = append(c, "The actor is a User; an API token or automation acting for that user looks the same, so this is not proof of a manual action.")
	}
	return c
}

func printGroupSourceText(w io.Writer, r groupSourceResult) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "User: %s (%s)\n", groupText(r.User.Login), groupText(r.User.ID))
	fmt.Fprintf(&sb, "Group: %s (%s, %s)\n", groupText(r.Group.Name), groupText(r.Group.ID), groupText(r.Group.Type))
	fmt.Fprintf(&sb, "Membership now: %s (%d page(s) of the user's groups read)\n", r.Membership.State, r.Membership.PagesRead)
	fmt.Fprintf(&sb, "Source: %s (%s)\n", r.Source, r.Reason)
	if ru := r.Rule; ru != nil {
		fmt.Fprintf(&sb, "Rule (named by the event): %s\n", groupText(ru.ID))
		if c := ru.Current; c != nil {
			fmt.Fprintf(&sb, "  current name: %s\n  current status: %s\n  current expression: %s\n  still targets this group: %t\n",
				groupText(c.Name), groupText(c.Status), groupText(c.Expression), c.TargetsGroup)
		} else {
			sb.WriteString("  current definition: unavailable (rule not found)\n")
		}
	}
	if e := r.LastEvent; e != nil {
		actor := e.Actor.Login
		if actor == "" {
			actor = e.Actor.ID
		}
		if actor == "" {
			actor = "-"
		}
		fmt.Fprintf(&sb, "Last event: %s %s by %s (%s)\n", groupText(e.Published), e.Change, groupText(actor), groupText(e.Actor.Type))
	}
	fmt.Fprintf(&sb, "Window: %s to %s, %d event(s) of this user scanned, exhausted: %t\n", r.Window.Since, r.Window.Until, r.Window.EventsScanned, r.Window.Exhausted)
	for _, c := range r.Caveats {
		sb.WriteString("Caveat: " + c + "\n")
	}
	_, err := io.WriteString(w, sb.String())
	return err
}
