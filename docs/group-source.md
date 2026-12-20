# okt group source

`okt group source <user> <group> [--since 90d] [-o json]` shows the evidence
Okta holds about how one user came to be in one group. **It is evidence only:
`source` is currently always `unknown`.** Okta documents no proof that a
`GroupRule` target on a membership event caused the membership, and the System
Log cannot prove a manual action, so no rule or manual verdict is given. A
match, current membership or a rule that targets the group never proves origin.
Read-only. Scopes: `okta.users.read`,
`okta.groups.read` and `okta.logs.read`.

`<user>` is resolved as in `user get`, `<group>` as in `group members` (ID, or
exact case-insensitive name; several matches are `AMBIGUOUS`).

## What is read (all bounded)

1. **Current membership**: up to 5 pages of 200 of the user's groups, matched
   by exact group ID. `not_member` is reported only when every page was read;
   otherwise the state is `unconfirmed`.
2. **History**: the newest `SUCCESS` `group.user_membership.add` or
   `group.user_membership.remove` System Log event whose typed targets are this
   `User` and this `UserGroup` (exact IDs), in `[now-since, now]`. `--since` is
   whole days or a Go duration, default and maximum `90d`. The server filter
   names the user; the group is checked on the returned rows, and at most 1000
   events of the user (10 pages) are scanned. An event is skipped only when it
   names at least one valid other `UserGroup` and nothing malformed; a missing,
   typeless or invalid group, user, or rule target (or this group's ID under
   another type) makes it a candidate with ambiguous evidence, so a newer
   malformed event never exposes an older one. Every row is verified (type,
   outcome, targets, window, descending order, no duplicates, valid cursors);
   a violation is an error, never a partial result.
3. **Rule evidence**: if the newest event is an add that names exactly one
   `GroupRule` target, `GET /api/v1/groups/rules/{id}` gives the rule's current
   name, status and expression (evidence, not a verdict).

## Result

`user`, `group`, `membership {state, pages_read, evidence}`, `source`, `reason`,
`rule {id, lookup, current {name, status, expression, targets_group}}`,
`last_event {published, event_type, change, actor {id, login, type}}`,
`window {since, until, events_scanned, exhausted}` and `caveats`. Exit 0
whatever the source: read `source`, `reason` and `caveats`. Raw log fields,
`debugContext` and other targets are never shown.

| source | reason | meaning |
|---|---|---|
| `unknown` | `rule_target_unverified` | confirmed member; the newest event is an add naming exactly one rule. The rule is shown as evidence only |
| `unknown` | `not_member` | the complete read of the user's groups lacks this group; any event is history |
| `unknown` | `membership_unconfirmed` | more user-group pages exist than were read |
| `unknown` | `latest_event_removal` | the newest event for this pair is a removal, yet the user is a member now |
| `unknown` | `no_event_in_window` | whole window read, no event: membership may predate it or the log retention |
| `unknown` | `event_scan_bounded` | the scan bound was hit before the window was read |
| `unknown` | `ambiguous_event` | same-timestamp events, or extra, missing or malformed user, group or rule targets |
| `unknown` | `no_rule_evidence` | an add without a rule target; actor and time are shown as evidence only |

`window.exhausted` is true only when the whole window was traversed. The scan
stops early once it passes the newest candidate event; then `exhausted` is
false although the newest event is settled.

## Limits of the evidence

- **Rule**: the rule is the one the event names. `current` is its definition
  now, which may differ from the one in force at the event time.
  `targets_group` says only whether it assigns users to this group now.
  `lookup: not_found` means no rule with that ID was found now (deleted, or not
  readable). A rule that merely targets the group, an expression that would
  match the user, a system actor or a matching time is never used. Okta's event
  catalog does not document a `GroupRule` target on `group.user_membership.add`
  or that it implies causation, so even exactly one such target stays
  `rule_target_unverified`.
- **Manual**: never reported. A `User` actor can be an administrator in the
  Admin Console, an API token or an automation acting for that user, and the
  System Log fields `okt` reads do not tell them apart. The actor and time are
  shown so a human can judge.
- The System Log keeps at most 90 days; older history is not available.
- Okta's group-membership APIs do not say how a current membership was created.
