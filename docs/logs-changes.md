# `okt logs changes`

Read-only answer to "yesterday it worked: what changed for this user, and who
did it?". One user, one bounded System Log query, a fixed allowlist of
administrative event types, newest first.

Most changes are made by an admin, but the actor can also be the user themself
(for example a self-service factor removal or password reset) or the Okta
system (automatic lock, group rules). Read `actor.type` and `actor.login`.
For app assignments `object.name` is what Okta logs for the app, which can be
the app type (e.g. "OpenID Connect Client") rather than its label: use
`object.id`.

```sh
okt logs changes --user <login|Okta user ID> [--since 24h] [--limit 20] -o json
```

| Flag      | Default | Rule                                                              |
| --------- | ------- | ----------------------------------------------------------------- |
| `--user`  | none    | required; login or Okta user ID of a user that **exists**         |
| `--since` | `24h`   | whole days (`7d`) or a Go duration (`24h`), positive, at most `7d` (`168h`) |
| `--limit` | `20`    | `1`..`100`                                                        |

## How it works

1. The user is resolved with `GetUser`. An unknown user is `NOT_FOUND` (unlike
   `logs failures`, which accepts any login). The resolved Okta user ID is
   what filters the log, so a renamed login cannot match the wrong person.
2. One System Log query (fixed UTC window from one clock reading, `DESCENDING`):

```
(eventType eq "group.user_membership.add" or eventType eq "..." or ...)
and outcome.result eq "SUCCESS"
and target.id eq "<resolved 00u... ID>"
```

Only `SUCCESS` outcomes are read: a change that actually happened. Failed or
denied attempts are not listed.

Paging, limits and failure handling are exactly those of `logs failures`:
limit + 1 lookahead gives `truncated`; `since` only on the first page, then the
opaque `after` cursor; a 10-page budget gives `LOG_PAGE_LIMIT`; every row is
checked (type in the allowlist, `SUCCESS`, the user among its targets,
published inside the window, newest first, unique event id) and a mismatch is
`OKTA_API_ERROR` with no partial results. Errors never echo the filter, cursor
or Okta's message.

## Covered event types

Names are taken from the Okta event-type catalog
(<https://developer.okta.com/docs/reference/api/event-types/>).

| `change`                         | `event_type`                                         | `object` |
| -------------------------------- | ---------------------------------------------------- | -------- |
| `GROUP_ADDED` / `GROUP_REMOVED`  | `group.user_membership.add` / `.remove`              | group    |
| `APP_ASSIGNED` / `APP_UNASSIGNED`| `application.user_membership.add` / `.remove`        | app      |
| `ROLE_GRANTED` / `ROLE_REVOKED`  | `user.account.privilege.grant` / `.revoke`           | none     |
| `MFA_RESET` / `MFA_DEACTIVATED`  | `user.mfa.factor.reset_all` / `user.mfa.factor.deactivate` | none |
| `PASSWORD_RESET` / `PASSWORD_EXPIRED` | `user.account.reset_password` / `user.account.expire_password` | none |
| `LOCKED` / `UNLOCKED`            | `user.account.lock` / `user.account.unlock_by_admin` | none     |
| `SUSPENDED` / `UNSUSPENDED`      | `user.lifecycle.suspend` / `.unsuspend`              | none     |
| `DEACTIVATED` / `ACTIVATED` / `REACTIVATED` | `user.lifecycle.deactivate` / `.activate` / `.reactivate` | none |

Notes from the catalog: `user.account.privilege.grant` means "a user's admin
privileges changed" and `.revoke` "all admin privileges revoked"; the role
names live in `debugContext`, which `okt` never exposes, so these events have
no `object`. `user.account.lock` is Okta's automatic lock; unlocks are listed
only when done by an admin (`unlock_by_admin`, not the automatic
`user.account.unlock`).

## Output

Per event, allowlist only: `published`, `event_type`, `change`,
`actor {id, login, type}` (who did it; `type` is e.g. `User` or
`SystemPrincipal`) and, for group and app changes, `object {type, id, name}`.
Result: `user_id`, `since`, `until`, `events` (never `null`), `truncated`.
Every string is sanitized (control, bidi and non-printable characters become
`?`) and length-capped; IDs that do not look like Okta IDs are dropped. No
`debugContext`, IP, user agent or display message.

## Limits (an empty list does not prove nothing changed)

- Only the event types above. Other changes (profile edits, group rule edits,
  admin role assignments by resource set `iam.*`, policy changes) are not read.
- Changes made through automation (group rules, provisioning, workflows) show a
  system actor, not the human who configured them.
- A change to a group the user is already in (for example assigning an app to
  that group) targets the group, not the user, and is not listed.
- Only changes that targeted the user ID; changes to objects that merely relate
  to the user are not covered.
- Maximum window 168h; System Log retention in the org may be shorter.

## Auth

CI: `OKTA_ORG_URL` + `OKTA_API_TOKEN` (SSWS) of an admin who can read users and
the System Log; if either variable is set, only SSWS is used. Workstation: the
browser session (`okt init`/`login`) serves this command and needs
`okta.logs.read` (System Log) and `okta.users.read` (user lookup); a missing
scope is `INSUFFICIENT_SCOPE` (exit 2) before any request. `okt describe -o
json` lists the command's `required_scopes`.
