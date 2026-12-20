# `okt user timeline`

Read-only answer to "what happened to this user recently?": the administrative
changes of [`logs changes`](logs-changes.md) and the failed sign-ins and
sign-on policy denials of [`logs failures`](logs.md) for one user, merged into
one newest-first list.

```sh
okt user timeline <login|Okta user ID> [--since 24h] [--limit 50] -o json
```

| Flag      | Default | Rule                                                              |
| --------- | ------- | ----------------------------------------------------------------- |
| `--since` | `24h`   | whole days (`7d`) or a Go duration (`24h`), positive, at most `7d` (`168h`) |
| `--limit` | `50`    | `1`..`100`                                                        |

## How it works

1. The user is resolved with `GetUser` (an unknown user is `NOT_FOUND`, before
   any log is read).
2. One clock reading fixes the window `[now-since, now]`. Both existing
   readers use exactly that window and the resolved user ID:
   `ListUserChanges` (target = user) and `ListSessionStartFailures` (actor =
   the user's ID or current login, outcome `all`; events recorded under an
   older login are not included). No new Okta endpoint is used.
3. Each source is asked for up to `--limit` events and keeps its own page
   budget and no-partial-results rule. The lists are merged newest first; ties
   are ordered by `source` (`change` before `failure`), then by each source's
   own order (events carry no ID in the output). The merge is cut to
   `--limit`.

Any error from either source (including `LOG_PAGE_LIMIT`) is exit 2 with no
partial result. A completed run exits 0, also with entries; never 1.

## Output

```json
{
  "user_id": "00u1abcd2EFGH3ij4k5L",
  "login": "alice@example.com",
  "since": "2026-05-01T11:00:00.123Z",
  "until": "2026-05-02T11:00:00.123Z",
  "entries": [
    {"time": "2026-05-02T10:00:00Z", "source": "failure", "kind": "user.session.start FAILURE", "reason": "INVALID_CREDENTIALS"},
    {"time": "2026-05-02T09:00:00Z", "source": "change", "kind": "GROUP_REMOVED",
     "actor": {"id": "00u...", "login": "admin@example.com", "type": "User"},
     "object": {"type": "UserGroup", "id": "00g...", "name": "Engineering"}}
  ],
  "truncated": false,
  "changes_truncated": false,
  "failures_truncated": false
}
```

- `source` is `change` or `failure`.
- `kind`: for a change the code of `logs changes` (`GROUP_ADDED`, ...); for a
  failure `<event_type> <outcome>` (`user.session.start FAILURE`,
  `policy.evaluate_sign_on DENY`): branch on it, do not count every failure
  entry as a failed sign-in.
- `actor` and `object` appear on changes only (as in `logs changes`); `reason`
  and `hint` on failures only (as in `logs failures`). Strings are sanitized
  and length-capped by the readers.
- `truncated` is true if either source reported more events or the merge cut
  entries. `changes_truncated` / `failures_truncated` say which source is
  partial. `entries` is never `null`.

Text mode prints a header (user, window, "newest first") and one line per entry.

## Limits (an empty list does not prove nothing happened)

Only the allowlisted change types of `logs changes` (SUCCESS) and the failure
kinds of `logs failures` (`user.session.start` FAILURE, `policy.evaluate_sign_on`
DENY) are read. Successful sign-ins, MFA failures, profile edits and events
recorded with another actor or target are not covered. Maximum window 168h;
System Log retention may be shorter.

## Auth

Same as `logs changes`: `OKTA_ORG_URL` + `OKTA_API_TOKEN`, or a browser session
with `okta.logs.read` and `okta.users.read` (`INSUFFICIENT_SCOPE` otherwise).
