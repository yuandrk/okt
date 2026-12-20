# `okt users --status`

Read-only. Lists users in one lifecycle status, for the morning "who is locked out" check.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.users.read`. A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

```sh
okt users --status LOCKED_OUT [--limit 50] [--after="$cursor"] -o json|csv
```

`--status` is required and must be exactly one of `LOCKED_OUT`, `PASSWORD_EXPIRED`, `STAGED`,
`PROVISIONED`, `RECOVERY`, `SUSPENDED`, `DEPROVISIONED`, `ACTIVE`. Anything else is `USAGE`
(the value is not echoed). The Okta filter `status eq "<STATUS>"` is built from this allowlist.

## Result

`result` is `{status, users, truncated, next_cursor}`. Each user is `{id, login, display_name,
status, status_changed, last_login}`; dates are RFC 3339 UTC and omitted when Okta has not recorded
them. No email or other profile attributes. `users` is `[]` when empty; an empty list is normal and exits 0.

## Paging

One request per call: up to `--limit` users (1..200, default 50), sorted within the page by login,
then ID (not globally). When `truncated` is true, pass the exact `next_cursor` with `--after`. The token
is opaque, versioned and bound to the status and limit: a different `--status` or `--limit` is
`USAGE`; omit `--limit` to reuse the original size. Paging is not an atomic snapshot.

## Eventual consistency

Okta's `filter` on users is eventually consistent for recently changed users: a user who was just
unlocked may still appear as `LOCKED_OUT` for a short time, and a just-locked user may be missing.
Use `okt user get <user>` to confirm one user's current status.

## CSV

`-o csv` writes one page: header `id,login,display_name,status,status_changed,last_login` (always),
rows, and JSON page metadata `{status, truncated, next_cursor}` on stderr.
