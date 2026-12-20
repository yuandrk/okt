# `okt app unused`

Read-only. Lists the users assigned to an app who have **no Okta SSO sign-in to it** in the last N days: a
starting point for license clean-up.

```sh
okt app unused <app-id|label> [--days 30] [--all] [-o json|csv]
```

Credentials: the SSWS token from the environment, or a browser session granted `okta.apps.read` and
`okta.logs.read` (a missing scope is `INSUFFICIENT_SCOPE`, nothing sent). See [browser-login.md](browser-login.md).

`<app>` is resolved exactly like [`app members`](app-members.md): a `0oa...` ID, or a label (case-insensitive
exact match; several or only prefix matches are `AMBIGUOUS`, none is `NOT_FOUND`).

## How it works

1. Reads **all** user assignments of the app (direct and via groups), 1000 per request, at most **2000**. You
   cannot say who is unused without the full list, so a bigger app fails with `APP_TOO_LARGE` (exit 2, no
   partial result; not an outage). Paging is bounded (at most 4 requests; a repeated cursor or endless empty pages is
   `OKTA_API_ERROR`). Use `app members` to page through such an app.
2. Runs one bounded System Log stream with the filter
   `eventType eq "user.authentication.sso" and target.id eq "<appID>"`, window `[now-days, now]`, newest first,
   up to **50 pages x 1000 events**. Every event is re-checked (type, the exact app target, inside the window,
   order, unique ID); a violation fails the command. Only the latest SSO time of *assigned* users is kept in
   memory; other users' events are discarded.
3. `--days` is 1..90 (default 30). Okta keeps the System Log about 90 days, so a longer window is `USAGE`.

If the scan cap is hit the result is still true but for a shorter window: `scan_complete: false` and
`effective_since` is the oldest event time scanned. "Not signed in" then means no SSO **since `effective_since`**.
When complete, `effective_since` equals `since`.

Users assigned after `effective_since` (when Okta reports the assignment `created` time) get
`recently_assigned: true`: they are listed but cannot be judged yet. Users whose status is not `ACTIVE`
(`SUSPENDED`, `DEPROVISIONED`, ...) are listed with their status; they are often the best candidates.

## Output

By default only users without a sign-in are listed; `--all` lists every assigned user with `last_sso`.

```text
App: Slack (0oa1slack00000000001) · last 30 days · times UTC
Assigned: 3  Signed in: 1  Not signed in: 2
LOGIN              ID    STATUS      SCOPE  LAST SSO
alice@example.com  00u1  LOCKED_OUT  GROUP  none in 30d
bob@example.com    00u2  ACTIVE      GROUP  none in 30d
Note: Counts only SSO through Okta ...
```

Text times are compact UTC, minute precision (`Nov 20 15:20`; the year is added, `Nov 20 2025 15:20`, only when
the window spans a year boundary). LAST SSO shows the latest sign-in time, or what the empty result covers:
`none in <days>d` for a full scan, `none since Nov 20 15:20` for an incomplete one (never a bare "never"),
`none (assigned recently)` for users assigned after `effective_since`. With an incomplete scan a line follows the
header: `Scan limit reached: only SSO since Nov 20 15:20 is known; narrow --days.`

JSON (`result`):

```json
{
  "app": {"id": "0oa1slack00000000001", "label": "Slack", "name": "slack", "status": "ACTIVE"},
  "days": 30,
  "since": "2026-04-10T12:00:00.000Z", "until": "2026-05-10T12:00:00.000Z",
  "effective_since": "2026-04-10T12:00:00.000Z", "scan_complete": true, "all": false,
  "counts": {"assigned": 3, "signed_in": 1, "not_signed_in": 2, "recently_assigned": 0},
  "users": [
    {"id": "00u1", "login": "alice@example.com", "status": "LOCKED_OUT", "scope": "GROUP", "last_sso": null}
  ],
  "note": "Counts only SSO through Okta ..."
}
```

`recently_assigned` appears only when true (omitted otherwise). `users` is sorted by login then id and never null. `last_sso` is an RFC 3339 UTC time or `null`.

`-o csv` writes one row per listed user, header `app_id,user_id,login,status,scope,last_sso,recently_assigned`
(`last_sso` is the full RFC 3339 time, or `none in <days>d` / `none since <effective_since>` / `none (assigned recently)`; spreadsheet-formula protection as in [app-members.md](app-members.md)); stderr gets one JSON object with the
window, `effective_since`, `scan_complete` and the counts.

## Caveats

- Only SSO **through Okta** (`user.authentication.sso`) is counted. Use through long-lived app sessions, refresh
  tokens, mobile apps, direct (non-SSO) logins, API tokens, or provisioning-only apps is invisible, so "not signed
  in via Okta" is **not** "not using the app". Check before revoking.
- Users with `scope` `GROUP` are assigned through a group: freeing a license means changing group membership, not
  the assignment.
- Built-in apps and apps without SSO events show everyone as unused; see the `built_in` note of `app members`.
