# `okt app members`

Read-only. Lists the users and groups Okta reports as assigned to an app.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.apps.read` (the app lookup and its assigned users and groups). A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

```sh
okt app members <app-id|label> [--limit 20] [--scope USER|GROUP] [--after <next_cursor>] -o json
```

`<app>` is a `0oa...` ID or the app label (case-insensitive exact match). Several matches, or only prefix
matches, are `AMBIGUOUS`; no match is `NOT_FOUND`; a blank ref is `USAGE` (before any Okta call).

## CSV page export

`-o csv` (or `--output csv`) writes one bounded UTF-8 page with header
`app_id,row_type,member_id,login,status,scope,group_name`, even when empty.
`user` rows report login, status and assignment scope (`USER` or `GROUP`);
`group` rows report group name. Unused cells are empty. This format makes no
extra requests. On success stderr is one JSON object with `app_id`,
`users_truncated`, `groups_truncated`, `groups_queried`, `scope`, `filter_note`,
`built_in`, `note`, and `next_cursor` (empty when finished). An empty filtered
page can still have a cursor. For built-in apps, assignments are not an access list.

These files contain identity and assignment data; store them privately.
Check the exit code, keep each page in a separate file (each has a header),
and resume with the same app, scope and limit:

```sh
okt app members Slack --scope USER --limit 100 -o csv >app-1.csv 2>app-1.meta || exit 2
cursor=$(jq -r '.next_cursor' app-1.meta) || exit 2
if [ -n "$cursor" ]; then
  okt app members Slack --scope USER --limit 100 --after="$cursor" -o csv >app-2.csv 2>app-2.meta || exit 2
fi
```

In Excel, import the file as comma-delimited UTF-8 (it has no BOM) and
select **Text** for identity columns to avoid automatic conversion.
To reduce formula interpretation, CSV prefixes an apostrophe before values
starting with `=`, `+`, `-`, `@`, their fullwidth forms (`＝＋－＠`), or
control/formatting characters, even after leading whitespace. Spreadsheet
importers differ; use JSON when exact values are required. Text is unchanged.

## Result (JSON)

`app {id,label,name,status}`, `built_in`, `users [{id,login,status,scope}]`, `users_truncated`,
`groups [{id,name}]`, `groups_truncated`. Lists are sorted (users by login then id, groups by name then id)
and `[]` when empty, never null. `scope` is `USER` (assigned directly) or `GROUP` (via a group).

- Return at most `--limit` entries **per unfinished stream** (1..1000, default 20). After resolving the app, the default budget is one `GET /api/v1/apps/{id}/users?expand=user` and one `GET /api/v1/apps/{id}/groups?expand=group`. The maximum per stream is `max(1, floor(limit/200))` requests before retries. No lookahead item or total count is needed.
- When `next_cursor` is present, pass it unchanged to `--after` with the same app and scope. **Omit `--limit` on resume or repeat the original value.** A different explicit limit is `USAGE`. The native page size stays fixed across requests. For example, `--limit 211` may return only 200 rows with a continuation. Short or empty source pages never increase the request budget. Completed streams are not restarted. Stop when `next_cursor` is absent.
- Okta accepts a minimum native page size of 20 for assigned groups. With `--limit 7`, a 20-group page is returned as 7, 7, then 6 entries. Resume re-reads that same page and checks its digest before slicing it again; if it changed, the command fails rather than skipping rows. `groups_truncated` means more of the current group page or a later source page remains. Results are sorted separately on each page, not globally or as an immutable snapshot.
- `--scope USER` or `--scope GROUP` filters **user assignments** locally. Okta's listApplicationUsers endpoint has no scope filter. Only the bounded source page is inspected, even for zero matches. `groups_queried: false`, `groups: []` means assigned groups were not queried, not that none exist. `scope` and `filter_note` explain the filtered result. With or without a filter, `users_truncated` means another **source** page remains; an empty or short page may have a cursor and does not prove there are no assignments.
- `login` and `status` come from the embedded Okta user (`_embedded.user.profile.login`, `status`), not from
  `credentials.userName`, which is the app-side username and can differ. Group `name` comes from the
  embedded group; no per-group lookups are made.
- Invalid flags, malformed continuation tokens and app/scope mismatches fail with `USAGE`. A malformed source link, unexpected assignment scope or duplicate ID within one invocation fails closed with `OKTA_API_ERROR`; endpoint failures also return no partial result.
- Email, profile and credentials are not returned (expand=user brings the full user over the wire; only id, login, status and scope are kept). No `--snapshot`.
- A missing `_embedded` user/group or an empty `id` is a malformed response: `OKTA_API_ERROR`, no partial result.

## API contract

The [OpenAPI schema shipped with the pinned Go SDK v9.0.0](https://github.com/okta/okta-sdk-golang/blob/v9.0.0/okta/api/openapi.yaml) documents both operations as GET with API token or OAuth `okta.apps.read`. `listApplicationUsers` accepts `limit` 1..500; `listApplicationGroupAssignments` accepts 20..200. Both expose an opaque `after` from the next Link, not an offset. The CLI only sends `after`, its original native `limit`, and the matching `expand=user` or `expand=group`; it never fetches a supplied Link URL. Relative links are resolved against the request and checked for the same origin and resource. Unknown query parameters or changed `limit`/`expand` fail closed.

`AppUser.id` identifies the Okta user, not the target app's `externalId`; `ApplicationGroupAssignment.id` identifies the group. The API specifies string IDs, not a required prefix or length. The CLI's explicit app-ID heuristic does not impose a format on IDs obtained by label lookup.

## What it is not

This is the list of assignments Okta reports. It is **not** a sign-in guarantee: user status, app status,
sign-on policies and MFA still apply. Use [`okt access check <user> <app>`](why.md) for one user.

For built-in apps (`okta_enduser`, `okta_browser_plugin`, exact technical-name match, same allowlist as
`access check`), no explicit assignment is required, so the assignment lists are not the
access list. The result has `built_in: true` and a `note`.
