# `okt user access`

List the applications Okta reports as assigned to a user. This read-only
report shows assignments. To check one app for blockers use
[`okt access check`](why.md). An assignment does not guarantee sign-in or tell you
what the user can do inside the application.

```sh
okt user access alice@example.com
okt user access alice@example.com --limit 5 -o json --api-stats
okt user access alice@example.com -o csv > assignments.csv
```

## Interpreting assignments

The command resolves the login or ID once, then requests one page of apps
filtered by the resolved user ID, expanding that user's app assignment.
The app's status and the user's assignment status are separate facts.

- `USER` means Okta reports a direct assignment. No group lookup is needed.
- `GROUP` means Okta reports a group assignment. The command compares the
  user's group IDs with the group IDs assigned to that app. Identical names
  alone do not count. Several groups can match; a match does not identify
  who originally granted access or which group was decisive.
- If no group matches, the source group is unknown. Do not reclassify the
  assignment as direct. These reads are not an atomic snapshot.

## Pages and API cost

`--limit` accepts 1..20 apps (default 10). Each group list is limited to
one page of up to 200 groups. Continuing the app list does not fetch omitted
groups for previous apps. A short page need not be the last page.

In JSON, check `result.apps_truncated` for more apps. Pass the exact
`next_cursor` to `--after` for the same user and keep the original limit:

```sh
okt user access alice@example.com --after="$next_cursor" -o json
```

`result.truncated` alone is **not** a pagination signal. It can also mean
that group evidence is partial. `user_groups_incomplete` describes the
shared membership page and `rows_incomplete` counts affected applications.
Each item in `result.apps` has `scope`, `via` (`direct` or `group`),
`app_status`, `assignment_status`, `matched_groups` and `group_evidence`
(`not_applicable`, `matched` or `unknown`). Check `incomplete` even for a
match: there may be additional matching groups.

CSV writes one row per app to stdout and page metadata to stderr. Use JSON
for structured group IDs and names. Exit 0 means the page was collected,
not that every app or group was examined. A failed read returns exit 2
without a partial report.

Each run needs two requests before retries: one user lookup and one app
page. If any assignments have `GROUP` scope, add one shared membership
request and one group request per such app. For example, seven direct and
three group assignments cost six requests. The maximum is 13 at the default
limit or 23 at `--limit 20`. [API budgets](automation.md) include retries.

Browser sign-in requires `okta.users.read` and `okta.apps.read` plus the
corresponding admin permissions. SSWS uses the token owner's permissions.

## SDK compatibility

Okta's [List applications](https://developer.okta.com/docs/api/openapi/okta-management/management/tag/Application/#tag/Application/operation/listApplications)
supports `filter=user.id eq "{userId}"` together with `expand=user/{userId}`.
The Go SDK v9.0.0 models `_embedded.user` as a nested map that cannot
decode scalar fields in a flat app-user object. For this endpoint only,
the adapter can decode the SDK's buffered HTTP 200 response into a small
set of fields. It checks the embedded user ID against the resolved user.
No extra request, separate HTTP client or second retry loop is needed.
Recheck this workaround against the synthetic wire fixtures when upgrading
the SDK.
