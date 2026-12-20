# `okt app orphaned`

Find apps for which Okta returned **neither user nor group assignments**
to the caller. This checks assignments, not ownership, sign-ins or usage.
Service integrations may work without user assignments. Do not use this
report alone to decide whether to deactivate or delete an app.

```sh
okt app orphaned
okt app orphaned --limit 5 --max-requests 11 -o json
okt app orphaned --after="$cursor" -o csv
```

## How the check works

The command reads one page of apps without a status filter. For each app:

1. Request [assigned users](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationusers/other/listapplicationusers)
   with `limit=1`. A single assignment rules the app out.
2. Only if the user list is empty, request [assigned groups](https://developer.okta.com/docs/api/openapi/okta-management/management/tags/applicationgroups/other/listapplicationgroupassignments)
   with `limit=20` (the API minimum). Even a group with zero members rules
   the app out.

Only two complete empty assignment lists qualify. A failed read, an empty
assignment page with a next link, or a budget stop exits 2 without a partial
report. The checks are sequential, not an atomic snapshot.

## Reading a page

`result.scanned` counts all apps checked, not just matches. `result.apps`
contains the matching app IDs, labels, names, statuses and sign-on modes
when available. `result.caveat` explains the limits of this evidence.
CSV writes app rows to stdout and JSON metadata to stderr.

`--limit` bounds apps scanned (default 5, range 1–10). A completed page
exits 0, even with matches. If `truncated` is true, copy `next_cursor`
unchanged into the shell variable `cursor` and resume with `--after` even
if `apps` is empty. Omit `--limit` to reuse the original page size.

Browser sessions need `okta.apps.read`. SSWS uses the token owner's
permissions. Before retries, the cost is one app list request plus one or
two requests per app: at most 11 by default or 21 with `--limit 10`.

For a specific app, use [`app members`](app-members.md) to review visible
assignments. For assigned users without recorded Okta SSO in a time window,
use [`app unused`](app-unused.md).
