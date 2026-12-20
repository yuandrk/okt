# `okt apps`

Read-only. Finds an app's label and ID: `okt apps --search <text>`.
Credentials: the SSWS token from the environment (`OKTA_ORG_URL`, `OKTA_API_TOKEN`) when either variable is set; otherwise the browser session from `okt init`/`login`, which must have been granted `okta.apps.read`. A missing scope is `INSUFFICIENT_SCOPE` (exit 2, no request sent); see [browser-login.md](browser-login.md).

```sh
okt apps [--search <text>] [--status ACTIVE|INACTIVE] [--limit 50] [--after="$cursor"] -o json|csv
```

`--search` is Okta's `q`: a prefix match on the app label or name. `--status` is exactly `ACTIVE`
or `INACTIVE` (anything else is `USAGE`); the filter `status eq "<STATUS>"` is built from this
allowlist, never from the input.

## Result

`result` is `{apps, truncated, next_cursor}`. Each app is `{id, label, name, status, sign_on_mode}`
(`name` is the app key, for example `slack`). No settings or credentials; use `okt app get <app>` for
configuration. `apps` is `[]` when empty; an empty list is normal and exits 0 (text: `No apps found.`).
Text output is a table with the header `LABEL STATUS SIGN-ON NAME ID`.

Then use the label or ID: `okt app get "<label>"`, `okt app members <id>`.

## Paging

One request per call: up to `--limit` apps (1..200, default 50), sorted within the page by label,
then ID (not globally). When `truncated` is true, pass the exact `next_cursor` with `--after`. The
token is opaque, versioned and bound to the search, status and limit: a different `--search`,
`--status` or `--limit` is `USAGE`; omit `--limit` to reuse the original size.

## CSV

`-o csv` writes one page: header `id,label,name,status,sign_on_mode`, rows (formula-safe), and JSON
page metadata `{truncated, next_cursor}` on stderr.
