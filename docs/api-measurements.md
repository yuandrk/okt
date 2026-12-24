# API request-count measurements

A reproducible, synthetic baseline of how many Okta Management API HTTP requests each `okt` command makes. It is a measurement of this code against small fixtures, not a quota, a guarantee or a statement about any real Okta org.

Companion documents (written separately):

- [api-audit.md](api-audit.md): which endpoints each command is allowed to call and why.
- [rate-limit-audit.md](rate-limit-audit.md): how oktool behaves against Okta rate limits.

## How it is measured

`cmd/oktool/api_cost_test.go` (`TestAPICostBaseline`) runs each CLI command through the real command tree and the real Okta SDK reader (`okta.NewSDKReader`). The SDK's HTTP client is pointed at an in-process TLS `httptest` server on loopback, which serves small synthetic JSON fixtures and counts every HTTP attempt as `METHOD /path-template` (opaque IDs become `{id}`).

- No external network, real credential, browser, keychain or tenant is involved. The token is the literal string `SYNTH-COST-TOKEN`; the org host `dev-1.okta.com` is only a name, because the transport always dials the local server.
- Counts are HTTP attempts seen by the server, not calls to a fake `okta.Reader`. Each case checks the reader's internal attempt counter against that independent total. The two counts should agree in these fixtures: every attempt reaches the loopback server. In general a transport attempt can fail before a server receives it.
- The reader is built with `NoRetries: true`, so the counts contain no 429 retries (see "Not measured").
- Every case asserts its exact per-endpoint attempt counts (any extra or missing request fails) and its exit code. All cases exit 0 except `access check` and legacy `why`, which exit 1 because the fixture's verdict is a finding, not a tool error. Every request in these baseline cases is a `GET`; the test fails on any other method, including `POST`.
- Dates in fixtures are relative to the current time; counts do not depend on it.

Reproduce, and print the table used below:

```sh
OKTOOL_API_COST_REPORT=1 go test ./cmd/oktool -run TestAPICostBaseline -v -count=1
```

Without `OKTOOL_API_COST_REPORT` the test still asserts all of the above; the variable only prints the observed table. It reuses the `runCLI`, `depsWith` and `emptyEnv` helpers from the existing test suite and the same loopback-dial technique as `credential_hygiene_test.go`.

## Observed counts

Fixture: 1 user, 1 group, 1 app, 1 factor, 1 system-log event per list unless the case says otherwise. Exception: any `/logs` query whose filter contains `target.id eq` and is not the SSO scan gets an empty list (a valid "no matching events" answer). In the code that is the group-membership events query of `group source` and the user-changes query of `logs changes` and `user timeline`. The session-start-failure query in `user timeline` has no `target.id` filter, so it gets the one default event. Counts for those queries therefore describe the empty-result case; a non-empty result is not measured.

Case names say what the argument is: a login or name ("label") versus a direct ID. Measured on the commit this document was written against; later changes may alter counts and the test is the source of truth.

| Case | Total | Requests |
| --- | ---: | --- |
| `whoami` | 1 | 1 `GET /users/me` |
| `doctor` | 5 | 1 each: `GET /users`, `/groups`, `/apps`, `/iam/assignees/users`, `/logs` |
| `access check <user> <app>` or `why <user> <app>` (exit 1, finding) | 6 | `GET /apps`, `/users/{login}`, `/users/{id}/groups`, `/users/{id}/factors`, `/apps/{id}/groups`, `/apps/{id}/users/{id}` |
| `user get` | 3 | `GET /users/{login}`, `/users/{id}/groups`, `/users/{id}/factors` |
| `user search` (1 row) | 1 | `GET /users` with the four search fields combined; no per-user reads |
| `user search --limit 200` (200 rows, next page offered) | 1 | `GET /users`; no automatic continuation |
| `users --status` (1 row) | 1 | `GET /users` |
| `users --status --limit 200` (200 rows, next page offered) | 1 | `GET /users` |
| `users stale` (old login) | 1 | `GET /users`; no per-user reads |
| `users stale` (no matches, next page offered) | 1 | `GET /users`; no automatic continuation |
| `users no-mfa` (1 active user, empty factor list) | 2 | `GET /users` and `GET /users/{id}/factors` |
| `users no-mfa --limit 20` (20 active users, no matches, next page offered) | 21 | `GET /users` and 20 factor reads; no automatic continuation |
| `audit` (1 active user in both lists) | 2 | One shared `GET /users` and one factor read |
| `audit --limit 20` (20 active users, next page offered) | 21 | One shared `GET /users` and 20 factor reads |
| `apps` | 1 | `GET /apps` |
| `user factors` | 2 | `GET /users/{login}`, `/users/{id}/factors` |
| `user devices` | 2 | `GET /users/{login}`, `/users/{id}/devices` |
| `user psso` (1 computer) | 3 | `GET /users/{login}`, `/users/{id}/devices`, `/devices/{id}/os-accounts` |
| `user diff <a> <b>` | 4 | 2x `GET /users/{login}`, 2x `/users/{id}/groups` |
| `user peers` | 3 | `GET /users/{login}`, `/users/{id}/groups`, `/groups/{id}/users` |
| `group members` | 3 | 2x `GET /groups` (name lookup, then the separate `expand=stats` member-total read), `GET /groups/{id}/users` |
| `group diff` (two distinct IDs, one page each) | 4 | Two group lookups and two member pages; no stats or individual user reads |
| `group diff` (same ID twice, one page) | 2 | One group lookup and one shared member page |
| `group apps` (ID) | 2 | `GET /groups/{id}` and `GET /groups/{id}/apps` |
| `group apps` (name) | 2 | `GET /groups` and `GET /groups/{id}/apps` |
| `group empty` (1 group with zero users) | 1 | `GET /groups?expand=stats` |
| `group empty --limit 200` (no matches, next page offered) | 1 | `GET /groups?expand=stats`; no per-group reads |
| `group source` (user ID, group name) | 4 | `GET /groups`, `/users/{id}`, `/users/{id}/groups`, `/logs` |
| `app get` (label) | 2 | `GET /apps`, `/apps/{id}` |
| `app get` (20-char app ID) | 1 | `GET /apps/{id}` for identity and configuration |
| `app link` (label) | 2 | `GET /apps`, `/apps/{id}` |
| `app link` (20-char app ID) | 1 | `GET /apps/{id}` for identity and launch links |
| `app members` (1 page) | 3 | `GET /apps`, `/apps/{id}/groups`, `/apps/{id}/users` |
| `app unused` (1 SSO log page) | 3 | `GET /apps`, `/apps/{id}/users`, `/logs` |
| `app orphaned` (1 app with an assigned user) | 2 | `GET /apps` and `/apps/{id}/users`; no group read |
| `app orphaned` (1 app with only a group assignment) | 3 | `GET /apps`, `/apps/{id}/users`, `/apps/{id}/groups` |
| `app orphaned --limit 10` (10 unassigned apps, next page offered) | 21 | 1 app page, 10 user reads and 10 group reads |
| `app unused` (SSO log scan over 3 pages) | 5 | `GET /apps`, `/apps/{id}/users`, 3x `/logs` |
| `open user` | 1 | `GET /users/{login}` |
| `open app` | 1 | `GET /apps` |
| `open group` | 1 | `GET /groups` |
| `admins` (0 admins) | 1 | `GET /iam/assignees/users` |
| `admins` (25 admins) | 51 | 1 assignee list, then per admin 1 `GET /users/{id}` and 1 `/users/{id}/roles` (25 + 25) |
| `logs failures --user` | 1 | `GET /logs` |
| `logs changes --user` | 2 | `GET /users/{id}`, `/logs` |
| `logs device-access --user` | 2 | `GET /users/{id}`, `/logs` |
| `logs spray` | 1 | `GET /logs` |
| `user timeline` | 3 | `GET /users/{id}`, 2x `/logs` |
| `user fastpass` | 4 | One user lookup, `GET /users/{id}/factors`, `GET /users/{id}/devices`, `GET /logs` |
| `user troubleshoot` | 3 | One user lookup, `GET /users/{id}/factors`, `GET /logs` |
| `user access` (one group-assigned app) | 4 | One user lookup, `GET /apps` with the expanded assignment, `GET /users/{id}/groups`, `GET /apps/{id}/groups` |
| `event <uuid>` | 1 | `GET /logs` |

Reading the heavier cases:

- `admins` is linear: about `1 + 2N` requests for N admins, because each admin costs a user read and a role read.
- `app unused` costs one request per system-log page scanned, up to the command's scan cap; the 3-page row is one case, not a limit.
- Listing commands (`users`, `users stale`, `users no-mfa`, `user search`, `user access`, `apps`, `app members`, `app orphaned`, `group members`, `group apps`, `group empty`) return one bounded page per invocation. Resuming with `--after` is a separate invocation with its own requests. The `users` case with a next page offered still counts 1.

## Direct app reads: before and after

Running the same 30 cases before and after removing the redundant ID
lookup gave **118 → 116** attempts. Only two cases changed: `app get` and
`app link` by ID each went from two identical GETs to one. By label both
still take two requests here; a broad prefix can require additional pages.
The larger cases remain unchanged: 51 attempts for 25 admins, 6 for `access check`
and 5 for the three-page `app unused` scan. They still read the related
records needed for the report. These totals are for the fixtures, not a
prediction of savings across an org.

## Inventory accounting

The test cross-checks the `describe -o json` inventory: every command must either have a case above or an entry in `costLocalCommands`, and a stale entry fails the test. Commands that make no Management API request:

| Command | Why it is not measured |
| --- | --- |
| `config` | Local: prints the effective configuration, builds no reader. |
| `describe` | Local: prints the command contract. |
| `mac status` | Local: reads this Mac only, builds no reader. |
| `update` | GitHub only: checks the latest release through `gh`; no Okta reader. |
| `logout` | Local: deletes the saved session from the OS secure store. |
| `init`, `login` | Auth: interactive browser sign-in against the OAuth endpoints, not the Management API; cannot run offline without a browser. |

`whoami`, `doctor` and all `open` commands are measured: they do reach Okta, even though `open` only prints a console URL after resolving the name.

## Not measured

These are gaps, not zeros:

- **429 retries.** The measurement disables retries. In normal use the reader retries on HTTP 429 (default 2 retries), so a throttled request can be attempted up to 3 times. See [rate-limit-audit.md](rate-limit-audit.md).
- **`access check --policies`.** Outside the GET-only baseline, `TestAccessCheckAndWhyPoliciesCostTheSameRequests` checks both names: seven attempts each, including one read-only `POST /api/v1/policies/simulate`.
- **Browser-session mode.** Every case here uses SSWS-token configuration. The session path builds a different reader (`NewBearerSDKReader`) and was not measured; do not assume its request counts are identical.
- **Large real orgs.** Fixtures are small. Per-page limits, caps and cursor resumes beyond the cases above, `--scope` filters, and failure paths (404, 5xx) are not covered.
- **Real latency, quotas and org-specific limits.** Nothing here is a statement about Okta's rate-limit buckets.
